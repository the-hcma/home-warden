"""Run this host's declared local checks and send the report to home-warden (#382, #383)."""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import socket
import ssl
import stat
import threading
import time
import urllib.parse
from pathlib import Path

from app.mail_identity import short_hostname
from app.timefmt import to_utc_iso
from app.wardenette_checks import clip_detail, load_checks, run_checks
from app.wardenette_report import (
    MAX_BODY_BYTES,
    MAX_DETAIL_CHARS,
    MAX_INTERVAL_SECONDS,
    MIN_INTERVAL_SECONDS,
    SCHEMA_VERSION,
    valid_host,
)

DEFAULT_INTERVAL = 300
READ_TIMEOUT = 15.0


def report(*, dry_run: bool = False) -> int:
    """Run the checks and POST the report. 0 when the report was accepted (or printed), 2 on a configuration error,
    1 when the send failed. A failing check is in the report; it does not change the exit of a successful send."""
    try:
        host = _host()
        path = _checks_path(host)
        try:
            specs = load_checks(path) if path is not None else ()
        except (OSError, ValueError) as exc:
            raise _ConfigError(f"cannot read the check list: {exc}") from exc
        checks = run_checks(specs)
        interval = _interval()
        payload = {
            "checks": [
                {"detail": clip_detail(item.detail), "id": item.check_id, "status": item.status} for item in checks
            ],
            "host": host,
            "interval_s": interval,
            "schema": SCHEMA_VERSION,
            "sent_at": to_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
        }
        body = _fit_body(payload)
        if body is None:
            print("ERROR: the report is larger than the endpoint accepts", flush=True)
            return 2
        if dry_run:
            print(body.decode("utf-8"), flush=True)
            return 0
        _post(body)
    except _ConfigError as exc:
        print(f"ERROR: {exc}", flush=True)
        return 2
    except _SendError as exc:
        print(f"ERROR: {exc}", flush=True)
        return 1
    print(f"reported {len(checks)} check(s) for {host}", flush=True)
    return 0


class _ConfigError(Exception):
    pass


_MAX_STATUS_LINE = 8192
_MAX_TCP_PORT = 65535


class _SendError(Exception):
    pass


def _checkout_list(root: Path, host: str) -> Path | None:
    """The check list in this checkout, or None when this checkout does not declare one.

    A hosts, host, or home-wardenette path that is present and broken is a configuration error. Treating it as
    absent would fall through to a lower-priority checkout, or send an empty report.
    """
    if not _present_directory(root):
        return None
    hosts = root / "hosts"
    if not _present_directory(hosts):
        return None
    host_dir = hosts / host
    if not _present_directory(host_dir):
        return None
    declared = host_dir / "home-wardenette"
    if not _present_directory(declared):
        return None
    path = declared / "checks.yml"
    if _regular_file(path):
        return path
    return None


def _checks_path(host: str) -> Path | None:
    override = os.environ.get("HOME_WARDENETTE_CHECKS", "")
    if override:
        path = Path(override)
        if not _regular_file(path):
            raise _ConfigError(f"HOME_WARDENETTE_CHECKS is not a file: {path}")
        return path
    roots = [
        os.environ.get("HOME_WARDENETTE_MIRROR", ""),
        os.environ.get("HOME_WARDENETTE_PULL_CHECKOUT", ""),
        str(Path.home() / "home"),
    ]
    for root in roots:
        if not root:
            continue
        found = _checkout_list(Path(root), host)
        if found is not None:
            return found
    return None


def _fit_body(payload: dict[str, object]) -> bytes | None:
    """Encode the report, shortening details until it fits. Every check id and status stays. None if it cannot fit."""
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    if len(body) <= MAX_BODY_BYTES:
        return body
    checks = payload.get("checks")
    if not isinstance(checks, list):
        return None
    low = 0
    high = MAX_DETAIL_CHARS
    fitted: bytes | None = None
    while low <= high:
        cap = (low + high) // 2
        trimmed = []
        for item in checks:
            if not isinstance(item, dict):
                return None
            detail = item.get("detail")
            text = detail if isinstance(detail, str) else ""
            trimmed.append({**item, "detail": text[:cap]})
        candidate = dict(payload)
        candidate["checks"] = trimmed
        encoded = json.dumps(candidate, sort_keys=True).encode("utf-8")
        if len(encoded) <= MAX_BODY_BYTES:
            fitted = encoded
            low = cap + 1
        else:
            high = cap - 1
    return fitted


def _host() -> str:
    host = os.environ.get("HOME_WARDENETTE_HOST", "") or short_hostname()
    host = host.split(".")[0].lower()
    if not valid_host(host):
        raise _ConfigError(f"not a valid host name: {host!r}")
    return host


def _host_header(host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host
    if port == 443:
        return shown
    return f"{shown}:{port}"


def _https_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    # An IP literal sends no DNS SNI, and the report vhost returns 421 unless the handshake name matches.
    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError:
        pass
    else:
        return False
    return port is None or 1 <= port <= _MAX_TCP_PORT


def _interval() -> int:
    raw = os.environ.get("HOME_WARDENETTE_REPORT_INTERVAL", str(DEFAULT_INTERVAL))
    try:
        value = int(raw)
    except ValueError as exc:
        raise _ConfigError("HOME_WARDENETTE_REPORT_INTERVAL must be an integer") from exc
    if not MIN_INTERVAL_SECONDS <= value <= MAX_INTERVAL_SECONDS:
        raise _ConfigError(
            f"HOME_WARDENETTE_REPORT_INTERVAL must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS}"
        )
    return value


def _post(body: bytes) -> None:
    url = os.environ.get("HOME_WARDENETTE_REPORT_URL", "")
    cert = os.environ.get("HOME_WARDENETTE_REPORT_CERT", "")
    key = os.environ.get("HOME_WARDENETTE_REPORT_KEY", "")
    ca = os.environ.get("HOME_WARDENETTE_REPORT_CA", "")
    if not url or not cert or not key:
        raise _ConfigError(
            "HOME_WARDENETTE_REPORT_URL, HOME_WARDENETTE_REPORT_CERT and HOME_WARDENETTE_REPORT_KEY must be set"
        )
    if not _https_url(url):
        raise _ConfigError("HOME_WARDENETTE_REPORT_URL must be an https URL")
    try:
        context = ssl.create_default_context(cafile=ca or None)
        context.load_cert_chain(cert, key)
    except (OSError, ssl.SSLError) as exc:
        raise _ConfigError(f"cannot load the report certificate or CA: {exc}") from exc
    # One deadline covers name lookup, connect, TLS, and the response. A redirect is refused, not followed.
    deadline = time.monotonic() + READ_TIMEOUT
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.params:
        path = f"{path};{parsed.params}"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    try:
        _post_https(host, port, path, body, context, deadline)
    except _SendError:
        raise
    except (TimeoutError, socket.timeout, ssl.SSLError, OSError, ValueError) as exc:
        raise _SendError(f"the report was not sent: {exc}") from exc


def _post_https(
    host: str,
    port: int,
    path: str,
    body: bytes,
    context: ssl.SSLContext,
    deadline: float,
) -> None:
    last_error: OSError | None = None
    addresses = _resolve(host, port, deadline)
    for index, (family, socktype, proto, _canon, sockaddr) in enumerate(addresses):
        raw: socket.socket | None = None
        try:
            raw = socket.socket(family, socktype, proto)
            # Each address gets a share of what is left, so a blackholed first address cannot use the whole deadline.
            left = len(addresses) - index
            raw.settimeout(_remaining(deadline) / left)
            raw.connect(sockaddr)
            # Connect may have used most of the deadline. The handshake gets only what is left.
            raw.settimeout(_remaining(deadline))
        except OSError as exc:
            if raw is not None:
                raw.close()
            last_error = exc
            continue
        try:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                _write_request(tls, host, port, path, body, deadline)
                status = _read_status(tls, deadline)
        except _SendError:
            raise
        except (TimeoutError, socket.timeout, ssl.SSLError, OSError) as exc:
            raise _SendError(f"the report was not sent: {exc}") from exc
        if status != 204:
            raise _SendError(f"home-warden answered {status}")
        return
    if last_error is not None:
        raise _SendError(f"the report was not sent: {last_error}") from last_error
    raise _SendError("the report was not sent: the report host did not resolve")


def _present_directory(path: Path) -> bool:
    """True when path is a directory. False when it is absent. A present path that is not a directory is an error."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _ConfigError(f"cannot examine {path}: {exc.strerror or type(exc).__name__}") from exc
    if stat.S_ISLNK(info.st_mode):
        try:
            info = path.stat()
        except FileNotFoundError as exc:
            raise _ConfigError(f"{path} is a dangling symlink") from exc
        except OSError as exc:
            raise _ConfigError(f"cannot examine {path}: {exc.strerror or type(exc).__name__}") from exc
    if stat.S_ISDIR(info.st_mode):
        return True
    raise _ConfigError(f"{path} is not a directory")


def _read_line(tls: ssl.SSLSocket, deadline: float, buf: bytes) -> tuple[bytes, bytes]:
    while b"\r\n" not in buf:
        tls.settimeout(_remaining(deadline))
        chunk = tls.recv(1024)
        if not chunk:
            raise _SendError("the report was not sent: the response ended before a status line")
        buf += chunk
        if len(buf) > _MAX_STATUS_LINE:
            raise _SendError("the report was not sent: the status line is too long")
    line, rest = buf.split(b"\r\n", 1)
    return line, rest


def _read_status(tls: ssl.SSLSocket, deadline: float) -> int:
    buf = b""
    while True:
        line, buf = _read_line(tls, deadline, buf)
        status = _status_code(line)
        while True:
            header, buf = _read_line(tls, deadline, buf)
            if not header:
                break
        if status >= 200:
            return status


def _regular_file(path: Path) -> bool:
    """True when path is a regular file. A missing path is false. Anything else present is a configuration error."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _ConfigError(f"cannot examine {path}: {exc.strerror or type(exc).__name__}") from exc
    if stat.S_ISREG(info.st_mode):
        return True
    raise _ConfigError(f"{path} is not a regular file")


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise _SendError("the report was not sent: the 15-second deadline passed")
    return left


def _resolve(host: str, port: int, deadline: float) -> list[tuple]:
    """Look up host within the remaining deadline. getaddrinfo itself has no timeout."""
    found: list[tuple] = []
    error: list[BaseException] = []

    def lookup() -> None:
        try:
            found.extend(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError as exc:
            error.append(exc)

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(_remaining(deadline))
    if worker.is_alive():
        raise _SendError("the report was not sent: name lookup timed out")
    if error:
        raise _SendError(f"the report was not sent: {error[0]}") from error[0]
    if not found:
        raise _SendError("the report was not sent: the report host did not resolve")
    return found


def _status_code(line: bytes) -> int:
    text = line.decode("ascii", "replace")
    parts = text.split(" ")
    code = parts[1] if len(parts) >= 2 else ""
    if parts[0] not in ("HTTP/1.0", "HTTP/1.1") or len(code) != 3 or not code.isascii() or not code.isdigit():
        raise _SendError(f"the report was not sent: unreadable status line {text!r}")
    status = int(code)
    if status < 100 or status > 599:
        raise _SendError(f"the report was not sent: unreadable status line {text!r}")
    return status


def _write_request(tls: ssl.SSLSocket, host: str, port: int, path: str, body: bytes, deadline: float) -> None:
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {_host_header(host, port)}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii") + body
    tls.settimeout(_remaining(deadline))
    tls.sendall(request)
