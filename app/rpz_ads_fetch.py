"""Fetch and install the HaGeZi ads RPZ for PowerDNS Recursor (thehcma/home#143).

Downloads a Response Policy Zone feed, validates it, and atomically replaces the live file under the
recursor's RPZ directory. Keeps the last good file on any failure. Unattended: one `NOTE:` / `ERROR:`
line per outcome, explicit timeouts, bounded retries for transient failures only, no prompts.

Environment (all optional except the live path when not passed as a flag):

- `RPZ_ADS_URL` — feed URL (default: HaGeZi Multi NORMAL `rpz/multi.txt`).
- `RPZ_ADS_PATH` — live file the recursor loads (e.g. `/var/lib/pdns-recursor/rpz/ads.rpz`).
- `RPZ_ADS_TIMEOUT_SEC` — per-attempt HTTP timeout (default 60).
- `RPZ_ADS_CONNECT_TIMEOUT_SEC` — connect timeout (default 10); folded into the request timeout.
- `RPZ_ADS_RETRIES` — extra attempts after the first for transient errors only (default 2).
- `RPZ_ADS_MIN_RATIO` — reject a download smaller than this fraction of the last good size (default 0.5).
- `RPZ_ADS_RELOAD_CMD` — optional shell-split command after a successful install (`rec_control reload-lua-config`).
- `RPZ_ADS_RELOAD_RETRIES` — extra reload attempts after the first when the reload fails or times out (default 2,
  at most 5).
- `RPZ_ADS_RELOAD_RETRY_DELAY_SEC` — pause before the first retry, doubled for each later one with no pause above 60
  (default 5, at most 30; `0` for none).
- `RPZ_ADS_MAIL_CMD` — `sendmail -t` argv for outage mail (default `/usr/sbin/sendmail -t`); empty disables mail.
- `RPZ_ADS_ALERT_TO` — recipient for fetch-outage mail; unset skips mail.
- `RPZ_ADS_STATE_FILE` — JSON state for once-per-outage mail and `last_ok_epoch` (infra-health freshness; default
  next to the live file as `.ads-fetch-state.json`).
"""

from __future__ import annotations

import argparse
import email.message
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from app.mail_identity import (
    default_from_display_name,
    default_sendmail_from_address,
    format_from_header,
    short_hostname,
    with_provenance,
)

DEFAULT_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/multi.txt"
DEFAULT_TIMEOUT = 60
DEFAULT_CONNECT_TIMEOUT = 10
DEFAULT_RETRIES = 2
DEFAULT_MIN_RATIO = 0.5
DEFAULT_RELOAD_RETRIES = 2
DEFAULT_RELOAD_RETRY_DELAY_SEC = 5.0
MAX_RELOAD_RETRIES = 5
MAX_RELOAD_RETRY_DELAY_SEC = 30.0
MAX_RELOAD_PAUSE_SEC = 60.0
DEFAULT_MAIL_CMD = "/usr/sbin/sendmail -t"
# HaGeZi Multi NORMAL is a few MiB; refuse anything much larger so a runaway response cannot fill the disk.
DEFAULT_MAX_BYTES = 32 * 1024 * 1024

# Owner is optional so a blank-owner continuation line (`  NS localhost.`) reuses the previous owner.
_RR_LINE = re.compile(
    r"^(?:(?P<owner>\S+)\s+)?(?:(?P<ttl>\d+)\s+)?(?:IN\s+)?(?P<rtype>SOA|NS|CNAME)\s+(?P<rdata>.+?)\s*$",
    re.IGNORECASE,
)
_OWNER_OK = re.compile(r"^(?:@|(?:\*\.)?(?:[A-Za-z0-9_-]+\.)+[A-Za-z0-9_-]+\.?|[A-Za-z0-9_-]+)$")
_HOSTNAME_OK = re.compile(r"^(?:[A-Za-z0-9_-]+\.)*[A-Za-z0-9_-]+\.?$")
_TRANSIENT = (
    TimeoutError,
    socket.timeout,
    ConnectionError,
)


@dataclass(frozen=True)
class FetchConfig:
    url: str
    path: Path
    timeout_sec: float
    connect_timeout_sec: float
    retries: int
    min_ratio: float
    reload_cmd: tuple[str, ...]
    mail_cmd: tuple[str, ...]
    alert_to: str
    state_file: Path
    feed_label: str = "ads"
    unit_name: str = "rpz-ads-fetch"
    env_prefix: str = "RPZ_ADS"
    user_agent: str = "home-warden-rpz-ads-fetch/1"
    tmp_prefix: str = ".ads-rpz-"
    reload_retries: int = DEFAULT_RELOAD_RETRIES
    reload_retry_delay_sec: float = DEFAULT_RELOAD_RETRY_DELAY_SEC


@dataclass(frozen=True)
class FetchResult:
    ok: bool
    code: str
    detail: str
    bytes_written: int = 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fetch and install the ads RPZ feed for PowerDNS Recursor.")
    parser.add_argument("--url", default=None, help="Feed URL (default: RPZ_ADS_URL or HaGeZi Multi NORMAL)")
    parser.add_argument("--path", type=Path, default=None, help="Live ads.rpz path (default: RPZ_ADS_PATH)")
    parser.add_argument("--dry-run", action="store_true", help="Validate a download without replacing the live file")
    return parser


def config_from_env(args: argparse.Namespace) -> FetchConfig:
    return config_from_env_prefix(
        args,
        env_prefix="RPZ_ADS",
        default_url=DEFAULT_URL,
        default_state_name=".ads-fetch-state.json",
        path_required="RPZ_ADS_PATH or --path is required",
        feed_label="ads",
        user_agent="home-warden-rpz-ads-fetch/1",
        tmp_prefix=".ads-rpz-",
    )


def config_from_env_prefix(
    args: argparse.Namespace,
    *,
    env_prefix: str,
    default_url: str,
    default_state_name: str,
    path_required: str,
    feed_label: str,
    user_agent: str,
    tmp_prefix: str,
    unit_name: str = "rpz-ads-fetch",
) -> FetchConfig:
    """Build a FetchConfig from `RPZ_<PREFIX>_*` env vars (ads and threat feeds share this shape)."""
    path_raw = args.path or os.environ.get(f"{env_prefix}_PATH")
    if not path_raw:
        raise ValueError(path_required)
    path = Path(path_raw)
    timeout = _positive_float(
        os.environ.get(f"{env_prefix}_TIMEOUT_SEC", str(DEFAULT_TIMEOUT)), f"{env_prefix}_TIMEOUT_SEC"
    )
    connect = _positive_float(
        os.environ.get(f"{env_prefix}_CONNECT_TIMEOUT_SEC", str(DEFAULT_CONNECT_TIMEOUT)),
        f"{env_prefix}_CONNECT_TIMEOUT_SEC",
    )
    retries = _non_negative_int(os.environ.get(f"{env_prefix}_RETRIES", str(DEFAULT_RETRIES)), f"{env_prefix}_RETRIES")
    min_ratio = _ratio(os.environ.get(f"{env_prefix}_MIN_RATIO", str(DEFAULT_MIN_RATIO)), f"{env_prefix}_MIN_RATIO")
    reload_raw = os.environ.get(f"{env_prefix}_RELOAD_CMD", "").strip()
    reload_retries = _non_negative_int(
        os.environ.get(f"{env_prefix}_RELOAD_RETRIES", str(DEFAULT_RELOAD_RETRIES)),
        f"{env_prefix}_RELOAD_RETRIES",
        maximum=MAX_RELOAD_RETRIES,
    )
    reload_retry_delay = _non_negative_float(
        os.environ.get(f"{env_prefix}_RELOAD_RETRY_DELAY_SEC", str(DEFAULT_RELOAD_RETRY_DELAY_SEC)),
        f"{env_prefix}_RELOAD_RETRY_DELAY_SEC",
        maximum=MAX_RELOAD_RETRY_DELAY_SEC,
    )
    mail_raw = os.environ.get(f"{env_prefix}_MAIL_CMD", DEFAULT_MAIL_CMD).strip()
    alert_to = os.environ.get(f"{env_prefix}_ALERT_TO", "").strip()
    state_raw = os.environ.get(f"{env_prefix}_STATE_FILE", "").strip()
    state_file = Path(state_raw) if state_raw else path.parent / default_state_name
    url = args.url or os.environ.get(f"{env_prefix}_URL", default_url)
    _require_http_url(url)
    return FetchConfig(
        url=url,
        path=path,
        timeout_sec=timeout,
        connect_timeout_sec=connect,
        retries=retries,
        min_ratio=min_ratio,
        reload_cmd=tuple(shlex.split(reload_raw)) if reload_raw else (),
        mail_cmd=tuple(shlex.split(mail_raw)) if mail_raw else (),
        alert_to=alert_to,
        state_file=state_file,
        feed_label=feed_label,
        unit_name=unit_name,
        env_prefix=env_prefix,
        user_agent=user_agent,
        tmp_prefix=tmp_prefix,
        reload_retries=reload_retries,
        reload_retry_delay_sec=reload_retry_delay,
    )


def run_fetch(
    config: FetchConfig,
    *,
    dry_run: bool = False,
    fetch: Callable[[str, float], bytes] | None = None,
    reload: Callable[[tuple[str, ...]], None] | None = None,
    mail: Callable[[str, str], bool] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> FetchResult:
    """Download, validate, install. `fetch`/`reload`/`mail`/`sleep` are injectable for offline tests."""
    fetch_fn = fetch or (
        lambda url, timeout: _http_get(url, timeout, config.connect_timeout_sec, user_agent=config.user_agent)
    )
    reload_fn = reload or _run_reload
    mail_fn = mail or (lambda subject, body: _send_mail(config, subject, body))
    sleep_fn = sleep or time.sleep

    previous_size = config.path.stat().st_size if config.path.is_file() else 0
    body: bytes | None = None
    last_error = ""
    attempts = 1 + config.retries
    for attempt in range(1, attempts + 1):
        try:
            body = fetch_fn(config.url, config.timeout_sec)
            break
        except urllib.error.HTTPError as exc:
            # Most 4xx are permanent; 408/429 are transient (timeout / rate limit). 5xx is transient.
            if 400 <= exc.code < 500 and exc.code not in (408, 429):
                result = FetchResult(False, "FETCH_FAILED", f"HTTP {exc.code} for {config.url}")
                if not dry_run:
                    _handle_outage(config, result, mail_fn)
                return result
            last_error = f"transient HTTP {exc.code} attempt={attempt}/{attempts}"
            if attempt >= attempts:
                result = FetchResult(False, "FETCH_FAILED", last_error)
                if not dry_run:
                    _handle_outage(config, result, mail_fn)
                return result
            time.sleep(min(2 ** (attempt - 1), 8))
        except (*_TRANSIENT, urllib.error.URLError) as exc:
            last_error = f"transient fetch failure attempt={attempt}/{attempts}: {exc}"
            if attempt >= attempts:
                result = FetchResult(False, "FETCH_FAILED", last_error)
                if not dry_run:
                    _handle_outage(config, result, mail_fn)
                return result
            time.sleep(min(2 ** (attempt - 1), 8))
        except Exception as exc:  # permanent: unexpected failure from a custom fetch or decoder
            result = FetchResult(False, "FETCH_FAILED", f"fetch failed: {exc}")
            if not dry_run:
                _handle_outage(config, result, mail_fn)
            return result
    assert body is not None

    problem = validate_ads_rpz(body, previous_size=previous_size, min_ratio=config.min_ratio)
    if problem:
        result = FetchResult(False, "VALIDATE_FAILED", problem)
        if not dry_run:
            _handle_outage(config, result, mail_fn)
        return result

    if dry_run:
        # Dry-run must not touch outage state or send mail — only say the download would validate.
        return FetchResult(True, "DRY_RUN_OK", f"validated bytes={len(body)}", bytes_written=len(body))

    try:
        _atomic_install(config.path, body, tmp_prefix=config.tmp_prefix)
    except OSError as exc:
        result = FetchResult(False, "INSTALL_FAILED", f"could not install {config.path}: {exc}")
        _handle_outage(config, result, mail_fn)
        return result

    if config.reload_cmd:
        failure, attempts = _reload_with_retries(config, reload_fn, sleep_fn)
        if failure is not None:
            # File is already replaced; surface the reload failure but do not roll back (last good is the new file).
            result = FetchResult(
                False,
                "RELOAD_FAILED",
                f"installed but reload failed after {attempts} attempt(s): {failure}",
                bytes_written=len(body),
            )
            _handle_outage(config, result, mail_fn)
            return result

    if not _clear_outage(config):
        # Live file is already replaced; fail closed so a missing last_ok_epoch stamp is not silent.
        # Route through outage mail like other post-install failures — freshness can still look
        # healthy via the new file's mtime when no readable stamp exists.
        result = FetchResult(
            False,
            "STATE_FAILED",
            f"installed but could not write last_ok_epoch to {config.state_file}",
            bytes_written=len(body),
        )
        _handle_outage(config, result, mail_fn)
        return result
    return FetchResult(True, "UPDATED", f"path={config.path} bytes={len(body)}", bytes_written=len(body))


def validate_ads_rpz(body: bytes, *, previous_size: int, min_ratio: float) -> str | None:
    """Return a problem string, or None when the body is an acceptable ads RPZ."""
    if not body:
        return "download is empty"
    # A cut-off mid-line usually means no final newline after the last record.
    if not body.endswith((b"\n", b"\r\n")):
        return "download looks truncated (no trailing newline)"
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        return f"download is not UTF-8: {exc}"
    if previous_size > 0 and len(body) < previous_size * min_ratio:
        return (
            f"download is far smaller than the last good file "
            f"(got {len(body)} bytes, previous {previous_size}, min_ratio={min_ratio})"
        )
    has_soa = False
    has_ns = False
    owners: set[str] = set()
    saw_rr = False
    last_owner: str | None = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        # Keep leading whitespace so a blank-owner continuation (`  NS localhost.`) is visible.
        without_comment = raw.split(";", 1)[0].rstrip()
        if not without_comment.strip():
            continue
        line = without_comment.strip()
        directive_parts = line.split(None, 1)
        directive = directive_parts[0].upper()
        if directive == "$ORIGIN":
            parts = line.split()
            if len(parts) != 2:
                return f"line {lineno}: malformed $ORIGIN"
            origin_tok = parts[1]
            if origin_tok != "." and not _HOSTNAME_OK.match(origin_tok.rstrip(".")):
                return f"line {lineno}: malformed $ORIGIN"
            continue
        if directive == "$TTL":
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[0-9]+", parts[1]):
                return f"line {lineno}: malformed $TTL"
            continue
        if directive.startswith("$"):
            return f"line {lineno}: unknown directive {directive_parts[0]}"
        match = _RR_LINE.match(line)
        if match is None:
            return f"line {lineno}: only SOA, NS and CNAME . records are allowed"
        owner_tok = match.group("owner")
        rtype = match.group("rtype").upper()
        rdata = match.group("rdata").strip()
        # Blank owner (omitted token, as in HaGeZi `  NS localhost.`) reuses the previous owner.
        if owner_tok is None:
            if last_owner is None:
                return f"line {lineno}: blank owner with no previous owner to reuse"
            owner = last_owner
        else:
            owner = owner_tok.lower()
            if ".." in owner or not _OWNER_OK.match(owner):
                return f"line {lineno}: invalid owner {owner_tok}"
            last_owner = owner
        saw_rr = True
        if owner in owners and rtype == "CNAME":
            return f"line {lineno}: duplicate owner {owner}"
        if rtype == "CNAME":
            owners.add(owner)
            # Exact NXDOMAIN target only — rstrip(".") would turn ".." / "..." into "".
            if rdata != ".":
                return f"line {lineno}: CNAME must be . (NXDOMAIN), got {rdata}"
        elif rtype == "SOA":
            if has_soa:
                return f"line {lineno}: duplicate SOA"
            soa_problem = _soa_rdata_problem(rdata)
            if soa_problem:
                return f"line {lineno}: {soa_problem}"
            has_soa = True
        elif rtype == "NS":
            ns_problem = _ns_rdata_problem(rdata)
            if ns_problem:
                return f"line {lineno}: {ns_problem}"
            has_ns = True
    if not saw_rr:
        return "download has no SOA/NS/CNAME records"
    if not has_soa:
        return "download has no SOA"
    if not has_ns:
        return "download has no NS"
    return None


def _soa_rdata_problem(rdata: str) -> str | None:
    """SOA needs exactly mname, rname, and five unsigned integers (serial refresh retry expire minimum)."""
    parts = rdata.split()
    if len(parts) != 7:
        return f"SOA RDATA needs exactly mname rname and five timers, got {rdata}"
    mname, rname = parts[0], parts[1]
    if not _HOSTNAME_OK.match(mname) or not _HOSTNAME_OK.match(rname):
        return f"SOA mname/rname must be hostnames, got {rdata}"
    for token in parts[2:7]:
        if not re.fullmatch(r"[0-9]+", token):
            return f"SOA timers must be unsigned integers, got {rdata}"
    return None


def _ns_rdata_problem(rdata: str) -> str | None:
    parts = rdata.split()
    if len(parts) != 1 or not _HOSTNAME_OK.match(parts[0]):
        return f"NS RDATA must be one hostname, got {rdata}"
    return None


def main() -> int:
    try:
        args = build_arg_parser().parse_args()
        config = config_from_env(args)
    except ValueError as exc:
        print(f"ERROR: BAD_CONFIG {exc}", file=sys.stderr)
        return 2
    result = run_fetch(config, dry_run=args.dry_run)
    if result.ok:
        print(f"NOTE: {result.code} {result.detail}")
        return 0
    print(f"ERROR: {result.code} {result.detail}", file=sys.stderr)
    return 1


def _atomic_install(path: Path, body: bytes, *, tmp_prefix: str = ".ads-rpz-") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Temp file in the same directory so rename is atomic on the same filesystem.
    fd, tmp_name = tempfile.mkstemp(prefix=tmp_prefix, suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _http_get(
    url: str,
    timeout: float,
    connect_timeout: float,
    max_bytes: int = DEFAULT_MAX_BYTES,
    *,
    user_agent: str = "home-warden-rpz-ads-fetch/1",
) -> bytes:
    # urllib takes one timeout for connect+read; enforce a byte cap and re-bind the socket timeout each
    # chunk so a slow trickle cannot keep one blocking read alive past the overall deadline.
    effective = max(timeout, connect_timeout)
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": user_agent})
    with urllib.request.urlopen(request, timeout=effective) as response:
        chunks: list[bytes] = []
        total = 0
        deadline = time.monotonic() + effective
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"download exceeded {effective}s")
            _bind_response_timeout(response, remaining)
            chunk = response.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"download exceeds max size of {max_bytes} bytes")
            chunks.append(chunk)
        body = b"".join(chunks)
        _reject_incomplete_body(body, response.headers)
        return body


def _reject_incomplete_body(body: bytes, headers: object) -> None:
    """Refuse a truncated download when Content-Length is present and disagrees with the body size."""
    raw = None
    if headers is not None:
        getter = getattr(headers, "get", None)
        if callable(getter):
            raw = getter("Content-Length")
    if raw is None or raw == "":
        return
    try:
        expected = int(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid Content-Length {raw!r}") from exc
    if expected < 0:
        raise ValueError(f"invalid Content-Length {raw!r}")
    if len(body) != expected:
        raise ValueError(f"incomplete download: got {len(body)} bytes, Content-Length {expected}")


def _bind_response_timeout(response: object, timeout: float) -> None:
    """Tighten the response socket so one read cannot outrun the remaining overall deadline."""
    try:
        fp = getattr(response, "fp", None)
        raw = getattr(fp, "raw", None) if fp is not None else None
        sock = getattr(raw, "_sock", None) if raw is not None else None
        if sock is not None:
            sock.settimeout(max(timeout, 0.1))
    except (AttributeError, OSError, TypeError, ValueError):
        pass


def _non_negative_float(raw: str, name: str, *, maximum: float) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number from 0 to {maximum:g}, got {raw!r}") from exc
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} must be a number from 0 to {maximum:g}, got {raw!r}")
    return value


def _reload_with_retries(
    config: FetchConfig, reload_fn: Callable[[tuple[str, ...]], None], sleep_fn: Callable[[float], None]
) -> tuple[Exception | None, int]:
    """Run the reload; (the error of the last attempt or None once one succeeds, the attempts made).

    A reload that times out or exits non-zero is retried after a doubling pause: a recursor busy loading a large zone
    can miss one `rec_control` call and answer the next. Any other error (the command cannot be started at all, such
    as a missing `rec_control`) is not transient and ends the attempts at once. The budget is bounded: at most
    MAX_RELOAD_RETRIES retries, a first pause of at most MAX_RELOAD_RETRY_DELAY_SEC and no single pause above
    MAX_RELOAD_PAUSE_SEC, so the worst case is about ten minutes of reload attempts and pauses, and a recursor that
    stays down still ends in one RELOAD_FAILED outage mail instead of a hang.
    """
    failure: Exception | None = None
    total = config.reload_retries + 1
    for attempt in range(1, total + 1):
        try:
            reload_fn(config.reload_cmd)
            return None, attempt
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            failure = exc
        except Exception as exc:
            return exc, attempt
        if attempt < total:
            sleep_fn(min(config.reload_retry_delay_sec * (2 ** (attempt - 1)), MAX_RELOAD_PAUSE_SEC))
    return failure, total


def _run_reload(cmd: tuple[str, ...]) -> None:
    subprocess.run(cmd, check=True, timeout=60)


def _send_mail(config: FetchConfig, subject: str, body: str) -> bool:
    if not config.alert_to or not config.mail_cmd:
        return False
    host = short_hostname()
    message = email.message.EmailMessage()
    message["From"] = format_from_header(
        display_name=default_from_display_name(hostname=host),
        from_address=default_sendmail_from_address(),
    )
    message["To"] = config.alert_to
    message["Subject"] = subject
    message.set_content(with_provenance(body, host=host, subsystem="RPZ fetch", trigger="outage"))
    try:
        subprocess.run(
            config.mail_cmd,
            input=message.as_bytes(),
            check=True,
            timeout=30,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


_NOT_REPLACED_IMPACT = (
    "the live {label} file was not replaced. Whatever list the recursor already has loaded stays in effect (on the "
    "very first fetch there is none yet, so nothing is blocked from this feed). The list ages: the infrastructure "
    "health check marks it stale once it is older than RPZ_FEED_MAX_AGE_SEC (36 hours by default)."
)

# Per failure code: (what happened, impact, steps). Impact and steps depend on how far the run got. A step is
# (needs_admin, text): True when it needs root or sudo on the host or changes the host's settings, False for a
# read-only check.
_OUTAGE_ADVICE: dict[str, tuple[str, str, tuple[tuple[bool, str], ...]]] = {
    "FETCH_FAILED": (
        "The feed could not be downloaded, so nothing was changed.",
        _NOT_REPLACED_IMPACT,
        (
            (False, "Check that the feed URL still answers: curl --max-time 20 --connect-timeout 5 --head {url}"),
            (
                False,
                "A 4xx status usually means the feed moved. A timeout or connection error is usually this host's "
                "network or DNS, or the feed host being down: then there is nothing to fix here, wait for it.",
            ),
            (True, "If the feed was renamed, set {env_prefix}_URL in the unit's env file and start the unit again."),
        ),
    ),
    "VALIDATE_FAILED": (
        "The download arrived but was rejected (empty, truncated, malformed, or much smaller than the live file), "
        "so the live file was not replaced.",
        _NOT_REPLACED_IMPACT,
        (
            (
                False,
                "Fetch it by hand and compare sizes: f=$(mktemp) && curl --fail --location --max-time 60 "
                '--connect-timeout 5 --output "$f" {url} && wc --bytes "$f" {path}; rm -f "$f"',
            ),
            (
                False,
                "Upstream sometimes publishes a bad file and fixes it within hours: the next run recovers on its own.",
            ),
            (True, "Only if the feed really shrank on purpose: lower {env_prefix}_MIN_RATIO in the unit's env file."),
        ),
    ),
    "INSTALL_FAILED": (
        "The feed was downloaded and valid but could not be written, so the live file was not replaced.",
        _NOT_REPLACED_IMPACT,
        (
            (False, "Check free space and inodes: df --human-readable {directory}; df --inodes {directory}"),
            (
                False,
                "Check the directory's owner and mode: ls -ld {directory} (it should belong to the fetcher's account).",
            ),
            (
                True,
                "Check the setup for this feed's directory: sudo rpz-provision --check --rpz-dir {directory} (add "
                "--user NAME when the fetcher account is not rpz-fetch). Repair what it flags with --provision and "
                "the same options.",
            ),
        ),
    ),
    "RELOAD_FAILED": (
        "The new feed is installed, but the recursor could not be told to load it, so whether it is in use is "
        "unconfirmed.",
        "the new {label} file is on disk, but loading it is unconfirmed. If the recursor is running it keeps using "
        "the list it loaded before (none, on a first install), and if it is down nothing is answering at all. A "
        "recursor restart or the next successful run loads the new file. The infrastructure health check "
        "judges the feed's age from the last fully successful run when one is recorded, and then marks the feed "
        "stale once that is older than RPZ_FEED_MAX_AGE_SEC (36 hours by default); with no record it uses the new "
        "file's date and looks fresh, so do not rely on it to flag this.",
        (
            (False, "Is the recursor up? systemctl status pdns-recursor"),
            (
                True,
                "Run the reload command the fetcher used, as the account the unit runs as "
                "(see User= in: systemctl cat {unit}.service): {reload}",
            ),
            (
                True,
                "Run the provisioning check: sudo rpz-provision --check --rpz-dir {directory} (add --user NAME "
                "when the fetcher account is not rpz-fetch)",
            ),
        ),
    ),
    "STATE_FAILED": (
        "The new feed is installed (and reloaded, when a reload command is set), but the fetcher could not record "
        "the success, so the health check may report the feed as stale.",
        "the new {label} list is in place (and loaded, when a reload command is set). Only the record of the success "
        "is missing, so the infrastructure health check may judge the feed's age from the wrong time.",
        (
            (
                False,
                "Check that the fetcher can write the state file: ls -ld {state_file} {state_directory}",
            ),
            (False, "Check free space: df --human-readable {state_directory}"),
            (True, "Fix the owner or mode of the state file or its directory."),
        ),
    ),
}


def _outage_mail_body(config: FetchConfig, result: FetchResult) -> str:
    """Outage mail text: what failed, what still works, and what to do, not only the error code."""
    what, impact, steps = _OUTAGE_ADVICE.get(
        result.code,
        ("The fetch failed for a reason this message does not recognise.", "not known for this failure code.", ()),
    )
    fields = {
        "url": shlex.quote(config.url),
        "path": shlex.quote(str(config.path)),
        "directory": shlex.quote(str(config.path.parent)),
        "state_file": shlex.quote(str(config.state_file)),
        "state_directory": shlex.quote(str(config.state_file.parent)),
        "label": config.feed_label,
        "reload": shlex.join(config.reload_cmd) if config.reload_cmd else "(no reload command is set)",
        "unit": config.unit_name,
        "env_prefix": config.env_prefix,
    }
    anyone = [step.format(**fields) for needs_admin, step in steps if not needs_admin]
    anyone.append(
        f"Read what the unit logged: journalctl --unit={config.unit_name}.service --since='-1 day' --no-pager"
    )
    admin = [step.format(**fields) for needs_admin, step in steps if needs_admin]
    admin.append(f"Try again now: sudo systemctl start {config.unit_name}.service")
    lines = [
        f"{result.code}: {result.detail}",
        f"url={config.url}",
        f"path={config.path}",
        "",
        f"What happened: {what}",
        "",
        f"Impact: {impact.format(**fields)}",
        "",
        "Read-only checks (journalctl needs the adm or systemd-journal group, or root):",
    ]
    lines += [f"  - {step}" for step in anyone]
    lines += ["", "Needs an administrator (root or sudo on this host):"]
    lines += [f"  - {step}" for step in admin]
    lines += [
        "",
        "You get one mail per outage. The next run that succeeds clears it, and a later failure mails again. "
        "The timer keeps retrying on its own schedule.",
        "",
    ]
    return "\n".join(lines)


def _outage_mail_marker(config: FetchConfig) -> Path:
    """Sidecar beside the live feed when the configured state path cannot record mailed=true."""
    return config.path.parent / f".{config.path.name}.outage-mailed"


def _handle_outage(config: FetchConfig, result: FetchResult, mail_fn: Callable[[str, str], bool]) -> None:
    state = _load_state(config.state_file)
    # Retry mail when a prior attempt failed (mailed=false); only skip once a successful send is recorded.
    if state.get("outage") and state.get("mailed"):
        return
    marker = _outage_mail_marker(config)
    # STATE_FAILED (and any outage while state is unwritable) cannot persist mailed=true in
    # state_file; the sidecar next to the live path covers once-per-outage in that case.
    if marker.is_file():
        return
    subject = f"home-warden: {config.feed_label} RPZ fetch failing ({result.code})"
    body = _outage_mail_body(config, result)
    mailed = mail_fn(subject, body)
    payload: dict = {"outage": True, "mailed": mailed, "code": result.code}
    if "last_ok_epoch" in state:
        payload["last_ok_epoch"] = state["last_ok_epoch"]
    if _save_state(config.state_file, payload):
        marker.unlink(missing_ok=True)
        return
    if mailed:
        try:
            marker.write_text(f"{result.code}\n", encoding="utf-8")
            os.chmod(marker, 0o644)
        except OSError:
            pass


def _clear_outage(config: FetchConfig, *, now: float | None = None) -> bool:
    """Clear the outage flag and stamp `last_ok_epoch` so infra-health can see a successful install.

    Returns False when the state file could not be written.
    """
    state = _load_state(config.state_file)
    epoch = time.time() if now is None else now
    payload: dict = {"outage": False, "last_ok_epoch": epoch}
    if state.get("outage"):
        payload["recovered"] = True
    if not _save_state(config.state_file, payload):
        return False
    _outage_mail_marker(config).unlink(missing_ok=True)
    return True


def _load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(path: Path, data: dict) -> bool:
    """Atomically replace the state file so concurrent readers never see a truncated write.

    Mode is 0644 so the operator-run infra-health / web UI can read `last_ok_epoch` after a
    root-owned fetcher write (mkstemp defaults to 0600).
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = (json.dumps(data) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}-", suffix=".tmp", dir=str(path.parent))
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        return True
    except OSError:
        return False


def _positive_float(raw: str, name: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive number, got {raw!r}")
    return value


def _non_negative_int(raw: str, name: str, *, maximum: int | None = None) -> int:
    if not re.fullmatch(r"[0-9]+", raw):
        raise ValueError(f"{name} must be a non-negative integer, got {raw!r}")
    value = int(raw)
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be at most {maximum}, got {raw!r}")
    return value


def _ratio(raw: str, name: str) -> float:
    value = _positive_float(raw, name)
    if value > 1:
        raise ValueError(f"{name} must be between 0 and 1, got {raw!r}")
    return value


def _require_http_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"URL must be http(s) with a host, got {url!r}")


if __name__ == "__main__":
    sys.exit(main())
