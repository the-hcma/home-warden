"""Run this host's declared local checks and send the report to home-warden (#382, #383)."""

from __future__ import annotations

import datetime
import http.client
import json
import os
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from app.mail_identity import short_hostname
from app.timefmt import to_utc_iso
from app.wardenette_checks import clip_detail, load_checks, run_checks
from app.wardenette_report import (
    MAX_BODY_BYTES,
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
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        if len(body) > MAX_BODY_BYTES:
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


_MAX_TCP_PORT = 65535


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        del args, kwargs
        return None


class _SendError(Exception):
    pass


def _checks_path(host: str) -> Path | None:
    override = os.environ.get("HOME_WARDENETTE_CHECKS", "")
    if override:
        path = Path(override)
        if not path.is_file():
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
        path = Path(root) / "hosts" / host / "home-wardenette" / "checks.yml"
        if path.is_file():
            return path
    return None


def _host() -> str:
    host = os.environ.get("HOME_WARDENETTE_HOST", "") or short_hostname()
    host = host.split(".")[0].lower()
    if not valid_host(host):
        raise _ConfigError(f"not a valid host name: {host!r}")
    return host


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
    request = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context),
        _NoRedirect,
    )
    try:
        # The URL was required to be https above, so this cannot open a file: or custom scheme.
        # Redirects are refused: urllib would turn the POST into a GET, and a later 204 would look like success.
        with opener.open(request, timeout=READ_TIMEOUT) as response:
            if response.status != 204:
                raise _SendError(f"home-warden answered {response.status}")
    except urllib.error.HTTPError as exc:
        raise _SendError(f"home-warden answered {exc.code}") from exc
    except (
        urllib.error.URLError,
        TimeoutError,
        socket.timeout,
        ssl.SSLError,
        OSError,
        ValueError,
        http.client.HTTPException,
    ) as exc:
        raise _SendError(f"the report was not sent: {exc}") from exc


def _https_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    return port is None or 1 <= port <= _MAX_TCP_PORT
