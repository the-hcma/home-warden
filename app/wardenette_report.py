"""What a host's home-wardenette reports to home-warden, and where the latest report of each host is kept (#383).

The report is the host's whole set of local checks. home-warden stores the newest one per host and
`app.infra_wardenette` turns it into infrastructure results, so the alert state, the recovery mail and the web page are
the existing ones.

Nothing in a report is trusted:

- The host comes from the client certificate (`host_from_client_dn`), never from the body, and a body that names another
  host is refused.
- Freshness is the time home-warden received the report. The sender's own `sent_at` is kept for display and never
  used to decide whether a host is alive, so a host with a wrong clock cannot look fresh or stale.
- Size, count and character limits bound what is stored and later shown; a check's `detail` is plain text.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = 1
MAX_BODY_BYTES = 256 * 1024
MAX_CHECKS = 500
MAX_DETAIL_CHARS = 500
MAX_ID_CHARS = 128
MIN_INTERVAL_SECONDS = 30
MAX_INTERVAL_SECONDS = 86400
STATUSES = ("ok", "fail", "skip")

LOCK_WAIT_SECONDS = 5.0
# A receive time outside this range is not a clock reading (it could not be shown as a date either).
MAX_RECEIVED_AT = 1e11
# A stored report this far ahead of a new one was stamped by a clock that has since been corrected: it is replaced.
CLOCK_STEP_SECONDS = 300.0
# A stamp this far ahead of now is treated as a bad clock, not as fresh.
FUTURE_SKEW_SEC = 300.0

CLIENT_DN_HEADER = "x-ssl-client-dn"
CLIENT_VERIFY_HEADER = "x-ssl-client-verify"
LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1"})

_HOST = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_CHECK_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@=+-]*")
_CERT_CN = re.compile(r"wardenette-([a-z0-9][a-z0-9-]{0,62})")


@dataclass(frozen=True)
class ReportedCheck:
    check_id: str
    detail: str
    status: str


@dataclass(frozen=True)
class Report:
    checks: tuple[ReportedCheck, ...]
    host: str
    interval_seconds: int
    received_at: float
    sent_at: str


def valid_host(host: str) -> bool:
    return _HOST.fullmatch(host) is not None


def valid_check_id(check_id: object) -> bool:
    """Whether `check_id` is an id a report may carry (the declared lists are held to the same rule)."""
    return isinstance(check_id, str) and len(check_id) <= MAX_ID_CHARS and _CHECK_ID.fullmatch(check_id) is not None


def host_from_client_dn(dn: str | None) -> str | None:
    """The host a client certificate speaks for: its common name must be `wardenette-<host>`.

    `dn` is nginx's `$ssl_client_s_dn` (RFC 2253, most specific RDN first). Anything else, including a name that is
    only similar, is no host; a DN with two common names is refused rather than guessed at.
    """
    if not dn:
        return None
    common_names = [part[3:] for part in _split_dn(dn) if part[:3].upper() == "CN="]
    if len(common_names) != 1:
        return None
    match = _CERT_CN.fullmatch(common_names[0])
    return match.group(1) if match else None


def identity_from_proxy(*, dn: str | None, peer: str | None, verify: str | None) -> str | None:
    """The reporting host, only when the TCP peer is loopback and nginx said the client certificate verified.

    A client can send the same headers. The backend is loopback-only and nginx overwrites both headers, so a request
    that did not come through that proxy, or whose certificate did not verify, names nobody.
    """
    if peer not in LOOPBACK_PEERS:
        return None
    if (verify or "").strip().upper() != "SUCCESS":
        return None
    return host_from_client_dn(dn)


def load_reports(directory: Path) -> tuple[dict[str, Report], dict[str, str]]:
    """The stored report of every host, and the reason for each file that could not be read.

    The problems are keyed by file name; `""` is the directory itself.
    """
    reports: dict[str, Report] = {}
    problems: dict[str, str] = {}
    try:
        names = sorted(p.name for p in directory.iterdir() if p.name.endswith(".json"))
    except FileNotFoundError:
        return reports, problems
    except OSError as e:
        return reports, {"": f"cannot read the reports directory: {e}"}
    for name in names:
        host = name[: -len(".json")]
        if not _HOST.fullmatch(host):
            problems[name] = "not a host report file name"
            continue
        try:
            reports[host] = _report_from_stored(host, json.loads((directory / name).read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError, RecursionError, OverflowError) as e:
            problems[name] = str(e) or type(e).__name__
    return reports, problems


def parse_report(raw: bytes, *, host: str, now: float) -> Report:
    """A validated report from the request body of `host` (as the certificate names it); ValueError on anything else."""
    if not _HOST.fullmatch(host):
        raise ValueError("not a valid host name")
    if len(raw) > MAX_BODY_BYTES:
        raise ValueError(f"the report is larger than {MAX_BODY_BYTES} bytes")
    try:
        data = json.loads(raw)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise ValueError(f"not JSON: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise ValueError("the report must be a JSON object")
    if data.get("schema") != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema {data.get('schema')!r}, expected {SCHEMA_VERSION}")
    if data.get("host") != host:
        raise ValueError("the report names a different host than its certificate")
    interval = data.get("interval_s")
    if isinstance(interval, bool) or not isinstance(interval, int):
        raise ValueError("interval_s must be an integer number of seconds")
    if not MIN_INTERVAL_SECONDS <= interval <= MAX_INTERVAL_SECONDS:
        raise ValueError(f"interval_s must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS}")
    sent_at = data.get("sent_at", "")
    if not isinstance(sent_at, str) or len(sent_at) > 40 or not _plain(sent_at):
        raise ValueError("sent_at must be a short text")
    checks_raw = data.get("checks")
    if not isinstance(checks_raw, list):
        raise ValueError("checks must be a list")
    if len(checks_raw) > MAX_CHECKS:
        raise ValueError(f"more than {MAX_CHECKS} checks")
    checks: list[ReportedCheck] = []
    seen: set[str] = set()
    for entry in checks_raw:
        check = _check_from_entry(entry)
        if check.check_id in seen:
            raise ValueError(f"check {check.check_id!r} appears twice")
        seen.add(check.check_id)
        checks.append(check)
    return Report(checks=tuple(checks), host=host, interval_seconds=interval, received_at=now, sent_at=sent_at)


def save_report(directory: Path, report: Report) -> bool:
    """Replace the host's stored report atomically (a reader sees the old file or the new one, never half of one).

    Writers of one directory exclude each other, and an older report never replaces a newer one: two requests in
    flight at once, in any order, leave the newest stored (False when this one was the older and was dropped). A stored
    report more than `CLOCK_STEP_SECONDS` ahead of this one was stamped before the server clock was corrected backwards,
    and is replaced so the host is not held as future-stamped until the old time comes round again.
    """
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_fd = os.open(directory / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        _lock(lock_fd)
        return _replace_if_newer(directory, report)
    finally:
        os.close(lock_fd)


def _lock(fd: int) -> None:
    """Take the directory lock, giving up after a few seconds instead of waiting on a stuck writer."""
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise OSError("the reports directory is locked by another writer") from None
            time.sleep(0.02)


def _replace_if_newer(directory: Path, report: Report) -> bool:
    try:
        current = _report_from_stored(report.host, json.loads((directory / f"{report.host}.json").read_text()))
        newer = current.received_at > report.received_at
        # A stored time ahead of the clock now was stamped before a backward correction; one the clock has reached is
        # a real report, and a request that was merely delayed must not roll it back.
        if newer and current.received_at <= time.time() + CLOCK_STEP_SECONDS:
            return False
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        pass
    payload = {
        "checks": [{"detail": c.detail, "id": c.check_id, "status": c.status} for c in report.checks],
        "interval_s": report.interval_seconds,
        "received_at": report.received_at,
        "sent_at": report.sent_at,
    }
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{report.host}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, directory / f"{report.host}.json")
        return True
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _check_from_entry(entry: object) -> ReportedCheck:
    if not isinstance(entry, dict):
        raise ValueError("each check must be an object")
    check_id = entry.get("id")
    if not valid_check_id(check_id) or not isinstance(check_id, str):
        raise ValueError(f"invalid check id {check_id!r}")
    status = entry.get("status")
    if status not in STATUSES:
        raise ValueError(f"check {check_id!r}: status must be one of {', '.join(STATUSES)}")
    detail = entry.get("detail", "")
    if not isinstance(detail, str) or len(detail) > MAX_DETAIL_CHARS or not _plain(detail):
        raise ValueError(f"check {check_id!r}: detail must be plain text of at most {MAX_DETAIL_CHARS} characters")
    return ReportedCheck(check_id=check_id, detail=detail, status=status)


def _plain(text: str) -> bool:
    return all(c == " " or (c.isprintable() and c not in "  ") for c in text)


def _report_from_stored(host: str, data: object) -> Report:
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    received_at = data.get("received_at")
    if isinstance(received_at, bool) or not isinstance(received_at, (int, float)):
        raise ValueError("no receive time")
    try:
        in_range = math.isfinite(received_at) and 0 <= received_at <= MAX_RECEIVED_AT
    except OverflowError:
        in_range = False
    if not in_range:
        raise ValueError("no receive time")
    interval = data.get("interval_s")
    if isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0:
        raise ValueError("no interval")
    entries = data.get("checks", [])
    if not isinstance(entries, list):
        raise ValueError("checks must be a list")
    checks = tuple(_check_from_entry(c) for c in entries)
    sent_at = data.get("sent_at", "")
    return Report(
        checks=checks,
        host=host,
        interval_seconds=interval,
        received_at=float(received_at),
        sent_at=sent_at if isinstance(sent_at, str) else "",
    )


def _split_dn(dn: str) -> list[str]:
    """RDNs of an RFC 2253 string, split on unescaped commas; a `+` multi-valued RDN is split too."""
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for c in dn:
        if escaped:
            current.append(c)
            escaped = False
        elif c == "\\":
            current.append(c)
            escaped = True
        elif c in ",+":
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(c)
    parts.append("".join(current).strip())
    return [p for p in parts if p]
