"""Keep configured Cloudflare names pointed at this host's current public addresses (#337).

The same job as the operator's cloudflare-dns-updater cron: discover the WAN IPv4 (and, when enabled, one
stable global IPv6), and update each name's A and AAAA only when that address has changed. Settings live in
config.toml's `[dynamic_dns]` table. The last check is a JSON file under `$SCRATCH_DIR`. A name this job
owns must not also be declared in `dns/external.yml` (`conflicting_owned_names`).
"""

from __future__ import annotations

import datetime
import http.client
import ipaddress
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.catalog_checks import SyncResult
from app.catalog_health_settings import scratch_dir
from app.dns_address_set import sync_dns_address_set
from app.dns_cutover import take_snapshot, write_snapshot
from app.dns_declared import AUTO_TTL, TTL_MAX, TTL_MIN
from app.home_warden_config import config_path
from app.smtp_config import (
    SmtpConfigStorageError,
    _read_toml_dict,
    _read_toml_dict_strict,
    _str,
    _update_config,
    load_smtp_config,
    smtp_send_ready,
)
from app.smtp_service import SmtpConnectionParams, build_message, send_email, smtp_friendly_error
from app.timefmt import format_timestamp, to_utc_iso

DEFAULT_TTL = 120
DYNAMIC_DNS_TABLE = "dynamic_dns"
IPV4_FALLBACK_URL = "https://checkip.amazonaws.com"

_DADFAILED = 0x08
_DEPRECATED = 0x20
_HOSTNAME = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAX_FETCH_BYTES = 1_048_576
_MAX_NAMES = 32
_PROC_IF_INET6 = Path("/proc/net/if_inet6")
_QUIET_SYNC = frozenset({"created", "updated", "noop", "would-create", "would-update"})
_TEMPORARY = 0x01
_TENTATIVE = 0x40
_SKIP_FLAGS = _DADFAILED | _DEPRECATED | _TEMPORARY | _TENTATIVE


class DiscoveryError(RuntimeError):
    """A public address could not be discovered, or the sources disagreed."""


class DynamicDnsStorageError(RuntimeError):
    """config.toml exists but cannot be read or written safely."""


@dataclass(frozen=True)
class DiscoveredAddresses:
    ipv4: str
    ipv6: str | None
    ipv6_note: str
    ipv4_error: str = ""
    ipv6_error: str = ""


@dataclass(frozen=True)
class DynamicDnsConfig:
    enabled: bool = False
    ipv6: bool = True
    names: tuple[str, ...] = ()
    router_status_url: str = ""
    ttl: int = DEFAULT_TTL


@dataclass(frozen=True)
class DynamicDnsNameResult:
    a: str
    aaaa: str
    detail: str
    name: str


@dataclass(frozen=True)
class DynamicDnsState:
    checked_at: str
    enabled: bool
    error: str
    ipv4: str
    ipv6: str
    ipv6_note: str
    names: tuple[DynamicDnsNameResult, ...]
    ok: bool
    ttl: int
    alert_epoch: float = 0.0
    alerting: bool = False
    pending_recovery: bool = False
    snapshot_key: str = ""


@dataclass(frozen=True)
class DynamicDnsUpdate:
    enabled: bool
    ipv6: bool
    names: tuple[str, ...]
    router_status_url: str
    ttl: int


def conflicting_owned_names(names: tuple[str, ...] | list[str], owned: frozenset[str]) -> list[str]:
    """Declared names this job keeps current, sorted. Declared sync must not write them."""
    return sorted({name for name in names if name.strip().lower().rstrip(".") in owned})


def discover_addresses(
    config: DynamicDnsConfig,
    *,
    timeout: float,
    fetch: Callable[[str, float], str | None] | None = None,
    proc_if_inet6: Path | None = None,
) -> DiscoveredAddresses:
    """WAN IPv4, and one stable global IPv6 when `config.ipv6` is set.

    IPv4 comes from the optional router status URL and from `IPV4_FALLBACK_URL`. When both answer they must
    agree. IPv6 is read from `/proc/net/if_inet6` (or `proc_if_inet6`). A temporary, deprecated or tentative
    address is never published: none available leaves `ipv6` empty and explains why in `ipv6_note`, which is
    not a discovery failure. Failing to read the file, when IPv6 is enabled, is recorded in `ipv6_error` and
    does not block a successful IPv4 publish (and the reverse).
    """
    _require_positive_timeout(timeout)
    ipv4 = ""
    ipv4_error = ""
    try:
        ipv4 = discover_ipv4(config.router_status_url, timeout=timeout, fetch=fetch)
    except DiscoveryError as exc:
        ipv4_error = str(exc)
    if not config.ipv6:
        return DiscoveredAddresses(ipv4=ipv4, ipv6=None, ipv6_note="", ipv4_error=ipv4_error)
    ipv6: str | None = None
    ipv6_note = ""
    ipv6_error = ""
    try:
        text = _read_if_inet6(proc_if_inet6 or _PROC_IF_INET6)
        ipv6 = select_stable_ipv6(text)
        ipv6_note = "" if ipv6 else "no stable global IPv6 address; temporary addresses are not published"
    except DiscoveryError as exc:
        ipv6_error = str(exc)
    return DiscoveredAddresses(ipv4=ipv4, ipv6=ipv6, ipv6_note=ipv6_note, ipv4_error=ipv4_error, ipv6_error=ipv6_error)


def discover_ipv4(
    router_status_url: str,
    *,
    timeout: float,
    fetch: Callable[[str, float], str | None] | None = None,
) -> str:
    """The WAN IPv4. Raises DiscoveryError when nothing answers or the sources disagree."""
    getter = fetch or _fetch_text
    sources: dict[str, str] = {}
    size_error = ""

    def take(name: str, url: str, parse: Callable[[str], str | None]) -> None:
        nonlocal size_error
        try:
            body = getter(url, timeout)
        except DiscoveryError as exc:
            # An oversized response fails only that source; the other source can still supply an address.
            size_error = str(exc)
            return
        if not body:
            return
        address = parse(body)
        if address:
            sources[name] = address

    if router_status_url:
        take("router", router_status_url, _parse_router_ipv4)
    take(IPV4_FALLBACK_URL, IPV4_FALLBACK_URL, _plain_ipv4)
    if not sources:
        raise DiscoveryError(size_error or "no IPv4 discovery source returned an address")
    unique = set(sources.values())
    if len(unique) != 1:
        detail = ", ".join(f"{name}={address}" for name, address in sorted(sources.items()))
        raise DiscoveryError(f"IPv4 discovery sources disagree: {detail}")
    return unique.pop()


def dynamic_dns_state_path() -> Path:
    return Path(os.environ.get("DYNAMIC_DNS_STATE_FILE", str(scratch_dir() / "dynamic-dns-state.json")))


def load_dynamic_dns_config(path: Path | None = None) -> DynamicDnsConfig:
    """Stored settings, or the defaults when the table (or the file) is absent. A malformed file is the defaults."""
    data = _read_toml_dict(config_path(path))
    table = data.get(DYNAMIC_DNS_TABLE)
    if not isinstance(table, dict):
        return DynamicDnsConfig()
    return _config_from(table)


def load_dynamic_dns_config_strict(path: Path | None = None) -> DynamicDnsConfig:
    """Like `load_dynamic_dns_config`, but an unreadable file or a mistyped setting raises DynamicDnsStorageError."""
    try:
        data = _read_toml_dict_strict(config_path(path), "so whether dynamic DNS settings are saved is unknown")
    except SmtpConfigStorageError as exc:
        raise DynamicDnsStorageError(str(exc)) from exc
    if DYNAMIC_DNS_TABLE not in data:
        return DynamicDnsConfig()
    table = data.get(DYNAMIC_DNS_TABLE)
    if not isinstance(table, dict):
        raise DynamicDnsStorageError("[dynamic_dns] must be a table")
    try:
        return _config_from_strict(table)
    except ValueError as exc:
        raise DynamicDnsStorageError(str(exc)) from exc


def load_dynamic_dns_state(path: Path | None = None) -> DynamicDnsState | None:
    """The last check, or None when there is no state file yet.

    An unreadable or invalid state file raises DynamicDnsStorageError so the UI can say the last check is
    unavailable instead of pretending no check has run.
    """
    resolved = path or dynamic_dns_state_path()
    try:
        raw = resolved.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        raise DynamicDnsStorageError(f"could not read dynamic DNS state at {resolved}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DynamicDnsStorageError(f"dynamic DNS state at {resolved} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise DynamicDnsStorageError(f"dynamic DNS state at {resolved} must be a JSON object")
    names: list[DynamicDnsNameResult] = []
    raw_names = data.get("names")
    if isinstance(raw_names, list):
        for item in raw_names:
            if not isinstance(item, dict):
                continue
            names.append(
                DynamicDnsNameResult(
                    a=_json_str(item, "a"),
                    aaaa=_json_str(item, "aaaa"),
                    detail=_json_str(item, "detail"),
                    name=_json_str(item, "name"),
                )
            )
    return DynamicDnsState(
        alert_epoch=_json_float(data, "alert_epoch"),
        alerting=data.get("alerting") is True,
        checked_at=_json_str(data, "checked_at"),
        enabled=bool(data.get("enabled")),
        error=_json_str(data, "error"),
        ipv4=_json_str(data, "ipv4"),
        ipv6=_json_str(data, "ipv6"),
        ipv6_note=_json_str(data, "ipv6_note"),
        names=tuple(names),
        ok=bool(data.get("ok")),
        pending_recovery=data.get("pending_recovery") is True,
        snapshot_key=_json_str(data, "snapshot_key"),
        ttl=_json_int(data, "ttl"),
    )


def owned_names(path: Path | None = None) -> frozenset[str]:
    """Lowercased names the enabled job keeps current. Empty when the job is off or the table is missing.

    An unreadable file or a mistyped setting raises DynamicDnsStorageError, so a declared sync cannot assume
    nothing is owned.
    """
    config = load_dynamic_dns_config_strict(path)
    if not config.enabled:
        return frozenset()
    return frozenset(name.lower() for name in config.names)


def refused_owned_name(name: str) -> str | None:
    """Why another home-warden path must not write `name`, or None when this job does not own it.

    Raises DynamicDnsStorageError when the config cannot be read, so the caller cannot assume the name is free.
    """
    hits = conflicting_owned_names([name], owned_names())
    if not hits:
        return None
    return f"{hits[0]} is kept current by dynamic DNS; this command will not write it"


def run_dynamic_dns(
    config: DynamicDnsConfig,
    *,
    cf_headers: dict[str, str] | None,
    timeout: float,
    max_retries: int,
    state_path: Path | None = None,
    snapshot_dir: Path | None = None,
    dry_run: bool = False,
    fetch: Callable[[str, float], str | None] | None = None,
    proc_if_inet6: Path | None = None,
    alert_to: str | None = None,
    credentials_error: str | None = None,
    alerter: Callable[[str], bool] | None = None,
    now: float | None = None,
    resend_seconds: float = 6 * 3600,
) -> DynamicDnsState:
    """Discover, and update Cloudflare only when an address or the settings changed since the last ok check.

    `ok` is false only for a discovery failure, a missing credential when a write is needed, a snapshot that
    could not be taken, or a Cloudflare result of `failed`. Mail goes out when a failure starts, again after
    `resend_seconds` while it continues, and once when a later check succeeds. A snapshot is taken only when
    this run would publish something the last snapshot did not already cover. A dry run writes neither
    Cloudflare nor the state file, and sends no mail.
    """
    _require_positive_timeout(timeout)
    if not math.isfinite(resend_seconds) or resend_seconds < 0:
        raise ValueError(f"resend_seconds must be finite and >= 0, got {resend_seconds}")
    resolved_state = state_path or dynamic_dns_state_path()
    moment = time.time() if now is None else now
    notify = alerter or (lambda message: _alert(message, alert_to))
    try:
        previous = load_dynamic_dns_state(resolved_state)
    except DynamicDnsStorageError:
        # A corrupt state file must not block publishing; the next successful check replaces it.
        previous = None

    def finish(
        *,
        ipv4: str,
        ipv6: str,
        ipv6_note: str,
        names: tuple[DynamicDnsNameResult, ...],
        error: str,
        ok: bool,
        snapshot_key: str | None,
    ) -> DynamicDnsState:
        return _finish(
            config,
            previous=previous,
            resolved_state=resolved_state,
            dry_run=dry_run,
            notify=notify,
            now=moment,
            resend_seconds=resend_seconds,
            ipv4=ipv4,
            ipv6=ipv6,
            ipv6_note=ipv6_note,
            names=names,
            error=error,
            ok=ok,
            snapshot_key=snapshot_key,
        )

    if not config.enabled or not config.names:
        # Drop the snapshot key when the job releases ownership so a later re-add cannot skip
        # snapshotting an intervening change. Retries that still own names pass None to keep it.
        return finish(ipv4="", ipv6="", ipv6_note="", names=(), error="", ok=True, snapshot_key="")
    found = discover_addresses(config, timeout=timeout, fetch=fetch, proc_if_inet6=proc_if_inet6)
    discovery_errors = [text for text in (found.ipv4_error, found.ipv6_error if config.ipv6 else "") if text]
    usable = bool(found.ipv4) or (config.ipv6 and bool(found.ipv6))
    if not usable:
        return finish(
            ipv4=found.ipv4,
            ipv6=found.ipv6 or "",
            ipv6_note=found.ipv6_note,
            names=(),
            error="; ".join(discovery_errors) or found.ipv6_note or "no public address discovered",
            ok=False,
            snapshot_key=None,
        )

    if not discovery_errors and _can_skip(previous, found, config):
        unchanged = tuple(
            DynamicDnsNameResult(a="unchanged", aaaa=_aaaa_skip(config, found), detail="", name=name)
            for name in config.names
        )
        return finish(
            ipv4=found.ipv4,
            ipv6=found.ipv6 or "",
            ipv6_note=found.ipv6_note,
            names=unchanged,
            error="",
            ok=True,
            snapshot_key=None,
        )

    if cf_headers is None:
        return finish(
            ipv4=found.ipv4,
            ipv6=found.ipv6 or "",
            ipv6_note=found.ipv6_note,
            names=(),
            error=credentials_error or "no Cloudflare credentials configured",
            ok=False,
            snapshot_key=None,
        )

    key = _publish_key(config, found)
    if not dry_run and _needs_snapshot(previous, key):
        try:
            _snapshot(config.names, cf_headers, timeout, max_retries, snapshot_dir)
        except Exception as exc:
            return finish(
                ipv4=found.ipv4,
                ipv6=found.ipv6 or "",
                ipv6_note=found.ipv6_note,
                names=(),
                error=f"could not snapshot the current records, refusing to write: {exc}",
                ok=False,
                snapshot_key=None,
            )

    results = [
        _sync_name(name, found, config, cf_headers, timeout, max_retries, dry_run=dry_run) for name in config.names
    ]
    failed = [item for item in results if item.a == "failed" or item.aaaa == "failed"]
    error_parts = list(discovery_errors)
    error_parts.extend(f"{item.name}: {item.detail}" for item in failed)
    return finish(
        ipv4=found.ipv4,
        ipv6=found.ipv6 or "",
        ipv6_note=found.ipv6_note,
        names=tuple(results),
        error="; ".join(error_parts),
        ok=not error_parts,
        snapshot_key=key,
    )


def record_config_failure(
    error: str,
    *,
    state_path: Path | None = None,
    alert_to: str | None = None,
    resend_seconds: float = 6 * 3600,
) -> DynamicDnsState:
    """Persist a failed check and alert when `[dynamic_dns]` cannot be read for a scheduled run.

    DNS writes stay refused (there is no config to publish from). The next readable check can report recovery.
    """
    resolved = state_path or dynamic_dns_state_path()
    try:
        previous = load_dynamic_dns_state(resolved)
    except DynamicDnsStorageError:
        previous = None
    # enabled + a placeholder name so _alert_plan treats this as a monitored failure (recovery can still fire).
    config = DynamicDnsConfig(
        enabled=True,
        names=("(unreadable-config)",),
        ttl=previous.ttl if previous is not None else DEFAULT_TTL,
    )
    return _finish(
        config,
        previous=previous,
        resolved_state=resolved,
        dry_run=False,
        notify=lambda message: _alert(message, alert_to),
        now=time.time(),
        resend_seconds=resend_seconds,
        ipv4=previous.ipv4 if previous is not None else "",
        ipv6=previous.ipv6 if previous is not None else "",
        ipv6_note=previous.ipv6_note if previous is not None else "",
        names=(),
        error=error,
        ok=False,
        snapshot_key=None,
    )


def save_dynamic_dns_config(update: DynamicDnsUpdate, path: Path | None = None) -> DynamicDnsConfig:
    """Upsert `[dynamic_dns]`, preserving every other config.toml key. Raises ValueError for a bad setting."""
    config = DynamicDnsConfig(
        enabled=update.enabled,
        ipv6=update.ipv6,
        names=_normalize_names(update.names),
        router_status_url=_normalize_router_url(update.router_status_url),
        ttl=_normalize_ttl(update.ttl),
    )

    def upsert(data: dict[str, object]) -> bool:
        data[DYNAMIC_DNS_TABLE] = {
            "enabled": config.enabled,
            "ipv6": config.ipv6,
            "names": list(config.names),
            "router_status_url": config.router_status_url,
            "ttl": config.ttl,
        }
        return True

    try:
        _update_config(config_path(path), upsert)
    except SmtpConfigStorageError as exc:
        raise DynamicDnsStorageError(str(exc)) from exc
    return config


def select_stable_ipv6(proc_text: str) -> str | None:
    """The lexicographically first global IPv6 in a `/proc/net/if_inet6` listing that is not temporary,
    deprecated, tentative or DAD-failed. None when the listing has no such address."""
    chosen: list[str] = []
    for line in proc_text.splitlines():
        address = _stable_address(line)
        if address is not None:
            chosen.append(address)
    if not chosen:
        return None
    return sorted(chosen)[0]


def _aaaa_skip(config: DynamicDnsConfig, found: DiscoveredAddresses) -> str:
    if not config.ipv6 or not found.ipv6:
        return "skipped"
    return "unchanged"


def _alert(message: str, alert_to: str | None) -> bool:
    """Deliver `message`. True when it was mailed or, with nothing to mail through, written to stderr.

    False when sending was attempted and failed: the caller must not treat that notice as delivered.
    `message` of `recovered` is the one notice that a failing check has started succeeding. Never raises.
    """
    recovered = message == "recovered"
    subject = "home-warden dynamic DNS recovered" if recovered else "home-warden dynamic DNS check failed"
    text = "The dynamic DNS check is succeeding again." if recovered else message
    body = f"{text}\n\nChecked at {format_timestamp(to_utc_iso(datetime.datetime.now(datetime.timezone.utc)))}.\n"
    if not alert_to:
        print(f"dynamic-dns: ALERT (no DYNAMIC_DNS_ALERT_TO configured): {subject}\n{body}", file=sys.stderr)
        return True
    smtp = load_smtp_config()
    if not smtp_send_ready(smtp) or smtp is None:
        print(f"dynamic-dns: ALERT (SMTP not configured): {subject}\n{body}", file=sys.stderr)
        return True
    params = SmtpConnectionParams(
        from_address=smtp.from_address,
        host=smtp.host,
        mail_domain=smtp.mail_domain,
        password=smtp.password,
        port=smtp.port,
        username=smtp.username,
    )
    try:
        send_email(
            params,
            build_message(from_address=smtp.from_address, subject=subject, body=body, to_address=alert_to),
        )
    except Exception as exc:
        print(
            f"dynamic-dns: ALERT SEND FAILED ({smtp_friendly_error(exc, host=params.host)}): {subject}\n{body}",
            file=sys.stderr,
        )
        return False
    return True


def _alert_plan(
    previous: DynamicDnsState | None,
    *,
    ok: bool,
    error: str,
    now: float,
    resend_seconds: float,
    monitoring: bool,
) -> tuple[bool, float, bool, str | None]:
    """(alerting, alert_epoch, pending_recovery, message to send or None).

    A continuing failure stays quiet until the resend interval. A pending recovery notice is tracked
    separately from an active failure so a failed recovery email cannot suppress a later outage.
    Turning the job off is not a recovery: the failure flag is cleared and no mail is sent.
    """
    was = previous is not None and previous.alerting
    pending = previous is not None and previous.pending_recovery
    epoch = previous.alert_epoch if previous is not None else 0.0
    if not monitoring:
        return False, 0.0, False, None
    if ok:
        if was or pending:
            return False, 0.0, True, "recovered"
        return False, 0.0, False, None
    if was and not pending and now - epoch < resend_seconds:
        return True, epoch, False, None
    return True, now, False, error


def _bool(table: dict[str, object], key: str, default: bool) -> bool:
    value = table.get(key, default)
    return value if isinstance(value, bool) else default


def _can_skip(previous: DynamicDnsState | None, found: DiscoveredAddresses, config: DynamicDnsConfig) -> bool:
    if previous is None or not previous.ok or previous.error:
        return False
    if previous.ttl != config.ttl or not previous.enabled:
        return False
    if previous.ipv4 != found.ipv4 or previous.ipv6 != (found.ipv6 or ""):
        return False
    if tuple(item.name for item in previous.names) != config.names:
        return False
    return not any(item.a == "failed" or item.aaaa == "failed" for item in previous.names)


def _config_from_strict(table: dict[str, object]) -> DynamicDnsConfig:
    """Settings for a present `[dynamic_dns]` table. A wrong type or a bad name raises ValueError."""
    return DynamicDnsConfig(
        enabled=_strict_bool(table, "enabled", False),
        ipv6=_strict_bool(table, "ipv6", True),
        names=_strict_names(table),
        router_status_url=_strict_router(table),
        ttl=_strict_ttl(table),
    )


def _config_from(table: dict[str, object]) -> DynamicDnsConfig:
    ttl = table.get("ttl", DEFAULT_TTL)
    ttl_value = ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else DEFAULT_TTL
    if ttl_value != AUTO_TTL and not TTL_MIN <= ttl_value <= TTL_MAX:
        ttl_value = DEFAULT_TTL
    return DynamicDnsConfig(
        enabled=_bool(table, "enabled", False),
        ipv6=_bool(table, "ipv6", True),
        names=_names_from(table.get("names")),
        router_status_url=_str(table, "router_status_url"),
        ttl=ttl_value,
    )


def _family_status(result_status: str) -> str:
    """Map a Cloudflare sync status onto the check table.

    Anything other than a clean publish is a failure, including `manual` (a leftover record) and `skip`, so a later
    run does not treat it as unchanged.
    """
    if result_status in ("created", "updated"):
        return "updated"
    if result_status in ("would-create", "would-update"):
        return "would-update"
    if result_status == "noop":
        return "unchanged"
    return "failed"


def _fetch_text(url: str, timeout: float) -> str | None:
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read(_MAX_FETCH_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, http.client.HTTPException):
        return None
    if len(payload) > _MAX_FETCH_BYTES:
        raise DiscoveryError(f"response from {url} is larger than {_MAX_FETCH_BYTES} bytes")
    return payload.decode("utf-8", errors="replace")


def _finish(
    config: DynamicDnsConfig,
    *,
    previous: DynamicDnsState | None,
    resolved_state: Path,
    dry_run: bool,
    notify: Callable[[str], bool],
    now: float,
    resend_seconds: float,
    ipv4: str,
    ipv6: str,
    ipv6_note: str,
    names: tuple[DynamicDnsNameResult, ...],
    error: str,
    ok: bool,
    snapshot_key: str | None,
) -> DynamicDnsState:
    monitoring = config.enabled and bool(config.names)
    alerting, epoch, pending_recovery, message = _alert_plan(
        previous, ok=ok, error=error, now=now, resend_seconds=resend_seconds, monitoring=monitoring
    )
    if message is not None and not dry_run and not notify(message):
        # The notice was not delivered, so the next run tries it again instead of waiting out the resend interval.
        if ok:
            # Outage is closed (alerting=False) but recovery mail stays pending; a later failure alerts at once.
            alerting = False
            epoch = 0.0
            pending_recovery = True
        else:
            alerting = previous is not None and previous.alerting
            epoch = previous.alert_epoch if previous is not None else 0.0
            pending_recovery = False
    elif message == "recovered":
        pending_recovery = False
    kept_key = snapshot_key if snapshot_key is not None else (previous.snapshot_key if previous is not None else "")
    state = _state(
        config,
        alert_epoch=epoch,
        alerting=alerting,
        ipv4=ipv4,
        ipv6=ipv6,
        ipv6_note=ipv6_note,
        names=names,
        error=error,
        ok=ok,
        pending_recovery=pending_recovery,
        snapshot_key=kept_key,
    )
    _store(state, resolved_state, dry_run)
    return state


def _json_float(data: dict[str, object], key: str) -> float:
    value = data.get(key, 0.0)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value)


def _json_int(data: dict[str, object], key: str) -> int:
    value = data.get(key, DEFAULT_TTL)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return DEFAULT_TTL


def _json_str(data: dict[str, object], key: str) -> str:
    value = data.get(key, "")
    return value if isinstance(value, str) else ""


def _names_from(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ()
    names: list[str] = []
    for item in value:
        if not isinstance(item, str):
            continue
        try:
            name = _one_name(item)
        except ValueError:
            continue
        if name not in names:
            names.append(name)
    return tuple(names)


def _needs_snapshot(previous: DynamicDnsState | None, key: str) -> bool:
    """True when this publish is not already covered by the snapshot taken for `key`."""
    if previous is None or not previous.enabled:
        return True
    return previous.snapshot_key != key


def _normalize_names(names: tuple[str, ...]) -> tuple[str, ...]:
    if len(names) > _MAX_NAMES:
        raise ValueError(f"at most {_MAX_NAMES} names")
    normalized: list[str] = []
    for raw in names:
        name = _one_name(raw)
        if name not in normalized:
            normalized.append(name)
    return tuple(normalized)


def _normalize_router_url(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("router status URL must be an http or https URL")
    if parsed.username or parsed.password:
        raise ValueError("router status URL must not include a username or password")
    return text


def _normalize_ttl(ttl: int) -> int:
    """Cloudflare accepts automatic TTL (1) or 60–86400 on standard plans; reject 2–59 before saving."""
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise ValueError(f"ttl must be `1` (automatic) or a whole number from {TTL_MIN} to {TTL_MAX}")
    if ttl == AUTO_TTL or TTL_MIN <= ttl <= TTL_MAX:
        return ttl
    raise ValueError(f"ttl must be `1` (automatic) or a whole number from {TTL_MIN} to {TTL_MAX}, not {ttl}")


def _one_name(raw: str) -> str:
    name = raw.strip().lower().rstrip(".")
    labels = name.split(".")
    if len(labels) < 2 or len(name) > 253 or any(_HOSTNAME.fullmatch(label) is None for label in labels):
        raise ValueError(f"{raw!r} is not a DNS name")
    return name


def _parse_router_ipv4(body: str) -> str | None:
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return _plain_ipv4(body)
    if not isinstance(data, dict):
        return None
    wan = data.get("wan")
    if not isinstance(wan, dict):
        return None
    address = wan.get("localIpAddress")
    if not isinstance(address, str):
        return None
    return _plain_ipv4(address)


def _plain_ipv4(text: str) -> str | None:
    candidate = text.strip().split()[0] if text.strip() else ""
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if not isinstance(address, ipaddress.IPv4Address) or not address.is_global or address.is_multicast:
        return None
    return str(address)


def _require_positive_timeout(timeout: float) -> None:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be finite and positive, got {timeout}")


def _publish_key(config: DynamicDnsConfig, found: DiscoveredAddresses) -> str:
    """The addresses, TTL and names of one publish. A retry of the same publish needs no new snapshot."""
    return "\n".join((found.ipv4, found.ipv6 or "", str(config.ttl), *config.names))


def _read_if_inet6(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DiscoveryError(f"could not read IPv6 addresses from {path}: {exc}") from exc


def _snapshot(
    names: tuple[str, ...],
    cf_headers: dict[str, str],
    timeout: float,
    max_retries: int,
    snapshot_dir: Path | None,
) -> None:
    directory = snapshot_dir or (scratch_dir() / "dns-sync-snapshots")
    snapshot = take_snapshot([{"name": name, "server_name": name} for name in names], cf_headers, timeout, max_retries)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    write_snapshot(directory / f"{stamp}.json", snapshot)


def _stable_address(line: str) -> str | None:
    parts = line.split()
    if len(parts) < 5:
        return None
    raw, _index, _prefix, scope, flags = parts[:5]
    try:
        address = ipaddress.IPv6Address(bytes.fromhex(raw))
        scope_value = int(scope, 16)
        flag_value = int(flags, 16)
    except ValueError:
        return None
    if scope_value != 0 or not address.is_global or flag_value & _SKIP_FLAGS:
        return None
    return str(address)


def _state(
    config: DynamicDnsConfig,
    *,
    alert_epoch: float,
    alerting: bool,
    ipv4: str,
    ipv6: str,
    ipv6_note: str,
    names: tuple[DynamicDnsNameResult, ...],
    error: str,
    ok: bool,
    pending_recovery: bool,
    snapshot_key: str,
) -> DynamicDnsState:
    return DynamicDnsState(
        alert_epoch=alert_epoch,
        alerting=alerting,
        checked_at=to_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
        enabled=config.enabled,
        error=error,
        ipv4=ipv4,
        ipv6=ipv6,
        ipv6_note=ipv6_note,
        names=names,
        ok=ok,
        pending_recovery=pending_recovery,
        snapshot_key=snapshot_key,
        ttl=config.ttl,
    )


def _store(state: DynamicDnsState, path: Path, dry_run: bool) -> None:
    if not dry_run:
        _write_state(path, state)


def _strict_bool(table: dict[str, object], key: str, default: bool) -> bool:
    if key not in table:
        return default
    value = table[key]
    if isinstance(value, bool):
        return value
    raise ValueError(f"[dynamic_dns].{key} must be true or false")


def _strict_names(table: dict[str, object]) -> tuple[str, ...]:
    if "names" not in table:
        return ()
    value = table["names"]
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError("[dynamic_dns].names must be a list of names")
    return _normalize_names(tuple(value))


def _strict_router(table: dict[str, object]) -> str:
    if "router_status_url" not in table:
        return ""
    value = table["router_status_url"]
    if not isinstance(value, str):
        raise ValueError("[dynamic_dns].router_status_url must be a string")
    return _normalize_router_url(value)


def _strict_ttl(table: dict[str, object]) -> int:
    if "ttl" not in table:
        return DEFAULT_TTL
    value = table["ttl"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"ttl must be `1` (automatic) or a whole number from {TTL_MIN} to {TTL_MAX}")
    return _normalize_ttl(value)


def _sync_name(
    name: str,
    found: DiscoveredAddresses,
    config: DynamicDnsConfig,
    cf_headers: dict[str, str],
    timeout: float,
    max_retries: int,
    *,
    dry_run: bool,
) -> DynamicDnsNameResult:
    service = {"name": name, "server_name": name}
    if found.ipv4:
        a_result = sync_dns_address_set(
            name,
            service,
            [found.ipv4],
            cf_headers,
            timeout,
            max_retries,
            proxied=False,
            dry_run=dry_run,
            verify_resolution=not dry_run,
            verify_noop=not dry_run,
            ttl=config.ttl,
            allow_other_family=True,
        )
    else:
        a_result = SyncResult(name, "failed", found.ipv4_error or "no IPv4 address discovered")
    if found.ipv6_error and config.ipv6:
        aaaa_status = "failed"
        aaaa_detail = found.ipv6_error
        details = [text for text in (_trouble(a_result.status, a_result.detail), aaaa_detail) if text]
        return DynamicDnsNameResult(
            a=_family_status(a_result.status),
            aaaa=aaaa_status,
            detail="; ".join(details),
            name=name,
        )
    if not config.ipv6 or not found.ipv6:
        trouble = _trouble(a_result.status, a_result.detail)
        if trouble:
            detail = trouble
        elif config.ipv6:
            detail = found.ipv6_note
        else:
            detail = ""
        return DynamicDnsNameResult(a=_family_status(a_result.status), aaaa="skipped", detail=detail, name=name)
    aaaa_result = sync_dns_address_set(
        name,
        service,
        [found.ipv6],
        cf_headers,
        timeout,
        max_retries,
        proxied=False,
        dry_run=dry_run,
        verify_resolution=not dry_run,
        verify_noop=not dry_run,
        ttl=config.ttl,
        allow_other_family=True,
    )
    details = [
        text
        for text in (_trouble(a_result.status, a_result.detail), _trouble(aaaa_result.status, aaaa_result.detail))
        if text
    ]
    return DynamicDnsNameResult(
        a=_family_status(a_result.status),
        aaaa=_family_status(aaaa_result.status),
        detail="; ".join(details),
        name=name,
    )


def _trouble(status: str, detail: str) -> str | None:
    """The text to report when a sync status is not a clean publish, else None."""
    if status in _QUIET_SYNC:
        return None
    return detail or status


def _write_state(path: Path, state: DynamicDnsState) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {
        "alert_epoch": state.alert_epoch,
        "alerting": state.alerting,
        "checked_at": state.checked_at,
        "enabled": state.enabled,
        "error": state.error,
        "ipv4": state.ipv4,
        "ipv6": state.ipv6,
        "ipv6_note": state.ipv6_note,
        "names": [{"a": item.a, "aaaa": item.aaaa, "detail": item.detail, "name": item.name} for item in state.names],
        "ok": state.ok,
        "pending_recovery": state.pending_recovery,
        "snapshot_key": state.snapshot_key,
        "ttl": state.ttl,
    }
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)
    path.chmod(0o600)
