"""Keep configured Cloudflare names pointed at this host's current public addresses (#337).

The same job as the operator's cloudflare-dns-updater cron: discover the WAN IPv4 (and, when enabled, one
stable global IPv6), and update each name's A and AAAA only when that address has changed. Settings live in
config.toml's `[dynamic_dns]` table. The last check is a JSON file under `$SCRATCH_DIR`. A name this job
owns must not also be declared in `dns/external.yml` (`conflicting_owned_names`).
"""

from __future__ import annotations

import concurrent.futures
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
from dataclasses import dataclass, replace
from pathlib import Path

from app.catalog_checks import SyncResult
from app.catalog_health_settings import scratch_dir
from app.dns_address_set import sync_dns_address_set
from app.dns_cutover import take_snapshot, write_snapshot
from app.dns_declared import AUTO_TTL, TTL_MAX, TTL_MIN
from app.dynamic_dns_peer import PeerResult, parse_peer, resolve_peer_ipv6
from app.home_warden_config import config_path
from app.mail_identity import short_hostname, with_provenance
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
# Keep two hours of change times so the watcher's one-hour flap window is covered after a missed run.
HISTORY_KEEP_SEC = 7200.0
FAMILIES_A = "a"
FAMILIES_AAAA = "aaaa"
FAMILIES_BOTH = "both"
SOURCE_HOST = "host"
SOURCE_PEER = "peer"
IPV4_FALLBACK_URL = "https://checkip.amazonaws.com"

_DADFAILED = 0x08
_DEPRECATED = 0x20
_HOSTNAME = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAX_FETCH_BYTES = 1_048_576
_MAX_NAMES = 32
_MAX_PORT = 65535
_PEER_BUDGET = 90.0
_PEER_WORKERS = 8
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
    prefixes: tuple[str, ...] = ()


@dataclass(frozen=True)
class NameOptions:
    """Per-name choices that differ from the default of publishing A and AAAA from this host."""

    name: str
    families: str = FAMILIES_BOTH
    ipv6_peer: str = ""
    ipv6_peer_port: int = 0


@dataclass(frozen=True)
class _Target:
    """What one name publishes in one run."""

    name: str
    wants_a: bool
    wants_aaaa: bool
    fault: str = ""
    ipv6: str = ""
    note: str = ""
    peer: bool = False
    peer_key: str = ""
    peer_probed: bool = False
    source: str = ""


@dataclass(frozen=True)
class DynamicDnsConfig:
    enabled: bool = False
    ipv6: bool = True
    names: tuple[str, ...] = ()
    records: tuple[NameOptions, ...] = ()
    router_status_url: str = ""
    ttl: int = DEFAULT_TTL

    def options_for(self, name: str) -> NameOptions:
        for item in self.records:
            if item.name == name:
                return item
        return NameOptions(name=name)


@dataclass(frozen=True)
class DynamicDnsNameResult:
    a: str
    aaaa: str
    detail: str
    name: str
    # Added with #377; defaults keep state files written before it readable.
    ipv6: str = ""
    ipv6_source: str = ""
    # Added with #378: change times and how long a peer has been silent. Defaults keep older state files readable.
    changes: tuple[str, ...] = ()
    peer_checked: bool = False
    peer_key: str = ""
    peer_silent: bool = False
    peer_silent_since: str = ""
    # True when this check's Cloudflare call accepted a write, even if the result was later reported as failed.
    a_wrote: bool = False
    aaaa_wrote: bool = False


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
    # True once the job has run enabled with names. Stays true after a later switch-off so the watcher can tell an
    # accidental disable from a host that never adopted the job.
    adopted: bool = False


@dataclass(frozen=True)
class DynamicDnsUpdate:
    enabled: bool
    ipv6: bool
    names: tuple[str, ...]
    router_status_url: str
    ttl: int
    # None keeps the per-name options already saved for the names that remain.
    records: tuple[NameOptions, ...] | None = None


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
    prefixes: tuple[str, ...] = ()
    try:
        text = _read_if_inet6(proc_if_inet6 or _PROC_IF_INET6)
        ipv6 = select_stable_ipv6(text)
        prefixes = select_stable_prefixes(text)
        ipv6_note = "" if ipv6 else "no stable global IPv6 address; temporary addresses are not published"
    except DiscoveryError as exc:
        ipv6_error = str(exc)
    return DiscoveredAddresses(
        ipv4=ipv4,
        ipv6=ipv6,
        ipv6_note=ipv6_note,
        ipv4_error=ipv4_error,
        ipv6_error=ipv6_error,
        prefixes=prefixes,
    )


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
                    ipv6=_json_str(item, "ipv6"),
                    ipv6_source=_json_str(item, "ipv6_source"),
                    changes=_json_str_tuple(item, "changes"),
                    peer_checked=item.get("peer_checked") is True,
                    peer_key=_json_str(item, "peer_key"),
                    peer_silent=item.get("peer_silent") is True,
                    peer_silent_since=_json_str(item, "peer_silent_since"),
                    a_wrote=item.get("a_wrote") is True,
                    aaaa_wrote=item.get("aaaa_wrote") is True,
                )
            )
    enabled = bool(data.get("enabled"))
    # A file written before `adopted` existed counts as adopted only when it says the job was enabled. An explicit
    # false stays false, including an enabled run that listed no names and never published.
    if "adopted" in data:
        adopted = data.get("adopted") is True
    else:
        adopted = enabled
    return DynamicDnsState(
        adopted=adopted,
        alert_epoch=_json_float(data, "alert_epoch"),
        alerting=data.get("alerting") is True,
        checked_at=_json_str(data, "checked_at"),
        enabled=enabled,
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
    resolve_peer: Callable[..., PeerResult] | None = None,
) -> DynamicDnsState:
    """Discover, and update Cloudflare only when an address or the settings changed since the last ok check.

    `ok` is false only for a discovery failure, a missing credential when a write is needed, a snapshot that
    could not be taken, or a Cloudflare result of `failed`. Mail goes out when a failure starts, again after
    `resend_seconds` while it continues, and once when a later check succeeds. A snapshot is taken only when
    this run would publish something the last snapshot did not already cover. A dry run writes neither
    Cloudflare nor the state file, and sends no mail.

    A name publishes this host's address by default. A name with an `ipv6_peer` publishes that peer's address
    instead (`app.dynamic_dns_peer`), and a name's `families` limits it to A or AAAA. A peer that does not answer
    is not a failed check: its record is left alone and the reason is the name's detail.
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
    targets = _targets(config, found, resolve_peer=resolve_peer or resolve_peer_ipv6, timeout=timeout)
    wants_ipv4 = any(target.wants_a for target in targets)
    wants_ipv6 = any(target.wants_aaaa for target in targets)
    discovery_errors = [
        text for text in (found.ipv4_error if wants_ipv4 else "", found.ipv6_error if wants_ipv6 else "") if text
    ]
    # A name that publishes only AAAA has nothing else to fall back on, so no address because this host has no stable
    # one is a failure even if other names published. A peer name cannot be probed at all when this host has no
    # prefix to derive its address from, which is a host fault whether or not the name also publishes an A (the A
    # still publishes). A peer that simply does not answer, with a prefix available, is not a failure.
    # A probe that cannot run at all is a fault on this host too, whatever else the name publishes.
    discovery_errors.extend(f"{target.name}: {target.fault}" for target in targets if target.fault)
    if not found.ipv6_error:
        discovery_errors.extend(
            f"{target.name}: {target.note or found.ipv6_note}"
            for target in targets
            if target.wants_aaaa
            and not target.ipv6
            and ((target.peer and not found.prefixes) or (not target.peer and not target.wants_a))
        )
    # Names that only follow a peer that is not answering have nothing to publish, which is not a failed check. It
    # is one only while this host has a prefix to derive from and every AAAA name is a peer name: a missing prefix
    # or a host-sourced name with no address is a fault on this host, and stays a failure.
    only_quiet_peers = (
        not wants_ipv4
        and not discovery_errors
        and bool(found.prefixes)
        and any(target.peer for target in targets)
        and all(target.peer for target in targets if target.wants_aaaa)
    )
    usable = (wants_ipv4 and bool(found.ipv4)) or any(target.ipv6 for target in targets) or only_quiet_peers
    if not usable:
        return finish(
            ipv4=found.ipv4,
            ipv6=found.ipv6 or "",
            ipv6_note=found.ipv6_note,
            names=(),
            error="; ".join(discovery_errors)
            or found.ipv6_note
            or next((target.note for target in targets if target.note), "")
            or "no public address discovered",
            ok=False,
            snapshot_key=None,
        )

    if not discovery_errors and not any(target.wants_a or target.ipv6 for target in targets):
        return finish(
            ipv4=found.ipv4,
            ipv6=found.ipv6 or "",
            ipv6_note=found.ipv6_note,
            names=tuple(_unchanged_result(target) for target in targets),
            error="",
            ok=True,
            snapshot_key=None,
        )

    if not discovery_errors and _can_skip(previous, found, config, targets):
        unchanged = tuple(_unchanged_result(target) for target in targets)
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

    key = _publish_key(config, found, targets)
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
        _sync_name(target, found, config, cf_headers, timeout, max_retries, dry_run=dry_run) for target in targets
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
        # The config could not be read, so no name was released: keep the snapshot coverage as it was.
        snapshot_key=previous.snapshot_key if previous is not None else "",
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
    explicit = _normalize_records(update.records, config.names) if update.records is not None else None
    saved: list[tuple[NameOptions, ...]] = [()]

    def upsert(data: dict[str, object]) -> bool:
        existing = data.get(DYNAMIC_DNS_TABLE)
        # A save that does not mention the per-name options (the settings page) keeps those of the names that remain.
        kept = explicit if explicit is not None else _kept_records(existing, config.names)
        _check_records_need_ipv6(config.ipv6, kept)
        saved[0] = kept
        table: dict[str, object] = {
            "enabled": config.enabled,
            "ipv6": config.ipv6,
            "names": list(config.names),
            "router_status_url": config.router_status_url,
            "ttl": config.ttl,
        }
        if kept:
            table["records"] = {item.name: _record_table(item) for item in kept}
        data[DYNAMIC_DNS_TABLE] = table
        return True

    try:
        _update_config(config_path(path), upsert)
    except SmtpConfigStorageError as exc:
        raise DynamicDnsStorageError(str(exc)) from exc
    return replace(config, records=saved[0])


def select_stable_prefixes(proc_text: str) -> tuple[str, ...]:
    """The distinct /64 networks of this host's stable global IPv6 addresses (same filter as the address choice),
    sorted. A deprecated address after an ISP renumbering contributes no prefix."""
    networks: set[str] = set()
    for line in proc_text.splitlines():
        address = _stable_address(line)
        if address is not None:
            networks.add(str(ipaddress.IPv6Network((address, 64), strict=False)))
    return tuple(sorted(networks))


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


def _alert(message: str, alert_to: str | None) -> bool:
    """Deliver `message`. True when it was mailed or, with nothing to mail through, written to stderr.

    False when sending was attempted and failed: the caller must not treat that notice as delivered.
    `message` of `recovered` is the one notice that a failing check has started succeeding. Never raises.
    """
    recovered = message == "recovered"
    subject = "home-warden dynamic DNS recovered" if recovered else "home-warden dynamic DNS check failed"
    text = "The dynamic DNS check is succeeding again." if recovered else message
    body = f"{text}\n\nChecked at {format_timestamp(to_utc_iso(datetime.datetime.now(datetime.timezone.utc)))}.\n"
    body = with_provenance(
        body,
        host=short_hostname(),
        subsystem="dynamic DNS",
        trigger="recovered" if recovered else "check failed",
    )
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
            build_message(
                from_address=smtp.from_address,
                from_display_name=smtp.from_display_name,
                subject=subject,
                body=body,
                to_address=alert_to,
            ),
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


def _can_skip(
    previous: DynamicDnsState | None,
    found: DiscoveredAddresses,
    config: DynamicDnsConfig,
    targets: tuple[_Target, ...],
) -> bool:
    if previous is None or not previous.ok or previous.error:
        return False
    if previous.ttl != config.ttl or not previous.enabled:
        return False
    # An address only counts when some name publishes it: an A-only list ignores a change of this host's IPv6.
    if any(target.wants_a for target in targets) and previous.ipv4 != found.ipv4:
        return False
    if _uses_host_ipv6(targets) and previous.ipv6 != (found.ipv6 or ""):
        return False
    if tuple(item.name for item in previous.names) != config.names:
        return False
    if any(item.a == "failed" or item.aaaa == "failed" for item in previous.names):
        return False
    for item, target in zip(previous.names, targets, strict=True):
        # What was published for this name must be exactly what this run would publish, including which record
        # types, and the address each name's AAAA came from (a peer's address can change on its own).
        if (item.a == "skipped") == target.wants_a:
            return False
        # A state file from before #377 has no per-name address: it published this host's address when AAAA ran.
        published = item.ipv6 or (previous.ipv6 if item.aaaa != "skipped" else "")
        if (item.aaaa == "skipped") == bool(target.ipv6) or published != target.ipv6:
            return False
    return True


def _config_from_strict(table: dict[str, object]) -> DynamicDnsConfig:
    """Settings for a present `[dynamic_dns]` table. A wrong type or a bad name raises ValueError."""
    names = _strict_names(table)
    records = _records_strict(table, names)
    ipv6 = _strict_bool(table, "ipv6", True)
    _check_records_need_ipv6(ipv6, records)
    return DynamicDnsConfig(
        enabled=_strict_bool(table, "enabled", False),
        ipv6=ipv6,
        names=names,
        records=records,
        router_status_url=_strict_router(table),
        ttl=_strict_ttl(table),
    )


def _config_from(table: dict[str, object]) -> DynamicDnsConfig:
    ttl = table.get("ttl", DEFAULT_TTL)
    ttl_value = ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else DEFAULT_TTL
    if ttl_value != AUTO_TTL and not TTL_MIN <= ttl_value <= TTL_MAX:
        ttl_value = DEFAULT_TTL
    names = _names_from(table.get("names"))
    return DynamicDnsConfig(
        enabled=_bool(table, "enabled", False),
        ipv6=_bool(table, "ipv6", True),
        names=names,
        records=_records_from(table.get("records"), names),
        router_status_url=_str(table, "router_status_url"),
        ttl=ttl_value,
    )


def _configured_peer_key(config: DynamicDnsConfig, name: str) -> str:
    """The peer this name publishes now, or empty when it publishes none."""
    options = config.options_for(name)
    wants_aaaa = config.ipv6 and options.families in (FAMILIES_AAAA, FAMILIES_BOTH)
    if options.ipv6_peer and wants_aaaa:
        return f"{options.ipv6_peer}:{options.ipv6_peer_port}"
    return ""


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
    if snapshot_key is not None:
        kept_key = snapshot_key
    elif previous is not None and _key_names(previous.snapshot_key) == config.names:
        kept_key = previous.snapshot_key
    else:
        # The names this job owns changed since that snapshot was taken (or there was none), so a run that wrote
        # nothing must not let it count as covering a later publish: the next publish takes a fresh snapshot.
        kept_key = ""
    checked_at = to_utc_iso(datetime.datetime.now(datetime.timezone.utc))
    adopted = bool(previous.adopted) if previous is not None else False
    # The unreadable-config placeholder is not a real name list, so it must not mark the job adopted.
    if config.enabled and config.names and config.names != ("(unreadable-config)",):
        adopted = True
    # A pass that recorded no name result keeps flap and peer history, but does not republish the previous
    # A/AAAA statuses as this check's result. A disabled pass does the same, so turning the job back on inside
    # the flap window still sees the updates that already happened. An unreadable config keeps that history too.
    reused = False
    if not names and previous is not None and previous.names:
        names = _history_only(previous.names, config)
        reused = True
    state = _state(
        config,
        adopted=adopted,
        alert_epoch=epoch,
        alerting=alerting,
        checked_at=checked_at,
        ipv4=ipv4,
        ipv6=ipv6,
        ipv6_note=ipv6_note,
        names=_with_watch_history(names, previous, checked_at, count_updates=not reused),
        error=error,
        ok=ok,
        pending_recovery=pending_recovery,
        snapshot_key=kept_key,
    )
    _store(state, resolved_state, dry_run)
    return state


def _history_only(
    previous: tuple[DynamicDnsNameResult, ...],
    config: DynamicDnsConfig,
) -> tuple[DynamicDnsNameResult, ...]:
    """Keep flap and peer history from the last check, and drop that check's publish result.

    An unreadable config has no current name list, so every previous name and its peer clock are kept. A readable
    config keeps only the names it still lists, and keeps a peer clock only while that name still publishes the
    same peer. A disabled job publishes nothing, so its peer clock is cleared and turning the job back on starts
    a new one. Flap history is kept either way.
    """
    unreadable = config.names == ("(unreadable-config)",)
    keep = None if unreadable else set(config.names)
    kept: list[DynamicDnsNameResult] = []
    for item in previous:
        if keep is not None and item.name not in keep:
            continue
        peer_key = item.peer_key
        silent = item.peer_silent
        silent_since = item.peer_silent_since
        stopped = not unreadable and (not config.enabled or peer_key != _configured_peer_key(config, item.name))
        if stopped:
            peer_key = ""
            silent = False
            silent_since = ""
        kept.append(
            DynamicDnsNameResult(
                a="",
                aaaa="",
                detail="",
                name=item.name,
                changes=item.changes,
                peer_key=peer_key,
                peer_silent=silent,
                peer_silent_since=silent_since,
            )
        )
    return tuple(kept)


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


def _json_str_tuple(data: dict[str, object], key: str) -> tuple[str, ...]:
    value = data.get(key, ())
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str) and item)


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


def _key_names(key: str) -> tuple[str, ...]:
    """The names a publish key was made for: the lines after the addresses and TTL, up to the per-name options."""
    names: list[str] = []
    for line in key.split("\n")[3:]:
        if "=" in line:
            break
        names.append(line)
    return tuple(name for name in names if name)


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


def _check_records_need_ipv6(ipv6: bool, records: tuple[NameOptions, ...]) -> None:
    """With IPv6 off no AAAA is published, so a name that is AAAA only or follows a peer would publish nothing."""
    if ipv6:
        return
    for item in records:
        if item.families == FAMILIES_AAAA or item.ipv6_peer:
            raise ValueError(
                f"{item.name} publishes AAAA records, but IPv6 is turned off: turn IPv6 on, or change or clear that "
                "name's options (send `records` with PUT /settings/dynamic-dns, or edit [dynamic_dns.records])"
            )


def _kept_records(existing: object, names: tuple[str, ...]) -> tuple[NameOptions, ...]:
    """The saved options of the names that remain, validated strictly: a save that does not mention the options must
    refuse a saved entry it cannot read, not erase it and change how that name publishes. Entries of names that
    were removed from the list are dropped."""
    raw = existing.get("records") if isinstance(existing, dict) else None
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise ValueError("[dynamic_dns].records must be a table of names")
    found: dict[str, NameOptions] = {}
    for key, value in raw.items():
        name = _one_name(key)
        if name in names:
            found[name] = _option_from(name, value)
    return tuple(found[name] for name in names if name in found and found[name] != NameOptions(name=name))


def _normalize_records(records: tuple[NameOptions, ...], names: tuple[str, ...]) -> tuple[NameOptions, ...]:
    """Validated per-name options for `names`, in `names` order, without the ones that are all defaults."""
    found: dict[str, NameOptions] = {}
    for item in records:
        name = _one_name(item.name)
        if name not in names:
            raise ValueError(f"options were given for {name}, which is not in the list of names")
        found[name] = _option_from(
            name,
            {"families": item.families, "ipv6_peer": item.ipv6_peer, "ipv6_peer_port": item.ipv6_peer_port},
        )
    return tuple(found[name] for name in names if name in found and found[name] != NameOptions(name=name))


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


def _option_from(name: str, raw: object) -> NameOptions:
    """One name's options from a `[dynamic_dns.records."<name>"]` table. Raises ValueError for a bad setting."""
    if not isinstance(raw, dict):
        raise ValueError(f"the options for {name} must be a table")
    unknown = sorted(set(raw) - {"families", "ipv6_peer", "ipv6_peer_port"})
    if unknown:
        raise ValueError(f"unknown setting for {name}: {', '.join(unknown)}")
    families = raw.get("families", FAMILIES_BOTH)
    if not isinstance(families, str) or families.strip().lower() not in (FAMILIES_A, FAMILIES_AAAA, FAMILIES_BOTH):
        raise ValueError(f'families for {name} must be "a", "aaaa" or "both"')
    families = families.strip().lower()
    peer_text = raw.get("ipv6_peer", "")
    if not isinstance(peer_text, str):
        raise ValueError(f"ipv6_peer for {name} must be an IPv4 address or a MAC address")
    peer = parse_peer(peer_text)[1] if peer_text.strip() else ""
    port = raw.get("ipv6_peer_port", 0)
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= _MAX_PORT:
        raise ValueError(f"ipv6_peer_port for {name} must be a TCP port from 1 to {_MAX_PORT}")
    if port and not peer:
        raise ValueError(f"ipv6_peer_port for {name} needs ipv6_peer")
    if peer and families == FAMILIES_A:
        raise ValueError(f'ipv6_peer for {name} needs AAAA records, but its families is "a"')
    return NameOptions(name=name, families=families, ipv6_peer=peer, ipv6_peer_port=port)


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


def _record_table(item: NameOptions) -> dict[str, object]:
    """The settings of one name that differ from the defaults, as written to config.toml."""
    table: dict[str, object] = {}
    if item.families != FAMILIES_BOTH:
        table["families"] = item.families
    if item.ipv6_peer:
        table["ipv6_peer"] = item.ipv6_peer
    if item.ipv6_peer_port:
        table["ipv6_peer_port"] = item.ipv6_peer_port
    return table


def _records_from(raw: object, names: tuple[str, ...]) -> tuple[NameOptions, ...]:
    """Per-name options from config.toml, leniently: an entry that is not valid or names an unlisted name is
    dropped, like the other settings read for the timer."""
    if not isinstance(raw, dict):
        return ()
    found: dict[str, NameOptions] = {}
    for key, value in raw.items():
        try:
            name = _one_name(key)
            if name in names:
                found[name] = _option_from(name, value)
        except ValueError:
            continue
    return tuple(found[name] for name in names if name in found and found[name] != NameOptions(name=name))


def _records_strict(table: dict[str, object], names: tuple[str, ...]) -> tuple[NameOptions, ...]:
    if "records" not in table:
        return ()
    raw = table["records"]
    if not isinstance(raw, dict):
        raise ValueError("[dynamic_dns].records must be a table of names")
    found: dict[str, NameOptions] = {}
    for key, value in raw.items():
        name = _one_name(key)
        if name not in names:
            raise ValueError(f"[dynamic_dns.records] has settings for {name}, which is not in names")
        found[name] = _option_from(name, value)
    return tuple(found[name] for name in names if name in found and found[name] != NameOptions(name=name))


def _require_positive_timeout(timeout: float) -> None:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be finite and positive, got {timeout}")


def _publish_key(config: DynamicDnsConfig, found: DiscoveredAddresses, targets: tuple[_Target, ...]) -> str:
    """The addresses, TTL and names of one publish. A retry of the same publish needs no new snapshot."""
    # Names on the defaults (A and AAAA from this host) add nothing, so a key from before #377 still matches.
    custom = (
        f"{target.name}={int(target.wants_a)}{int(target.wants_aaaa)}{target.ipv6}"
        for target in targets
        if target.peer or not target.wants_a or (config.ipv6 and not target.wants_aaaa)
    )
    ipv4 = found.ipv4 if any(target.wants_a for target in targets) else ""
    ipv6 = found.ipv6 or "" if _uses_host_ipv6(targets) else ""
    return "\n".join((ipv4, ipv6, str(config.ttl), *config.names, *custom))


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
    adopted: bool,
    alert_epoch: float,
    alerting: bool,
    checked_at: str,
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
        adopted=adopted,
        alert_epoch=alert_epoch,
        alerting=alerting,
        checked_at=checked_at,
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


def _quiet_detail(target: _Target) -> str:
    """Why a name published no AAAA this run. For a peer it also says the record already in DNS was not touched, so
    a silent peer is never read as 'the record was removed or is now correct'."""
    if target.peer and target.note:
        return f"{target.note}; any existing AAAA record is left unchanged"
    return target.note


def _resolve_peers(
    wanted: list[tuple[str, int]],
    found: DiscoveredAddresses,
    *,
    resolve_peer: Callable[..., PeerResult],
    timeout: float,
) -> dict[tuple[str, int], PeerResult]:
    """Resolve each distinct peer once, a few at a time, so many silent peers cannot stretch one run past the
    timer's period (each unanswered probe waits a few seconds)."""
    if not wanted:
        return {}
    # One budget for all peers, well under the timer's period: a peer not reached in time is reported as a failure.
    deadline = time.monotonic() + _PEER_BUDGET

    def one(key: tuple[str, int]) -> PeerResult:
        return resolve_peer(key[0], prefixes=found.prefixes, timeout=timeout, port=key[1], deadline=deadline)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(_PEER_WORKERS, len(wanted))) as pool:
        return dict(zip(wanted, pool.map(one, wanted), strict=True))


def _sync_name(
    target: _Target,
    found: DiscoveredAddresses,
    config: DynamicDnsConfig,
    cf_headers: dict[str, str],
    timeout: float,
    max_retries: int,
    *,
    dry_run: bool,
) -> DynamicDnsNameResult:
    name = target.name
    service = {"name": name, "server_name": name}
    a_result: SyncResult | None = None
    if target.wants_a:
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
    a_status = _family_status(a_result.status) if a_result is not None else "skipped"
    a_trouble = _trouble(a_result.status, a_result.detail) if a_result is not None else None
    if target.wants_aaaa and found.ipv6_error:
        details = [text for text in (a_trouble, found.ipv6_error) if text]
        return DynamicDnsNameResult(
            a=a_status,
            aaaa="failed",
            detail="; ".join(details),
            name=name,
            peer_key=target.peer_key,
            a_wrote=bool(a_result is not None and a_result.wrote),
        )
    if not target.ipv6:
        if target.peer and target.wants_aaaa:
            # Keep both: why the A failed, and why the AAAA was left alone.
            detail = "; ".join(text for text in (a_trouble, _quiet_detail(target)) if text)
        elif a_trouble:
            detail = a_trouble
        elif target.wants_aaaa:
            detail = _quiet_detail(target)
        else:
            detail = ""
        return DynamicDnsNameResult(
            a=a_status,
            aaaa="skipped",
            detail=detail,
            name=name,
            peer_checked=_peer_seen(target),
            peer_key=target.peer_key,
            peer_silent=_peer_seen(target),
            a_wrote=bool(a_result is not None and a_result.wrote),
        )
    aaaa_result = sync_dns_address_set(
        name,
        service,
        [target.ipv6],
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
    details = [text for text in (a_trouble, _trouble(aaaa_result.status, aaaa_result.detail)) if text]
    return DynamicDnsNameResult(
        a=a_status,
        aaaa=_family_status(aaaa_result.status),
        detail="; ".join(details),
        name=name,
        ipv6=target.ipv6,
        ipv6_source=target.source,
        peer_checked=_peer_seen(target),
        peer_key=target.peer_key,
        a_wrote=bool(a_result is not None and a_result.wrote),
        aaaa_wrote=aaaa_result.wrote,
    )


def _targets(
    config: DynamicDnsConfig,
    found: DiscoveredAddresses,
    *,
    resolve_peer: Callable[..., PeerResult],
    timeout: float,
) -> tuple[_Target, ...]:
    """What each configured name should publish this run. Peers are resolved once per distinct peer."""
    wanted: list[tuple[str, int]] = []
    for name in config.names:
        options = config.options_for(name)
        key = (options.ipv6_peer, options.ipv6_peer_port)
        wants_aaaa = config.ipv6 and options.families in (FAMILIES_AAAA, FAMILIES_BOTH)
        if options.ipv6_peer and wants_aaaa and not found.ipv6_error and key not in wanted:
            wanted.append(key)
    resolved = _resolve_peers(wanted, found, resolve_peer=resolve_peer, timeout=timeout)
    targets: list[_Target] = []
    for name in config.names:
        options = config.options_for(name)
        wants_a = options.families in (FAMILIES_A, FAMILIES_BOTH)
        wants_aaaa = config.ipv6 and options.families in (FAMILIES_AAAA, FAMILIES_BOTH)
        peer_key = f"{options.ipv6_peer}:{options.ipv6_peer_port}" if options.ipv6_peer and wants_aaaa else ""
        if not wants_aaaa:
            targets.append(_Target(name=name, wants_a=wants_a, wants_aaaa=False))
        elif options.ipv6_peer and found.ipv6_error:
            # The host's addresses could not be read, so there is no prefix to derive from; _sync_name reports it.
            targets.append(_Target(name=name, peer_key=peer_key, wants_a=wants_a, wants_aaaa=True, peer=True))
        elif options.ipv6_peer:
            result = resolved[(options.ipv6_peer, options.ipv6_peer_port)]
            source = SOURCE_PEER if result.address else ""
            targets.append(
                _Target(
                    name=name,
                    wants_a=wants_a,
                    wants_aaaa=True,
                    fault=result.note if result.failed else "",
                    ipv6=result.address,
                    note=result.note,
                    peer=True,
                    peer_key=peer_key,
                    peer_probed=_peer_probed(result),
                    source=source,
                )
            )
        else:
            targets.append(
                _Target(
                    name=name,
                    wants_a=wants_a,
                    wants_aaaa=True,
                    ipv6=found.ipv6 or "",
                    note=found.ipv6_note,
                    source=SOURCE_HOST if found.ipv6 else "",
                )
            )
    return tuple(targets)


def _peer_probed(result: PeerResult) -> bool:
    """True when this result came from a probe, including a stub that only says the peer did not answer."""
    if result.probed or result.address:
        return True
    if result.failed:
        return False
    note = result.note
    return not ("no stable global IPv6 prefix" in note or "not known yet" in note or "was not probed" in note)


def _peer_seen(target: _Target) -> bool:
    return bool(target.peer and target.wants_aaaa and target.peer_probed and not target.fault)


def _trouble(status: str, detail: str) -> str | None:
    """The text to report when a sync status is not a clean publish, else None."""
    if status in _QUIET_SYNC:
        return None
    return detail or status


def _unchanged_result(target: _Target) -> DynamicDnsNameResult:
    # A peer that did not answer keeps its reason visible on every run; a host-sourced note stays state-level.
    detail = _quiet_detail(target) if target.peer and target.wants_aaaa and not target.ipv6 else ""
    return DynamicDnsNameResult(
        a="unchanged" if target.wants_a else "skipped",
        aaaa="unchanged" if target.ipv6 else "skipped",
        detail=detail,
        name=target.name,
        ipv6=target.ipv6,
        ipv6_source=target.source,
        peer_checked=_peer_seen(target),
        peer_key=target.peer_key,
        peer_silent=bool(_peer_seen(target) and not target.ipv6),
    )


def _epoch_of(text: str) -> float | None:
    try:
        return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _uses_host_ipv6(targets: tuple[_Target, ...]) -> bool:
    """True when some name publishes this host's own IPv6 address, as opposed to a peer's or none."""
    return any(target.wants_aaaa and not target.peer for target in targets)


def _with_watch_history(
    names: tuple[DynamicDnsNameResult, ...],
    previous: DynamicDnsState | None,
    checked_at: str,
    *,
    count_updates: bool = True,
) -> tuple[DynamicDnsNameResult, ...]:
    """Carry each name's recent change times and peer-silence start into this check's result."""
    prior = {item.name: item for item in previous.names} if previous is not None else {}
    now = _epoch_of(checked_at)
    kept: list[DynamicDnsNameResult] = []
    for item in names:
        old = prior.get(item.name)
        changes = list(old.changes) if old is not None else []
        # Each family update is its own record change, so an A and an AAAA update in one run count as two.
        if count_updates and (item.a == "updated" or item.a_wrote):
            changes.append(checked_at)
        if count_updates and (item.aaaa == "updated" or item.aaaa_wrote):
            changes.append(checked_at)
        if now is not None:
            kept_changes: list[str] = []
            for stamp in changes:
                parsed = _epoch_of(stamp)
                if parsed is not None and now - parsed <= HISTORY_KEEP_SEC:
                    kept_changes.append(stamp)
            changes = kept_changes
        # A probe that could not run is not an answer: do not present the last probe as this check's result.
        # A result that names no peer is a name that does not publish one now, so its silence clock is cleared.
        # A probe that could not run keeps the peer on the result itself.
        checked = item.peer_checked
        silent = item.peer_silent
        silent_since = ""
        peer_key = item.peer_key
        same_peer = old is not None and peer_key != "" and peer_key == old.peer_key
        if not peer_key:
            silent = False
        elif not checked and old is not None and same_peer:
            silent = old.peer_silent
            silent_since = old.peer_silent_since
        elif silent:
            if old is not None and old.peer_silent and same_peer and old.peer_silent_since:
                silent_since = old.peer_silent_since
            else:
                silent_since = checked_at
        kept.append(
            replace(
                item,
                changes=tuple(changes),
                peer_checked=checked,
                peer_key=peer_key,
                peer_silent=silent,
                peer_silent_since=silent_since,
            )
        )
    return tuple(kept)


def _write_state(path: Path, state: DynamicDnsState) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {
        "adopted": state.adopted,
        "alert_epoch": state.alert_epoch,
        "alerting": state.alerting,
        "checked_at": state.checked_at,
        "enabled": state.enabled,
        "error": state.error,
        "ipv4": state.ipv4,
        "ipv6": state.ipv6,
        "ipv6_note": state.ipv6_note,
        "names": [
            {
                "a": item.a,
                "aaaa": item.aaaa,
                "changes": list(item.changes),
                "detail": item.detail,
                "ipv6": item.ipv6,
                "ipv6_source": item.ipv6_source,
                "name": item.name,
                "peer_checked": item.peer_checked,
                "peer_key": item.peer_key,
                "peer_silent": item.peer_silent,
                "peer_silent_since": item.peer_silent_since,
                "a_wrote": item.a_wrote,
                "aaaa_wrote": item.aaaa_wrote,
            }
            for item in state.names
        ],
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
