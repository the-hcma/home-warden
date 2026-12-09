"""Keep configured Cloudflare names pointed at this host's current public addresses (#337).

The same job as the operator's cloudflare-dns-updater cron: discover the WAN IPv4 (and, when enabled, one
stable global IPv6), and update each name's A and AAAA only when that address has changed. Settings live in
config.toml's `[dynamic_dns]` table. The last check is a JSON file under `$SCRATCH_DIR`. A name this job
owns must not also be declared in `dns/external.yml` (`conflicting_owned_names`).
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import re
import smtplib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.catalog_health_settings import scratch_dir
from app.dns_address_set import sync_dns_address_set
from app.dns_cutover import take_snapshot, write_snapshot
from app.home_warden_config import config_path
from app.smtp_config import (
    SmtpConfigStorageError,
    _read_toml_dict,
    _read_toml_dict_strict,
    _str,
    _write_toml_dict,
    load_smtp_config,
    smtp_send_ready,
)
from app.smtp_service import SmtpConnectionParams, build_message, send_email
from app.timefmt import format_timestamp, to_utc_iso

DEFAULT_TTL = 120
DYNAMIC_DNS_TABLE = "dynamic_dns"
IPV4_FALLBACK_URL = "https://checkip.amazonaws.com"

_DADFAILED = 0x08
_DEPRECATED = 0x20
_HOSTNAME = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAX_NAMES = 32
_PROC_IF_INET6 = Path("/proc/net/if_inet6")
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


@dataclass(frozen=True)
class DynamicDnsUpdate:
    enabled: bool
    ipv6: bool
    names: tuple[str, ...]
    router_status_url: str
    ttl: int


def conflicting_owned_names(names: tuple[str, ...] | list[str], owned: frozenset[str]) -> list[str]:
    """Declared names this job keeps current, sorted. Declared sync must not write them."""
    return sorted({name for name in names if name.lower() in owned})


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
    not a discovery failure. Failing to read the file, when IPv6 is enabled, is.
    """
    if timeout <= 0:
        raise ValueError(f"timeout must be positive, got {timeout}")
    ipv4 = discover_ipv4(config.router_status_url, timeout=timeout, fetch=fetch)
    if not config.ipv6:
        return DiscoveredAddresses(ipv4=ipv4, ipv6=None, ipv6_note="")
    text = _read_if_inet6(proc_if_inet6 or _PROC_IF_INET6)
    ipv6 = select_stable_ipv6(text)
    note = "" if ipv6 else "no stable global IPv6 address; temporary addresses are not published"
    return DiscoveredAddresses(ipv4=ipv4, ipv6=ipv6, ipv6_note=note)


def discover_ipv4(
    router_status_url: str,
    *,
    timeout: float,
    fetch: Callable[[str, float], str | None] | None = None,
) -> str:
    """The WAN IPv4. Raises DiscoveryError when nothing answers or the sources disagree."""
    getter = fetch or _fetch_text
    sources: dict[str, str] = {}
    if router_status_url:
        body = getter(router_status_url, timeout)
        address = _parse_router_ipv4(body) if body else None
        if address:
            sources["router"] = address
    body = getter(IPV4_FALLBACK_URL, timeout)
    if body:
        address = _plain_ipv4(body)
        if address:
            sources[IPV4_FALLBACK_URL] = address
    if not sources:
        raise DiscoveryError("no IPv4 discovery source returned an address")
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
    """Like `load_dynamic_dns_config`, but an unreadable config.toml raises DynamicDnsStorageError."""
    try:
        data = _read_toml_dict_strict(config_path(path), "so whether dynamic DNS settings are saved is unknown")
    except SmtpConfigStorageError as exc:
        raise DynamicDnsStorageError(str(exc)) from exc
    table = data.get(DYNAMIC_DNS_TABLE)
    if not isinstance(table, dict):
        return DynamicDnsConfig()
    return _config_from(table)


def load_dynamic_dns_state(path: Path | None = None) -> DynamicDnsState | None:
    """The last check, or None when there is no readable state file."""
    resolved = path or dynamic_dns_state_path()
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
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
        checked_at=_json_str(data, "checked_at"),
        enabled=bool(data.get("enabled")),
        error=_json_str(data, "error"),
        ipv4=_json_str(data, "ipv4"),
        ipv6=_json_str(data, "ipv6"),
        ipv6_note=_json_str(data, "ipv6_note"),
        names=tuple(names),
        ok=bool(data.get("ok")),
        ttl=_json_int(data, "ttl"),
    )


def owned_names(path: Path | None = None) -> frozenset[str]:
    """Lowercased names the enabled job keeps current. Empty when the job is off or the file cannot be read.

    A missing table is empty. An unreadable file raises, so a declared sync cannot assume nothing is owned.
    """
    config = load_dynamic_dns_config_strict(path)
    if not config.enabled:
        return frozenset()
    return frozenset(name.lower() for name in config.names)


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
    alerter: Callable[[str], None] | None = None,
) -> DynamicDnsState:
    """Discover, and update Cloudflare only when an address or the settings changed since the last ok check.

    Exit-style: `ok` is false only for a discovery failure, a missing credential when a write is needed, a
    snapshot that could not be taken, or a Cloudflare result of `failed`. Unchanged and updated are success
    and do not alert. A dry run writes neither Cloudflare nor the state file.
    """
    if timeout <= 0:
        raise ValueError(f"timeout must be positive, got {timeout}")
    resolved_state = state_path or dynamic_dns_state_path()
    notify = alerter or (lambda message: _alert(message, alert_to))
    if not config.enabled:
        state = _state(config, ipv4="", ipv6="", ipv6_note="", names=(), error="", ok=True)
        _store(state, resolved_state, dry_run)
        return state
    if not config.names:
        state = _state(config, ipv4="", ipv6="", ipv6_note="", names=(), error="", ok=True)
        _store(state, resolved_state, dry_run)
        return state
    try:
        found = discover_addresses(config, timeout=timeout, fetch=fetch, proc_if_inet6=proc_if_inet6)
    except DiscoveryError as exc:
        state = _state(config, ipv4="", ipv6="", ipv6_note="", names=(), error=str(exc), ok=False)
        _store(state, resolved_state, dry_run)
        if not dry_run:
            notify(str(exc))
        return state

    previous = load_dynamic_dns_state(resolved_state)
    if _can_skip(previous, found, config):
        state = _state(
            config,
            ipv4=found.ipv4,
            ipv6=found.ipv6 or "",
            ipv6_note=found.ipv6_note,
            names=tuple(
                DynamicDnsNameResult(a="unchanged", aaaa=_aaaa_skip(config, found), detail="", name=name)
                for name in config.names
            ),
            error="",
            ok=True,
        )
        _store(state, resolved_state, dry_run)
        return state

    if cf_headers is None:
        state = _state(
            config,
            ipv4=found.ipv4,
            ipv6=found.ipv6 or "",
            ipv6_note=found.ipv6_note,
            names=(),
            error="no Cloudflare credentials configured",
            ok=False,
        )
        _store(state, resolved_state, dry_run)
        if not dry_run:
            notify(state.error)
        return state

    if not dry_run:
        try:
            _snapshot(config.names, cf_headers, timeout, max_retries, snapshot_dir)
        except Exception as exc:
            message = f"could not snapshot the current records, refusing to write: {exc}"
            state = _state(
                config,
                ipv4=found.ipv4,
                ipv6=found.ipv6 or "",
                ipv6_note=found.ipv6_note,
                names=(),
                error=message,
                ok=False,
            )
            _store(state, resolved_state, dry_run=False)
            notify(message)
            return state

    results: list[DynamicDnsNameResult] = []
    for name in config.names:
        results.append(_sync_name(name, found, config, cf_headers, timeout, max_retries, dry_run=dry_run))
    failed = [item for item in results if item.a == "failed" or item.aaaa == "failed"]
    error = "" if not failed else "; ".join(f"{item.name}: {item.detail}" for item in failed)
    state = _state(
        config,
        ipv4=found.ipv4,
        ipv6=found.ipv6 or "",
        ipv6_note=found.ipv6_note,
        names=tuple(results),
        error=error,
        ok=not failed,
    )
    _store(state, resolved_state, dry_run)
    if failed and not dry_run:
        notify(error)
    return state


def save_dynamic_dns_config(update: DynamicDnsUpdate, path: Path | None = None) -> DynamicDnsConfig:
    """Upsert `[dynamic_dns]`, preserving every other config.toml key. Raises ValueError for a bad setting."""
    config = DynamicDnsConfig(
        enabled=update.enabled,
        ipv6=update.ipv6,
        names=_normalize_names(update.names),
        router_status_url=_normalize_router_url(update.router_status_url),
        ttl=_normalize_ttl(update.ttl),
    )
    resolved = config_path(path)
    try:
        data = _read_toml_dict_strict(resolved, "refusing to overwrite it")
    except SmtpConfigStorageError as exc:
        raise DynamicDnsStorageError(str(exc)) from exc
    data[DYNAMIC_DNS_TABLE] = {
        "enabled": config.enabled,
        "ipv6": config.ipv6,
        "names": list(config.names),
        "router_status_url": config.router_status_url,
        "ttl": config.ttl,
    }
    try:
        _write_toml_dict(resolved, data)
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


def _alert(message: str, alert_to: str | None) -> None:
    """Email `message` when an alert recipient and working SMTP settings exist. Never raises."""
    if not alert_to:
        return
    smtp = load_smtp_config()
    if not smtp_send_ready(smtp) or smtp is None:
        return
    params = SmtpConnectionParams(
        from_address=smtp.from_address,
        host=smtp.host,
        mail_domain=smtp.mail_domain,
        password=smtp.password,
        port=smtp.port,
        username=smtp.username,
    )
    body = f"{message}\n\nChecked at {format_timestamp(to_utc_iso(datetime.datetime.now(datetime.timezone.utc)))}.\n"
    try:
        send_email(
            params,
            build_message(
                from_address=smtp.from_address,
                subject="home-warden dynamic DNS check failed",
                body=body,
                to_address=alert_to,
            ),
        )
    except (OSError, TimeoutError, smtplib.SMTPException):
        return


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


def _config_from(table: dict[str, object]) -> DynamicDnsConfig:
    ttl = table.get("ttl", DEFAULT_TTL)
    ttl_value = ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else DEFAULT_TTL
    return DynamicDnsConfig(
        enabled=_bool(table, "enabled", False),
        ipv6=_bool(table, "ipv6", True),
        names=_names_from(table.get("names")),
        router_status_url=_str(table, "router_status_url"),
        ttl=ttl_value if 1 <= ttl_value <= 86400 else DEFAULT_TTL,
    )


def _family_status(result_status: str) -> str:
    if result_status in ("created", "updated", "would-create", "would-update"):
        return "updated"
    if result_status == "failed":
        return "failed"
    return "unchanged"


def _fetch_text(url: str, timeout: float) -> str | None:
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read(4096).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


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
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 86400:
        raise ValueError("ttl must be a whole number of seconds from 1 to 86400")
    return ttl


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
    if not isinstance(address, ipaddress.IPv4Address) or not address.is_global:
        return None
    return str(address)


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
    ipv4: str,
    ipv6: str,
    ipv6_note: str,
    names: tuple[DynamicDnsNameResult, ...],
    error: str,
    ok: bool,
) -> DynamicDnsState:
    return DynamicDnsState(
        checked_at=to_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
        enabled=config.enabled,
        error=error,
        ipv4=ipv4,
        ipv6=ipv6,
        ipv6_note=ipv6_note,
        names=names,
        ok=ok,
        ttl=config.ttl,
    )


def _store(state: DynamicDnsState, path: Path, dry_run: bool) -> None:
    if not dry_run:
        _write_state(path, state)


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
        ttl=config.ttl,
        allow_other_family=True,
    )
    if not config.ipv6 or not found.ipv6:
        if a_result.status == "failed":
            detail = a_result.detail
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
        ttl=config.ttl,
        allow_other_family=True,
    )
    details = [item.detail for item in (a_result, aaaa_result) if item.status == "failed"]
    return DynamicDnsNameResult(
        a=_family_status(a_result.status),
        aaaa=_family_status(aaaa_result.status),
        detail="; ".join(details),
        name=name,
    )


def _write_state(path: Path, state: DynamicDnsState) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {
        "checked_at": state.checked_at,
        "enabled": state.enabled,
        "error": state.error,
        "ipv4": state.ipv4,
        "ipv6": state.ipv6,
        "ipv6_note": state.ipv6_note,
        "names": [{"a": item.a, "aaaa": item.aaaa, "detail": item.detail, "name": item.name} for item in state.names],
        "ok": state.ok,
        "ttl": state.ttl,
    }
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)
    path.chmod(0o600)
