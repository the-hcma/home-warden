"""The infrastructure services of the house, read from the served-config repository (#276, phase 1).

home-warden does not keep a second list of the DNS, NTP and mail servers: the facts are already declared in the
served-config repository, and this module only reads them.

- `dns-auth`: the names in the `ns` records of the zones in `dns/zones.yml` that the zones also give an `a` record
  (a delegation to a name outside them, such as a public provider's, is not a server this house runs).
- `dns-recursor`: the resolvers DHCP hands to its clients (`domain-name-servers` in `dhcp/dhcpd.conf`).
- `dhcp4` / `dhcp6`: present when `dhcp/dhcpd.conf` / `dhcp/dhcpd6.conf` exist. Where the daemon runs is not declared
  anywhere, so it has no hosts or addresses and nothing probes it from here.
- `ntp`: the `ntp-servers` DHCP hands out together with the `a` records of `ntp.<domain-name>`, when either exists.
- `smtp-relay`: the `a` records of `smtp.<domain-name>`, when the zones hold them.

`<domain-name>` is DHCP's own `option domain-name`. An option may repeat (per subnet or host); every statement is
read. A DHCP option the reader needs that is malformed (no `;`) or lists a name instead of an address is a problem,
never a silently missing service. Nothing here is generated, written or validated: a file that is
missing or does not parse is reported in `InfraCatalog.problems` and the services that depend on it are left out,
so one broken file cannot make the others disappear from a report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

ROLE_DHCP4 = "dhcp4"
ROLE_DHCP6 = "dhcp6"
ROLE_DNS_AUTH = "dns-auth"
ROLE_DNS_RECURSOR = "dns-recursor"
ROLE_NTP = "ntp"
ROLE_SMTP_RELAY = "smtp-relay"


@dataclass(frozen=True)
class InfraCatalog:
    problems: tuple[str, ...]
    services: tuple[InfraService, ...]


@dataclass(frozen=True)
class InfraService:
    addresses: tuple[str, ...]
    hosts: tuple[str, ...]
    names: tuple[str, ...]
    role: str


def read_infra_catalog(home_dir: Path) -> InfraCatalog:
    """The services declared under `home_dir` (the served-config repository's checkout)."""
    problems: list[str] = []
    zones = _read_zones(home_dir / "dns" / "zones.yml", problems)
    dhcp4 = _read_text(home_dir / "dhcp" / "dhcpd.conf", problems)
    dhcp6_present = (home_dir / "dhcp" / "dhcpd6.conf").is_file()
    domain = _dhcp_string_option(dhcp4, "domain-name") if dhcp4 is not None else None

    services: list[InfraService] = []
    if zones is not None:
        ns_names = [name for name in _ns_names(zones) if _a_records(zones, name)]
        if ns_names:
            services.append(
                InfraService(
                    addresses=_sorted_unique(a for name in ns_names for a in _a_records(zones, name)),
                    hosts=tuple(ns_names),
                    names=tuple(ns_names),
                    role=ROLE_DNS_AUTH,
                )
            )
    if dhcp4 is not None:
        services.append(InfraService(addresses=(), hosts=(), names=(), role=ROLE_DHCP4))
        resolvers = _dhcp_address_list(dhcp4, "domain-name-servers", problems)
        if resolvers:
            services.append(InfraService(addresses=resolvers, hosts=(), names=(), role=ROLE_DNS_RECURSOR))
    ntp_addresses = _dhcp_address_list(dhcp4, "ntp-servers", problems) if dhcp4 is not None else ()
    ntp_name = f"ntp.{domain}" if domain else None
    zone_ntp = _a_records(zones, ntp_name) if zones is not None and ntp_name else []
    if ntp_addresses or zone_ntp:
        services.append(
            InfraService(
                addresses=_sorted_unique([*ntp_addresses, *zone_ntp]),
                hosts=(),
                names=(ntp_name,) if ntp_name and zone_ntp else (),
                role=ROLE_NTP,
            )
        )
    if dhcp6_present:
        services.append(InfraService(addresses=(), hosts=(), names=(), role=ROLE_DHCP6))
    if zones is not None and domain:
        smtp_name = f"smtp.{domain}"
        smtp_addresses = _a_records(zones, smtp_name)
        if smtp_addresses:
            services.append(
                InfraService(
                    addresses=_sorted_unique(smtp_addresses), hosts=(), names=(smtp_name,), role=ROLE_SMTP_RELAY
                )
            )
    return InfraCatalog(problems=tuple(problems), services=tuple(sorted(services, key=lambda s: s.role)))


_ADDRESS_ONLY = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")


def _a_records(zones: dict, owner: str) -> list[str]:
    """The addresses of the `a` records of `owner`, in any zone."""
    found: list[str] = []
    for domain in zones.get("domains") or []:
        records = domain.get("records") if isinstance(domain, dict) else None
        entries = records.get(owner) if isinstance(records, dict) else None
        for entry in entries or []:
            content = (
                entry.get("a", {}).get("content")
                if isinstance(entry, dict) and isinstance(entry.get("a"), dict)
                else None
            )
            if isinstance(content, str):
                found.append(content.strip())
    return found


def _dhcp_address_list(text: str, option: str, problems: list[str]) -> tuple[str, ...]:
    """The IPv4 addresses of every `option <option> a, b;` statement, or () when the option is absent. A statement
    without its `;`, or one that lists anything but addresses (dhcpd allows names), is a problem, and what it does
    list is still returned."""
    statements = re.findall(rf"(?m)^[ \t]*option[ \t]+{re.escape(option)}\b[^;\n]*(;?)", text)
    complete = re.findall(rf"(?m)^[ \t]*option[ \t]+{re.escape(option)}[ \t]+([^;]+);", text)
    if len(statements) != len(complete):
        problems.append(f"dhcpd.conf: option {option} is malformed (a statement has no ';')")
    found: list[str] = []
    for value in complete:
        for item in (part.strip() for part in value.split(",")):
            if _ADDRESS_ONLY.fullmatch(item):
                found.append(item)
            elif item:
                problems.append(f"dhcpd.conf: option {option} lists {item!r}, which is not an IPv4 address")
    return _sorted_unique(found)


def _dhcp_string_option(text: str, option: str) -> str | None:
    match = re.search(rf'(?m)^\s*option {re.escape(option)}\s+"([^"]+)"\s*;', text)
    return match.group(1) if match else None


def _ns_names(zones: dict) -> list[str]:
    """Every name that an `ns` record of a zone's apex or any owner points at, sorted, without the trailing dot."""
    names: set[str] = set()
    for domain in zones.get("domains") or []:
        records = domain.get("records") if isinstance(domain, dict) else None
        for entries in (records or {}).values():
            for entry in entries or []:
                ns = entry.get("ns") if isinstance(entry, dict) else None
                content = ns.get("content") if isinstance(ns, dict) else None
                if isinstance(content, str) and content.strip().rstrip(".") and "." in content.strip().rstrip("."):
                    names.add(content.strip().rstrip(".").lower())
    return sorted(names)


def _read_text(path: Path, problems: list[str]) -> str | None:
    """The file's text without comment lines, or None (and a problem) when it cannot be read."""
    try:
        text = path.read_text()
    except FileNotFoundError:
        problems.append(f"{path.name} not found under {path.parent}")
        return None
    except (OSError, UnicodeDecodeError) as exc:
        problems.append(f"cannot read {path}: {type(exc).__name__}")
        return None
    return re.sub(r"(?m)^\s*#.*$", "", text)


def _read_zones(path: Path, problems: list[str]) -> dict | None:
    try:
        data = yaml.safe_load(path.read_text())
    except FileNotFoundError:
        problems.append(f"{path.name} not found under {path.parent}")
        return None
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        problems.append(f"cannot read {path}: {type(exc).__name__}")
        return None
    if not isinstance(data, dict):
        problems.append(f"{path} is not a mapping")
        return None
    if not _zones_shape_ok(data):
        problems.append(f"{path} does not have the shape domains: [{{records: {{owner: [entries]}}}}]")
        return None
    return data


def _sorted_unique(values) -> tuple[str, ...]:
    return tuple(sorted(set(values)))


def _zones_shape_ok(data: dict) -> bool:
    """Every domain is a mapping whose `records` is a mapping of owner to a list of one-key mappings: the shape the
    lookups above read."""
    domains = data.get("domains")
    if domains is None:
        return True
    if not isinstance(domains, list):
        return False
    for domain in domains:
        if not isinstance(domain, dict):
            return False
        records = domain.get("records")
        if records is None:
            continue
        if not isinstance(records, dict):
            return False
        for entries in records.values():
            if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
                return False
    return True
