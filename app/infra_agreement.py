"""Checks that the facts of the served-config repository agree with each other (#276, phase 2).

The `home` repository declares the DNS zones and the DHCP configuration, and a mistake in one file shows up only
against the other: DHCP hands out an NTP server that `ntp.<domain>` does not name, a service name turns into a CNAME
whose AAAA record reaches a host that refuses the port, a service address is not reserved and DHCP can give it to
another device. The checks here read the same files as `app/infra_catalog.py` and compare them; none of them names a
host, so they hold for whichever servers the files declare. Nothing is generated, written or probed over the network.

Each check is one `AgreementResult`: `ok` (the facts agree), `fail` (they do not, the detail says how) or `skip` (a
file the check needs is not there, or it declares nothing to compare, the detail says which). A file that cannot be
read or parsed is one `fail` of its own (`catalog-readable`) and the checks that need it are skipped, so one broken
file does not hide the others.

- `catalog-readable`: `dns/zones.yml` and `dhcp/dhcpd.conf` parse, and the values the checks read are well formed.
- `ntp-name-matches-dhcp`: the NTP servers DHCP hands out (`option ntp-servers`) are exactly the `a` records of each
  `ntp.<domain-name>` the zones declare, and neither exists without the other.
- `resolvers-are-nameservers`: every resolver DHCP hands out (`option domain-name-servers`) is the address of a
  nameserver the zones declare (an `ns` name that has an `a` record).
- `service-addresses-are-reserved`: every address of a nameserver, a DHCP resolver, an NTP server and an SMTP relay
  is a `fixed-address` of a DHCP host reservation, so DHCP never gives it to another device.
- `service-names-are-plain-a-records`: `ntp.<domain-name>` and `smtp.<domain-name>` hold `a` records only: a CNAME
  or an AAAA record would send a client to an address that may not run the service.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from app.infra_catalog import (
    _a_records,
    _dhcp_address_list,
    _dhcp_statements,
    _dhcp_string_options,
    _dns_name,
    _is_ipv4,
    _ns_names,
    _read_text,
    _read_zones,
    _sorted_unique,
)

CHECK_NAMES_ARE_PLAIN = "service-names-are-plain-a-records"
CHECK_NTP_MATCHES = "ntp-name-matches-dhcp"
CHECK_READABLE = "catalog-readable"
CHECK_RESERVED = "service-addresses-are-reserved"
CHECK_RESOLVERS = "resolvers-are-nameservers"


@dataclass(frozen=True)
class AgreementResult:
    check: str
    detail: str
    status: str  # "ok" | "fail" | "skip"


def check_agreement(home_dir: Path) -> list[AgreementResult]:
    """Every check, in a fixed order, over the files under `home_dir` (the served-config repository's checkout)."""
    problems: list[str] = []
    zones = _read_zones(home_dir / "dns" / "zones.yml", problems)
    dhcp4 = _read_text(home_dir / "dhcp" / "dhcpd.conf", problems)
    domains: tuple[str, ...] = ()
    resolvers: tuple[str, ...] = ()
    ntp_servers: tuple[str, ...] = ()
    reserved: set[str] = set()
    if dhcp4 is not None:
        domains = tuple(dict.fromkeys(_dns_name(d) for d in _dhcp_string_options(dhcp4, "domain-name", problems)))
        resolvers = _dhcp_address_list(dhcp4, "domain-name-servers", problems)
        ntp_servers = _dhcp_address_list(dhcp4, "ntp-servers", problems)
        reserved = _reserved_addresses(dhcp4)

    results = [
        AgreementResult(CHECK_READABLE, "; ".join(problems), "fail")
        if problems
        else AgreementResult(CHECK_READABLE, "dns/zones.yml and dhcp/dhcpd.conf were read", "ok")
    ]
    results.append(_ntp_matches(zones, domains, ntp_servers, dhcp4 is not None))
    results.append(_resolvers_are_nameservers(zones, resolvers, dhcp4 is not None))
    results.append(_addresses_are_reserved(zones, domains, resolvers, ntp_servers, reserved, dhcp4 is not None))
    results.append(_names_are_plain(zones, domains))
    return results


def _addresses_are_reserved(
    zones: dict | None,
    domains: tuple[str, ...],
    resolvers: tuple[str, ...],
    ntp_servers: tuple[str, ...],
    reserved: set[str],
    have_dhcp: bool,
) -> AgreementResult:
    if not have_dhcp:
        return AgreementResult(CHECK_RESERVED, "dhcp/dhcpd.conf is not readable, so no reservation is known", "skip")
    wanted: dict[str, list[str]] = {}
    for address in resolvers:
        wanted.setdefault(address, []).append("a DHCP resolver")
    for address in ntp_servers:
        wanted.setdefault(address, []).append("a DHCP NTP server")
    if zones is not None:
        for name in _ns_names(zones):
            for address in _a_records(zones, name):
                wanted.setdefault(address, []).append(f"nameserver {name}")
        for domain in domains:
            for label in ("ntp", "smtp"):
                for address in _a_records(zones, f"{label}.{domain}"):
                    wanted.setdefault(address, []).append(f"{label}.{domain}")
    if not wanted:
        return AgreementResult(CHECK_RESERVED, "no service address is declared", "skip")
    missing = sorted(address for address in wanted if address not in reserved)
    if missing:
        detail = "; ".join(f"{address} ({', '.join(dict.fromkeys(wanted[address]))})" for address in missing)
        return AgreementResult(CHECK_RESERVED, f"not a fixed-address of any DHCP host reservation: {detail}", "fail")
    return AgreementResult(CHECK_RESERVED, f"{len(wanted)} service address(es) are all reserved", "ok")


def _names_are_plain(zones: dict | None, domains: tuple[str, ...]) -> AgreementResult:
    if zones is None:
        return AgreementResult(CHECK_NAMES_ARE_PLAIN, "dns/zones.yml is not readable", "skip")
    checked: list[str] = []
    bad: list[str] = []
    for domain in domains:
        for label in ("ntp", "smtp"):
            name = f"{label}.{domain}"
            types = _record_types(zones, name)
            if not types:
                continue
            checked.append(name)
            extra = sorted(types - {"a"})
            if extra:
                bad.append(f"{name} has {', '.join(extra)} record(s) besides its a records")
    if not checked:
        return AgreementResult(CHECK_NAMES_ARE_PLAIN, "no ntp.<domain> or smtp.<domain> name is declared", "skip")
    if bad:
        return AgreementResult(CHECK_NAMES_ARE_PLAIN, "; ".join(bad), "fail")
    return AgreementResult(CHECK_NAMES_ARE_PLAIN, f"{', '.join(checked)}: a records only", "ok")


def _ntp_matches(
    zones: dict | None, domains: tuple[str, ...], dhcp_servers: tuple[str, ...], have_dhcp: bool
) -> AgreementResult:
    if zones is None or not have_dhcp:
        return AgreementResult(CHECK_NTP_MATCHES, "needs both dns/zones.yml and dhcp/dhcpd.conf", "skip")
    named = {f"ntp.{d}": _sorted_unique(_a_records(zones, f"ntp.{d}")) for d in domains}
    named = {name: addresses for name, addresses in named.items() if addresses}
    if not dhcp_servers and not named:
        return AgreementResult(CHECK_NTP_MATCHES, "no NTP server is declared in DHCP or the zones", "skip")
    if dhcp_servers and not named:
        return AgreementResult(
            CHECK_NTP_MATCHES,
            f"DHCP hands out NTP servers {', '.join(dhcp_servers)} but the zones declare no ntp.<domain-name>",
            "fail",
        )
    if named and not dhcp_servers:
        return AgreementResult(
            CHECK_NTP_MATCHES,
            f"the zones declare {', '.join(named)} but DHCP hands out no option ntp-servers",
            "fail",
        )
    differing = [
        f"{name} is {', '.join(addresses)} but DHCP hands out {', '.join(dhcp_servers)}"
        for name, addresses in named.items()
        if addresses != dhcp_servers
    ]
    if differing:
        return AgreementResult(CHECK_NTP_MATCHES, "; ".join(differing), "fail")
    return AgreementResult(
        CHECK_NTP_MATCHES, f"{', '.join(named)} is {', '.join(dhcp_servers)}, as DHCP hands out", "ok"
    )


def _record_types(zones: dict, owner: str) -> set[str]:
    """The record types (lower case) of `owner`, in any zone, compared as DNS compares names."""
    wanted = _dns_name(owner)
    types: set[str] = set()
    for domain in zones.get("domains") or []:
        records = domain.get("records") if isinstance(domain, dict) else None
        for key, entries in records.items() if isinstance(records, dict) else []:
            if not (isinstance(key, str) and _dns_name(key) == wanted and isinstance(entries, list)):
                continue
            for entry in entries:
                if isinstance(entry, dict):
                    types.update(str(record_type).lower() for record_type in entry)
    return types


def _reserved_addresses(dhcp4: str) -> set[str]:
    """The IPv4 addresses of every `fixed-address` statement (a host reservation)."""
    found: set[str] = set()
    for statement, _terminator in _dhcp_statements(dhcp4):
        tokens = statement.split(None, 1)
        if len(tokens) == 2 and tokens[0].lower() == "fixed-address":
            found.update(item.strip() for item in tokens[1].split(",") if _is_ipv4(item.strip()))
    return found


def _resolvers_are_nameservers(zones: dict | None, resolvers: tuple[str, ...], have_dhcp: bool) -> AgreementResult:
    if zones is None or not have_dhcp:
        return AgreementResult(CHECK_RESOLVERS, "needs both dns/zones.yml and dhcp/dhcpd.conf", "skip")
    if not resolvers:
        return AgreementResult(CHECK_RESOLVERS, "DHCP hands out no option domain-name-servers", "skip")
    nameserver_addresses = {a for name in _ns_names(zones) for a in _a_records(zones, name)}
    if not nameserver_addresses:
        return AgreementResult(CHECK_RESOLVERS, "the zones declare no nameserver with an a record", "skip")
    strangers = [address for address in resolvers if address not in nameserver_addresses]
    if strangers:
        return AgreementResult(
            CHECK_RESOLVERS,
            f"DHCP hands out {', '.join(strangers)}, which is not the address of a nameserver the zones declare "
            f"({', '.join(sorted(nameserver_addresses))})",
            "fail",
        )
    return AgreementResult(CHECK_RESOLVERS, f"{', '.join(resolvers)} are nameservers the zones declare", "ok")
