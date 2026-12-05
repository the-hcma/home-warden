"""Checks that the facts of the served-config repository agree with each other (#276, phase 2).

The `home` repository declares the DNS zones and the DHCP configuration, and a mistake in one file shows up only
against the other: DHCP hands out an NTP server that `ntp.<domain>` does not name, a service name turns into a CNAME
whose AAAA record reaches a host that refuses the port, a service address is not reserved and DHCP can give it to
another device. The checks here read the same files as `app/infra_catalog.py` and compare them; none of them names a
host, so they hold for whichever servers the files declare. Nothing is generated, written or probed over the network.

Each check is one `AgreementResult`: `ok` (the facts agree), `fail` (they do not, the detail says how) or `skip` (the
files declare nothing for the check to compare, or a file it needs could not be read, which `catalog-readable` has
already failed on: a missing file is a failure, never a skip, so a checkout without one cannot pass). A file that
cannot be read or parsed is one `fail` of its own (`catalog-readable`, which also lists the `a` records that are not
IPv4 addresses) and the checks that need it are skipped, so one broken file does not hide the others.

- `catalog-readable`: `dns/zones.yml` and `dhcp/dhcpd.conf` parse, and the values the checks read are well formed.
- `ntp-name-matches-dhcp`: DHCP options are scoped (a subnet, a group, a host inherits what encloses it), so each
  `domain-name` is paired with the `ntp-servers` in effect in the same scope, and those servers are exactly the `a`
  records of `ntp.<that domain-name>`. The clients live in the `subnet` blocks (the file itself stands in when it has
  none), so a subnet that gets a `domain-name` and no `ntp-servers` fails, even when another subnet of the domain has
  them, and so do a domain DHCP hands NTP servers to without such a name, an `ntp.<domain>` that no subnet hands NTP
  servers for, and NTP servers with no `domain-name` to derive the name from.
  A `host`, `pool` or `class` block that sets `domain-name` or `ntp-servers` itself is a failure of its own: what it
  hands out depends on dhcpd's lookup order across subnets, which the check does not model, so it reports the block and
  does not guess. Only the domains in effect in a subnet are compared with the zones.
- `resolvers-are-nameservers`: every resolver DHCP hands out (`option domain-name-servers`) is the address of a
  nameserver the zones declare (an `ns` name that has an `a` record); resolvers with no such nameserver declared fail.
- `service-addresses-are-reserved`: every address of a nameserver, a DHCP resolver, an NTP server and an SMTP relay
  is a `fixed-address` of a DHCP host reservation, so DHCP never gives it to another device.
- `service-names-are-plain-a-records`: `ntp.<domain-name>` and `smtp.<domain-name>` have no CNAME and no AAAA record,
  which would send a client to an address that may not run the service (other types, a TXT for SPF or an MX, do not
  change where a client connects and are left alone).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from app.infra_catalog import (
    _a_records,
    _dhcp_address_list,
    _dhcp_statements,
    _dhcp_string_options,
    _dns_name,
    _is_ipv4,
    _non_ipv4_a_problems,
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

# Record types that send a client to another address than the name's `a` records give it.
_ADDRESS_CHANGING_TYPES = frozenset({"aaaa", "cname"})
_CLIENT_SPECIFIC_BLOCKS = frozenset({"class", "host", "pool", "subclass"})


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
    ntp_scopes: tuple[tuple[str, tuple[str, ...]], ...] = ()
    ntp_overrides: tuple[str, ...] = ()
    ntp_unreadable = False
    reserved: set[str] = set()
    unresolved: tuple[str, ...] = ()
    if zones is not None:
        problems.extend(_non_ipv4_a_problems(zones))
    if dhcp4 is not None:
        domains = tuple(dict.fromkeys(_dns_name(d) for d in _dhcp_string_options(dhcp4, "domain-name", problems)))
        resolvers = _dhcp_address_list(dhcp4, "domain-name-servers", problems)
        before = len(problems)
        ntp_servers = _dhcp_address_list(dhcp4, "ntp-servers", problems)
        ntp_unreadable = len(problems) > before
        ntp_scopes, ntp_overrides = _ntp_scopes(dhcp4)
        reserved, unresolved = _reserved_addresses(dhcp4, zones, problems)

    results = [
        AgreementResult(CHECK_READABLE, "; ".join(problems), "fail")
        if problems
        else AgreementResult(CHECK_READABLE, "dns/zones.yml and dhcp/dhcpd.conf were read", "ok")
    ]
    results.append(
        _ntp_matches(zones, domains, ntp_servers, ntp_scopes, ntp_overrides, ntp_unreadable, dhcp4 is not None)
    )
    results.append(_resolvers_are_nameservers(zones, resolvers, dhcp4 is not None))
    results.append(
        _addresses_are_reserved(zones, domains, resolvers, ntp_servers, reserved, unresolved, dhcp4 is not None)
    )
    results.append(_names_are_plain(zones, domains, dhcp4 is not None))
    return results


class _Scope:
    """One scope of `dhcpd.conf`: the options it declares itself and the scope that encloses it."""

    def __init__(self, parent: _Scope | None, kind: str = "") -> None:
        self.declared: set[str] = set()
        self.domain: str | None = None
        self.kind = kind
        self.ntp: tuple[str, ...] | None = None
        self.parent = parent

    def effective(self, key: str) -> object:
        scope: _Scope | None = self
        while scope is not None:
            value = getattr(scope, key)
            if value is not None:
                return value
            scope = scope.parent
        return None


def _addresses_are_reserved(
    zones: dict | None,
    domains: tuple[str, ...],
    resolvers: tuple[str, ...],
    ntp_servers: tuple[str, ...],
    reserved: set[str],
    unresolved: tuple[str, ...],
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
        if not unresolved:
            note = ""
        elif zones is None:
            note = (
                " (dns/zones.yml could not be read, so these fixed-address names could not be resolved: "
                f"{', '.join(unresolved)})"
            )
        else:
            note = (
                " (these fixed-address names are not in the zones, so they could not be resolved: "
                f"{', '.join(unresolved)})"
            )
        return AgreementResult(
            CHECK_RESERVED, f"not a fixed-address of any DHCP host reservation: {detail}{note}", "fail"
        )
    return AgreementResult(CHECK_RESERVED, f"{len(wanted)} service address(es) are all reserved", "ok")


def _names_are_plain(zones: dict | None, domains: tuple[str, ...], have_dhcp: bool) -> AgreementResult:
    if zones is None or not have_dhcp:
        return AgreementResult(
            CHECK_NAMES_ARE_PLAIN,
            "needs both dns/zones.yml and dhcp/dhcpd.conf (the domains come from DHCP's domain-name)",
            "skip",
        )
    if not domains:
        return AgreementResult(
            CHECK_NAMES_ARE_PLAIN,
            "DHCP declares no domain-name, so no ntp.<domain> or smtp.<domain> name can be derived",
            "skip",
        )
    checked: list[str] = []
    bad: list[str] = []
    for domain in domains:
        for label in ("ntp", "smtp"):
            name = f"{label}.{domain}"
            types = _record_types(zones, name)
            if not types:
                continue
            checked.append(name)
            extra = sorted(types & _ADDRESS_CHANGING_TYPES)
            if extra:
                bad.append(
                    f"{name} has {', '.join(extra)} record(s) besides its a records"
                    if "a" in types
                    else f"{name} has {', '.join(extra)} record(s) and no a record"
                )
    if not checked:
        return AgreementResult(CHECK_NAMES_ARE_PLAIN, "no ntp.<domain> or smtp.<domain> name is declared", "skip")
    if bad:
        return AgreementResult(CHECK_NAMES_ARE_PLAIN, "; ".join(bad), "fail")
    return AgreementResult(CHECK_NAMES_ARE_PLAIN, f"{', '.join(checked)}: no cname or aaaa record", "ok")


def _ntp_matches(
    zones: dict | None,
    domains: tuple[str, ...],
    dhcp_servers: tuple[str, ...],
    scopes: tuple[tuple[str, tuple[str, ...]], ...],
    overrides: tuple[str, ...],
    ntp_unreadable: bool,
    have_dhcp: bool,
) -> AgreementResult:
    if zones is None or not have_dhcp:
        return AgreementResult(CHECK_NTP_MATCHES, "needs both dns/zones.yml and dhcp/dhcpd.conf", "skip")
    if ntp_unreadable:
        return AgreementResult(
            CHECK_NTP_MATCHES, "option ntp-servers is not a list of IPv4 addresses (see catalog-readable)", "skip"
        )
    if overrides:
        return AgreementResult(
            CHECK_NTP_MATCHES,
            f"{'; '.join(overrides)}; this check compares the options in effect in each subnet and does not model "
            "what a host, pool or class hands out instead, so set them in the subnet or extend the check",
            "fail",
        )
    in_effect = tuple(dict.fromkeys(domain for domain, _ in scopes if domain)) or domains
    named = {f"ntp.{d}": _sorted_unique(_a_records(zones, f"ntp.{d}")) for d in in_effect}
    named = {name: addresses for name, addresses in named.items() if addresses}
    if not dhcp_servers and not named:
        return AgreementResult(CHECK_NTP_MATCHES, "no NTP server is declared in DHCP or the zones", "skip")
    if dhcp_servers and not in_effect:
        return AgreementResult(
            CHECK_NTP_MATCHES,
            f"DHCP hands out NTP servers {', '.join(dhcp_servers)} but declares no domain-name, so no "
            "ntp.<domain-name> can be derived to compare them with",
            "fail",
        )
    if named and not dhcp_servers:
        return AgreementResult(
            CHECK_NTP_MATCHES,
            f"the zones declare {', '.join(named)} but DHCP hands out no option ntp-servers",
            "fail",
        )
    problems: list[str] = []
    handed_out: dict[str, set[tuple[str, ...]]] = {}
    for domain, servers in scopes:
        handed_out.setdefault(domain, set()).add(servers)
    for domain, server_sets in sorted(handed_out.items()):
        name = f"ntp.{domain}"
        for servers in sorted(server_sets):
            if not domain:
                problems.append(
                    f"a subnet gets NTP servers {', '.join(servers)} but no domain-name, so no ntp.<domain-name> "
                    "can be derived to compare them with"
                )
            elif not servers:
                problems.append(f"a subnet gets the domain-name {domain} but no option ntp-servers")
            elif name not in named:
                problems.append(
                    f"DHCP hands out NTP servers {', '.join(servers)} in {domain} but the zones declare no {name}"
                )
            elif named[name] != servers:
                problems.append(
                    f"{name} is {', '.join(named[name])} but DHCP hands out {', '.join(servers)} in {domain}"
                )
    problems.extend(
        f"the zones declare {name} but DHCP hands out no option ntp-servers in {name.removeprefix('ntp.')}"
        for name in named
        if name.removeprefix("ntp.") not in handed_out
    )
    if problems:
        return AgreementResult(CHECK_NTP_MATCHES, "; ".join(problems), "fail")
    return AgreementResult(
        CHECK_NTP_MATCHES,
        "; ".join(f"{name} is {', '.join(addresses)}, as DHCP hands out" for name, addresses in named.items()),
        "ok",
    )


def _ntp_scopes(dhcp4: str) -> tuple[tuple[tuple[str, tuple[str, ...]], ...], tuple[str, ...]]:
    """The (domain-name, ntp-servers) pairs in effect for the clients of `dhcpd.conf`, one per distinct pair; the
    servers are () for a scope that gets a domain-name and no ntp-servers, and the domain is "" for one that gets
    ntp-servers and no domain-name. The clients live in the `subnet` blocks (the
    file itself stands in when it has none), and a scope inherits the options of the scopes around it, the nearest
    declaration winning. An option applies to its whole scope, wherever in it the statement is written, so the scopes
    are read into a tree first and the options in effect are worked out afterwards. The second value lists the
    client-specific blocks (`host`, `pool`, `class`, `subclass`) that set either option themselves: what such a block
    hands out depends on dhcpd's own lookup order across subnets, which this module does not model, so the caller
    reports them and does not guess."""
    scopes: list[_Scope] = [_Scope(parent=None, kind="root")]
    current = scopes[0]
    for statement, terminator in _dhcp_statements(dhcp4):
        tokens = statement.split(None, 2)
        if terminator == ";" and len(tokens) == 3 and tokens[0].lower() == "option":
            option, value = tokens[1].lower(), tokens[2]
            if option in ("domain-name", "ntp-servers"):
                current.declared.add(option)
            if option == "domain-name":
                match = re.fullmatch(r'"([^"]+)"', value.strip())
                if match:
                    current.domain = _dns_name(match.group(1))
            elif option == "ntp-servers":
                current.ntp = _sorted_unique(a.strip() for a in value.split(",") if _is_ipv4(a.strip()))
        elif terminator == "{":
            current = _Scope(parent=current, kind=tokens[0].lower() if tokens else "")
            scopes.append(current)
        elif terminator == "}" and current.parent is not None:
            current = current.parent
    overrides = tuple(
        f"a {scope.kind} block sets {option}"
        for scope in scopes
        if scope.kind in _CLIENT_SPECIFIC_BLOCKS
        for option in sorted(scope.declared)
    )
    clients = [scope for scope in scopes if scope.kind == "subnet"] or scopes[:1]
    pairs: set[tuple[str, tuple[str, ...]]] = set()
    for scope in clients:
        domain, servers = scope.effective("domain"), scope.effective("ntp")
        if isinstance(domain, str):
            pairs.add((domain, servers if isinstance(servers, tuple) else ()))
        elif isinstance(servers, tuple) and servers:
            pairs.add(("", servers))  # NTP servers in a scope with no domain-name to name them by
    return tuple(sorted(pairs)), tuple(dict.fromkeys(overrides))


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


def _reserved_addresses(dhcp4: str, zones: dict | None, problems: list[str]) -> tuple[set[str], tuple[str, ...]]:
    """The IPv4 addresses of every `fixed-address` statement (a host reservation), and the names among them that the
    zones could not resolve. dhcpd accepts a host name there and resolves it itself, so a name is read through the
    `a` records of the zones."""
    found: set[str] = set()
    unresolved: list[str] = []
    for statement, terminator in _dhcp_statements(dhcp4):
        tokens = statement.split(None, 1)
        if len(tokens) != 2 or tokens[0].lower() != "fixed-address":
            continue
        if terminator != ";":
            problems.append("dhcpd.conf: a fixed-address statement has no ';'")
            continue
        for item in (part.strip() for part in tokens[1].split(",")):
            if _is_ipv4(item):
                found.add(item)
            elif item:
                addresses = _a_records(zones, item) if zones is not None else []
                found.update(addresses)
                if not addresses:
                    unresolved.append(item)
    return found, tuple(dict.fromkeys(unresolved))


def _resolvers_are_nameservers(zones: dict | None, resolvers: tuple[str, ...], have_dhcp: bool) -> AgreementResult:
    if zones is None or not have_dhcp:
        return AgreementResult(CHECK_RESOLVERS, "needs both dns/zones.yml and dhcp/dhcpd.conf", "skip")
    if not resolvers:
        return AgreementResult(CHECK_RESOLVERS, "DHCP hands out no option domain-name-servers", "skip")
    nameserver_addresses = {a for name in _ns_names(zones) for a in _a_records(zones, name)}
    if not nameserver_addresses:
        return AgreementResult(
            CHECK_RESOLVERS,
            f"DHCP hands out {', '.join(resolvers)} but the zones declare no nameserver with an a record",
            "fail",
        )
    strangers = [address for address in resolvers if address not in nameserver_addresses]
    if strangers:
        return AgreementResult(
            CHECK_RESOLVERS,
            f"DHCP hands out {', '.join(strangers)}, which is not the address of a nameserver the zones declare "
            f"({', '.join(sorted(nameserver_addresses))})",
            "fail",
        )
    return AgreementResult(CHECK_RESOLVERS, f"{', '.join(resolvers)} are nameservers the zones declare", "ok")
