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

- `catalog-readable`: `dns/zones.yml` and `dhcp/dhcpd.conf` parse (blocks balanced, statements ended with `;`), and the
  values the checks read are well formed.
- `ntp-name-matches-dhcp`: DHCP options are scoped (a subnet, a group, a host inherits what encloses it), so each
  `domain-name` is paired with the `ntp-servers` in effect in the same scope, and those servers are exactly the `a`
  records of `ntp.<that domain-name>`. The clients live in the `subnet` blocks (the file itself stands in when it has
  none), so a subnet that gets a `domain-name` and no `ntp-servers` fails, even when another subnet of the domain has
  them, and so do a domain DHCP hands NTP servers to without such a name, an `ntp.<domain>` that no subnet hands NTP
  servers for, and NTP servers with no `domain-name` to derive the name from.
  A block that sets `domain-name` or `ntp-servers` itself and is not a `subnet`, a `shared-network` or something that
  encloses a subnet (a `host`, a `pool`, a `class`, a `group` of hosts, an `if`) is a failure of its own: what it hands
  out depends on dhcpd's lookup order across subnets, which the check does not model, so it reports the block and does
  not guess.

  Every check works from the values in effect in the subnets, not from every value written in the file: a global value
  that every subnet overrides, or a global `domain-name` no subnet uses, adds no requirement.
- `resolvers-are-nameservers`: every resolver DHCP hands out (`option domain-name-servers`) is the address of a
  nameserver the zones declare (an `ns` name that has an `a` record); resolvers with no such nameserver declared fail.
- `service-addresses-are-reserved`: every address of a nameserver, a DHCP resolver, an NTP server and an SMTP relay
  is a `fixed-address` of a DHCP host reservation and outside every dynamic `range` (dhcpd does not keep a
  reserved address out of a range, so a client that matches no reservation could be given it).
- `service-names-are-plain-a-records`: `ntp.<domain-name>` and `smtp.<domain-name>` have no CNAME and no AAAA record,
  which would send a client to an address that may not run the service (other types, a TXT for SPF or an MX, do not
  change where a client connects and are left alone).
"""

from __future__ import annotations

import ipaddress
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
_OPTION_KEYS = {
    "domain-name": "domain",
    "domain-name-servers": "resolvers",
    "domain-search": "search",
    "ntp-servers": "ntp",
}
_NOT_CLIENT_SPECIFIC_BLOCKS = frozenset({"root", "shared-network", "subnet"})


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
    view = _DhcpView()
    ntp_unreadable = False
    reserved: set[str] = set()
    unresolved: tuple[str, ...] = ()
    if zones is not None:
        problems.extend(_non_ipv4_a_problems(zones))
    if dhcp4 is not None:
        # These reads report what is malformed (a name where an address belongs, a missing ';'); the checks below use
        # the values in effect, which `_dhcp_view` works out.
        _dhcp_string_options(dhcp4, "domain-name", problems)
        _dhcp_address_list(dhcp4, "domain-name-servers", problems)
        before = len(problems)
        _dhcp_address_list(dhcp4, "ntp-servers", problems)
        ntp_unreadable = len(problems) > before
        view = _dhcp_view(dhcp4)
        problems.extend(view.problems)
        reserved, unresolved = _reserved_addresses(dhcp4, zones, problems)

    results = [
        AgreementResult(CHECK_READABLE, "; ".join(problems), "fail")
        if problems
        else AgreementResult(CHECK_READABLE, "dns/zones.yml and dhcp/dhcpd.conf were read", "ok")
    ]
    have_dhcp = dhcp4 is not None
    results.append(_ntp_matches(zones, view.ntp_servers, view.ntp_pairs, view.overrides, ntp_unreadable, have_dhcp))
    results.append(_resolvers_are_nameservers(zones, view.resolvers, view.resolver_overrides, have_dhcp))
    results.append(_addresses_are_reserved(zones, view, reserved, unresolved, have_dhcp))
    results.append(_names_are_plain(zones, view.domains, have_dhcp))
    from app.infra_hosts import check_hosts  # here because infra_hosts imports AgreementResult from this module
    from app.infra_remote import check_probes
    from app.infra_rpz import check_rpz
    from app.wardenette_check_lists import check_lists

    results.extend(check_hosts(home_dir))
    results.extend(check_rpz(home_dir))
    results.extend(check_probes(home_dir))
    results.extend(check_lists(home_dir))
    return results


class _DhcpView:
    """What `dhcpd.conf` hands to its clients, read once: the values in effect in the client scopes (the `subnet`
    blocks, or the file itself when it has none), not every value written anywhere in the file."""

    def __init__(self) -> None:
        self.domains: tuple[str, ...] = ()
        self.ntp_pairs: tuple[tuple[str, tuple[str, ...]], ...] = ()
        self.ntp_servers: tuple[str, ...] = ()
        self.overrides: tuple[str, ...] = ()
        self.problems: tuple[str, ...] = ()
        self.ranges: tuple[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address], ...] = ()
        self.resolver_lists: tuple[tuple[str, ...], ...] = ()
        self.resolver_order_overrides: tuple[str, ...] = ()
        self.resolver_overrides: tuple[str, ...] = ()
        self.resolvers: tuple[str, ...] = ()
        self.search_lists: tuple[tuple[str, ...], ...] = ()
        self.search_overrides: tuple[str, ...] = ()


class _Scope:
    """One scope of `dhcpd.conf`: the options it declares itself and the scope that encloses it."""

    def __init__(self, parent: _Scope | None, kind: str = "") -> None:
        self.declared: set[str] = set()
        self.domain: str | None = None
        self.kind = kind
        self.ntp: tuple[str, ...] | None = None
        self.parent = parent
        self.resolver_list: tuple[str, ...] | None = None
        self.resolvers: tuple[str, ...] | None = None
        self.search: tuple[str, ...] | None = None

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
    view: _DhcpView,
    reserved: set[str],
    unresolved: tuple[str, ...],
    have_dhcp: bool,
) -> AgreementResult:
    if not have_dhcp:
        return AgreementResult(CHECK_RESERVED, "dhcp/dhcpd.conf is not readable, so no reservation is known", "skip")
    wanted: dict[str, list[str]] = {}
    for address in view.resolvers:
        wanted.setdefault(address, []).append("a DHCP resolver")
    for address in view.ntp_servers:
        wanted.setdefault(address, []).append("a DHCP NTP server")
    if zones is not None:
        for name in _ns_names(zones):
            for address in _a_records(zones, name):
                wanted.setdefault(address, []).append(f"nameserver {name}")
        for domain in view.domains:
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
    in_range = sorted(
        f"{address} (in the dynamic range {low}-{high})"
        for address in wanted
        for low, high in view.ranges
        if low <= ipaddress.IPv4Address(address) <= high
    )
    if in_range:
        return AgreementResult(
            CHECK_RESERVED,
            f"a service address is reserved but also inside a dynamic range, which dhcpd does not exclude it from: "
            f"{'; '.join(in_range)}",
            "fail",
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
    in_effect = tuple(dict.fromkeys(domain for domain, _ in scopes if domain))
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


def _ancestors(scope: _Scope) -> list[_Scope]:
    """The scopes that enclose `scope`, nearest first."""
    found: list[_Scope] = []
    parent = scope.parent
    while parent is not None:
        found.append(parent)
        parent = parent.parent
    return found


def _dhcp_view(dhcp4: str) -> _DhcpView:
    """Read `dhcpd.conf` into the values its clients get. The clients live in the `subnet` blocks (the file itself
    stands in when it has none), and a scope inherits the options of the scopes around it, the nearest declaration
    winning. An option applies to its whole scope, wherever in it the statement is written, so the scopes are read into
    a tree first and the options in effect are worked out afterwards.

    `ntp_pairs` holds one (domain-name, ntp-servers) pair per distinct combination in effect: the servers are () for a
    scope that gets a domain-name and no ntp-servers, and the domain is "" for one that gets ntp-servers and no
    domain-name. `overrides` lists the blocks that set either option themselves and are not an ancestor of a subnet
    (a `host`, `pool`, `class`, `group` of hosts, an `if`): what they hand out depends on dhcpd's lookup order across
    subnets, which this module does not model, so the caller reports them and does not guess. `problems` lists blocks
    that are not balanced."""
    view = _DhcpView()
    problems: list[str] = []
    scopes: list[_Scope] = [_Scope(parent=None, kind="root")]
    current = scopes[0]
    ranges: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]] = []
    for statement, terminator in _dhcp_statements(dhcp4):
        tokens = statement.split(None, 2)
        keyword = tokens[0].lower() if tokens else ""
        if keyword == "include":
            problems.append("dhcpd.conf: an include statement is not supported, so the included file is not checked")
        if keyword and keyword != "fixed-address" and terminator in ("", "}") and statement.strip():
            problems.append(f"dhcpd.conf: a '{keyword}' statement has no ';'")
        if terminator == ";" and len(tokens) == 3 and tokens[0].lower() == "option":
            option, value = tokens[1].lower(), tokens[2]
            if option in ("domain-name", "domain-name-servers", "domain-search", "ntp-servers"):
                current.declared.add(option)
            if option == "domain-name":
                match = re.fullmatch(r'"([^"]+)"', value.strip())
                if match:
                    current.domain = _dns_name(match.group(1))
            elif option == "ntp-servers":
                current.ntp = _sorted_unique(a.strip() for a in value.split(",") if _is_ipv4(a.strip()))
            elif option == "domain-name-servers":
                current.resolvers = _sorted_unique(a.strip() for a in value.split(",") if _is_ipv4(a.strip()))
                current.resolver_list = tuple(a.strip() for a in value.split(",") if _is_ipv4(a.strip()))
            elif option == "domain-search":
                if re.fullmatch(r'\s*"[^"]+"(?:\s*,\s*"[^"]+")*\s*', value):
                    current.search = tuple(re.findall(r'"([^"]+)"', value))
                else:
                    problems.append("dhcpd.conf: option domain-search is not a comma-separated list of quoted domains")
        elif terminator == ";" and tokens and tokens[0].lower() == "range":
            endpoints = statement.split()[1:]
            if endpoints and endpoints[0].lower() == "dynamic-bootp":
                endpoints = endpoints[1:]
            if 1 <= len(endpoints) <= 2 and all(_is_ipv4(t) for t in endpoints):
                low, high = ipaddress.IPv4Address(endpoints[0]), ipaddress.IPv4Address(endpoints[-1])
                ranges.append((min(low, high), max(low, high)))
            else:
                problems.append(f"dhcpd.conf: range '{statement.strip()}' is not one or two IPv4 addresses")
        elif terminator == "{":
            current = _Scope(parent=current, kind=tokens[0].lower() if tokens else "")
            scopes.append(current)
        elif terminator == "}":
            if current.parent is None:
                problems.append("dhcpd.conf: a '}' closes no block")
            else:
                current = current.parent
    if current.parent is not None:
        problems.append("dhcpd.conf: a block is not closed with '}'")
    subnets = [scope for scope in scopes if scope.kind == "subnet"]
    enclosing = {id(parent) for subnet in subnets for parent in _ancestors(subnet)}
    overrides = _overrides(scopes, enclosing, frozenset({"domain-name", "ntp-servers"}))
    resolver_overrides = _overrides(scopes, enclosing, frozenset({"domain-name-servers"}))
    resolver_order_overrides = _overrides(scopes, enclosing, frozenset({"domain-name-servers"}), ordered=True)
    search_overrides = _overrides(scopes, enclosing, frozenset({"domain-search"}))
    clients = subnets or scopes[:1]
    pairs: set[tuple[str, tuple[str, ...]]] = set()
    handed_ntp: list[str] = []
    handed_resolvers: list[str] = []
    resolver_lists: set[tuple[str, ...]] = set()
    search_lists: set[tuple[str, ...]] = set()
    for scope in clients:
        in_order, search = scope.effective("resolver_list"), scope.effective("search")
        resolver_lists.add(in_order if isinstance(in_order, tuple) else ())  # () is a subnet that gets none
        search_lists.add(search if isinstance(search, tuple) else ())
        domain, servers, resolvers = scope.effective("domain"), scope.effective("ntp"), scope.effective("resolvers")
        if isinstance(domain, str):
            pairs.add((domain, servers if isinstance(servers, tuple) else ()))
        elif isinstance(servers, tuple) and servers:
            pairs.add(("", servers))  # NTP servers in a scope with no domain-name to name them by
        if isinstance(servers, tuple):
            handed_ntp.extend(servers)
        if isinstance(resolvers, tuple):
            handed_resolvers.extend(resolvers)
    view.domains = tuple(dict.fromkeys(domain for domain, _ in sorted(pairs) if domain))
    view.ntp_pairs = tuple(sorted(pairs))
    view.ntp_servers = _sorted_unique(handed_ntp)
    view.overrides = tuple(dict.fromkeys(overrides))
    view.problems = tuple(problems)
    view.ranges = tuple(ranges)
    view.resolver_lists = tuple(sorted(resolver_lists))
    view.resolver_order_overrides = resolver_order_overrides
    view.resolver_overrides = resolver_overrides
    view.search_overrides = search_overrides
    view.resolvers = _sorted_unique(handed_resolvers)
    view.search_lists = tuple(sorted(search_lists))
    return view


def _overrides(
    scopes: list[_Scope], enclosing: set[int], options: frozenset[str], *, ordered: bool = False
) -> tuple[str, ...]:
    """The blocks that set one of `options` for clients the subnets do not cover: a `host`, `pool`, `class` or `if`,
    and a `group` that encloses a subnet as well as a host (outside any subnet) when a subnet beneath it sets the
    option itself, since the host then gets the group's value and the subnets another. `ordered` compares a resolver
    list in the order it is written, which a client that tries them in sequence sees; the default compares them as a
    set."""
    found = [
        f"a {scope.kind!r} block sets {option}"
        for scope in scopes
        if scope.kind not in _NOT_CLIENT_SPECIFIC_BLOCKS
        for option in sorted(scope.declared & options)
        if id(scope) not in enclosing
        or _reaches_a_host_the_subnets_differ_from(scope, scopes, enclosing, option, ordered=ordered)
    ]
    return tuple(dict.fromkeys(found))


def _reaches_a_host_the_subnets_differ_from(
    group: _Scope, scopes: list[_Scope], enclosing: set[int], option: str, *, ordered: bool = False
) -> bool:
    hosts = [
        scope
        for scope in scopes
        if group in _ancestors(scope)
        and scope.kind not in _NOT_CLIENT_SPECIFIC_BLOCKS
        and id(scope) not in enclosing
        and not any(ancestor.kind == "subnet" for ancestor in _ancestors(scope))
    ]
    if not hosts:
        return False
    key = "resolver_list" if ordered and option == "domain-name-servers" else _OPTION_KEYS[option]
    return any(
        subnet.effective(key) != group.effective(key)
        for subnet in scopes
        if subnet.kind == "subnet" and group in _ancestors(subnet)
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


def _resolvers_are_nameservers(
    zones: dict | None, resolvers: tuple[str, ...], overrides: tuple[str, ...], have_dhcp: bool
) -> AgreementResult:
    if zones is None or not have_dhcp:
        return AgreementResult(CHECK_RESOLVERS, "needs both dns/zones.yml and dhcp/dhcpd.conf", "skip")
    if overrides:
        return AgreementResult(
            CHECK_RESOLVERS,
            f"{'; '.join(overrides)}; this check compares the resolvers in effect in each subnet and does not model "
            "what a host, pool or class hands out instead, so set them in the subnet or extend the check",
            "fail",
        )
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
