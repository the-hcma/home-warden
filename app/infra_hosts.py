"""Agreement checks over the per-host files of the served-config repository (#276, phase 2, second part).

`app/infra_agreement.py` compares the DNS zones with DHCP. These checks compare DHCP with the files of the hosts that
serve it and compare those files with each other, found by directory convention, so none of them names a host: adding
a host is adding a directory.

- `chrony-serves-the-house-lan-only`: every `hosts/*/chrony/*.conf` allows NTP clients only from the networks DHCP
  serves (the `subnet` blocks of `dhcp/dhcpd.conf` and the `subnet6` blocks of `dhcp/dhcpd6.conf`) and allows every
  one of them. It defines no time source (`server`, `pool`, `peer`, `refclock`, `sourcedir`), does not serve an
  unsynchronised clock (`local`, `orphan`), pulls in no file the check does not read (`include`, `confdir`) and sets
  no `deny` or `cmddeny` (rule order is not modelled); `cmdallow` is held to the same networks as `allow`.
- `relays-agree`: the Postfix `main.cf` of every host that has a directory under `hosts/` (a retired host's `postfix/`
  directory is left alone) sets the same relay and delivery settings and the same `mynetworks`, and `mynetworks` holds
  only private, loopback or link-local networks, or a network (or part of one) that DHCP serves or that an OpenVPN
  server hands out, which a relay for a globally routed DHCP or VPN network has to trust. A wider network stays
  rejected. A relay that may use IPv6 (`inet_protocols` `all`, the default, or `ipv6`) has `mynetworks` entries that
  together cover every `subnet6` DHCP serves (any non-loopback, non-link-local IPv6 network, when DHCP declares none).
- `vpn-pushes-dhcp-settings`: every OpenVPN server configuration pushes the resolvers and the search list DHCP hands
  out, in the same order (clients try them in sequence), and its VPN network is in the recursor's `allow_from`. A
  `server-bridge` is checked as its client pool, the same network `vpn-networks-agree` uses.
- `vpn-networks-agree`: every client network an OpenVPN server hands out (`server` and `server-ipv6`) and every
  `server-bridge` client pool is permitted by every nginx access list that contains a `deny`, by `mynetworks` of each
  Postfix relay whose host has a `hosts/<host>/` directory (none of those relays is not a failure: `relays-agree`
  skips the same absence), and by the recursor's `allow_from`. nginx rules are read in order, so a `deny all` before
  an `allow` does not count that allow. A server list is not required when every location defines its own access
  rules and a prefix `location /` covers every URI, because nginx then never applies the server list. Access rules
  are applied after the enclosing block has been read, so a parent `deny` written after a child still restricts that
  child, and a child with no access rules of its own inherits the parent's finished list. A Unix-socket `allow` or
  `deny` replaces the inherited list even when it is the only rule in the block. Each routed IPv4 VPN network is also
  a DHCP classless static route (option 121) in every subnet, via a `fixed-address` of a host that serves the
  network and lies on that subnet. A host serves a network when its config is under `server-at-<host>/` or
  `hosts/<host>/openvpn/`; a primary and a backup may both serve it. A bridge client pool is on the bridged LAN, so it
  needs no such
  route, and the classless-route declaration is checked only when a routed IPv4 network exists. The recursor
  check in `vpn-pushes-dhcp-settings` uses that same client pool. The name must already be bound, at global
  scope, to option code 121 as an array of 8-bit integers; dhcpd 4.4.3 accepts that declaration with or without
  spaces around `=`, rejects the name until that definition, and a later definition replaces an earlier one. An
  expression assignment (`option name = concat(...)`, including with no spaces around `=`) is rejected rather than
  mistaken for that binding, so an earlier route list cannot silently survive a replacement the check cannot read.
  A subnet inherits that option from its `shared-network`, or from the global declaration, when it does not set one,
  wherever that declaration sits. Equally specific classless routes that still cover an address are all checked
  before any of them consumes that coverage, so a wrong gateway listed after a correct one for the same prefix is
  still reported. A commented nginx line is not an allow. A `#` or an opening quote starts only at a token boundary,
  so `foo#bar` and `it's` stay one token. A newline starts a new token unless a quoted string is still open, or a
  backslash escapes that newline. Quote state continues across lines. Raw line whitespace is kept while statements
  accumulate, so a trailing backslash followed by spaces is not trimmed into a line-continuation. Whitespace-only
  remainders after a completed statement are cleared so a valid file is not reported unfinished. A quoted directive
  or block name is the same directive. `allow` and `deny` are access rules only in `http`, `stream`, `server`,
  `location` and `limit_except`; the same words inside `map` are lookup keys. A stream server inherits the stream
  block's finished access list. A backslash keeps the next character inside the current nginx token, including
  outside quotes, so an escaped space, `#`, `;`, `{` or `}` is not a delimiter. The `}` of `${...}` stays inside that
  token, and so does a `}` that does not start a token. An escaped newline stays a line break, so the next line's
  first character is not escaped. OpenVPN `dhcp-option` / `DNS` / `DOMAIN-SEARCH` push tokens are compared exactly.
  A relative nginx `include` is
  resolved from `nginx/conf` and read in the block that includes it; an include outside the checkout is left
  alone. `nginx/conf/nginx.conf` itself must resolve inside the checkout. An include path that cannot be
  resolved, including a symlink loop, fails the check. A wildcard include expands `*`, `?` and `[` only in the
  include pattern, matching each component with POSIX globbing, including a character class and a leading `^`
  or `!` negation, and a component that does not start with a dot does not match a hidden name. A path that is
  not a directory is skipped when the pattern continues past it. A pattern that matches nothing, including one
  whose directory is absent, is left alone. A wildcard include directory that cannot be listed fails the check,
  and so does an include path that cannot be examined or read, including a match that is a directory. A
  wildcard include does not list a directory that resolves outside the checkout.
  `${...}` in a directive is text, not a configuration block. An OpenVPN `#` or `;` comment starts only at
  the start of a token. A quoted OpenVPN option name or argument is the same token with the quotes removed
  (`"server"`, `server "198.51.100.0" "255.255.255.0"`). An OpenVPN server directory that cannot be listed,
  including a dangling directory symlink, a `server-at-<host>` path that is not a directory, or a dangling
  `openvpn-clients-servers` symlink, fails both VPN checks, and so does a `.conf` path that is a dangling
  symlink or is not a file. A Postfix directory (including a file where a directory is required for an
  in-scope host), an intermediate `etc` or `etc/postfix` path, or `main.cf` that cannot be examined,
  including a dangling symlink, or that is not a file, fails both relay checks. An absolute nginx include
  glob that stays inside the checkout is expanded from its literal prefix. A wildcard match that cannot be
  resolved fails the check. A DHCP `host` name may be double-quoted; the quotes are stripped before matching
  `server-at-<host>/`. A hostname `fixed-address` is resolved only when `domains` in `dns/zones.yml` is a
  list. A Postfix relay is checked only for the address families its `inet_protocols` enables.
  `relays-agree` and `vpn-networks-agree` share the same in-scope Postfix host list (a hidden `postfix/.…`
  name is skipped).
- `search-domains-match-dhcp`: every static search list in `hosts/*/network/*.y*ml` equals the one DHCP hands out.
  The comparison uses DHCP's `option domain-search` only (here and in `vpn-pushes-dhcp-settings`): a client that gets no
  such option falls back to `domain-name`, which these checks do not read.

Each check is `ok`, `fail` or `skip` (no file of that kind exists, or DHCP, which they compare with, is not readable:
`catalog-readable` has already failed on that). `vpn-networks-agree` fails, rather than skips, when a routed IPv4
VPN network exists and `dhcp/dhcpd.conf` cannot be read, because the route back to the VPN host cannot be checked.
Read-only and offline.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import functools
import ipaddress
import os
import re
import stat
from collections.abc import Callable
from pathlib import Path

import yaml

from app.dns_declared import _load_yaml
from app.infra_agreement import AgreementResult, _dhcp_view, _DhcpView
from app.infra_catalog import _a_records, _dhcp_statements

CHECK_CHRONY = "chrony-serves-the-house-lan-only"
CHECK_RELAYS = "relays-agree"
CHECK_SEARCH = "search-domains-match-dhcp"
CHECK_VPN = "vpn-pushes-dhcp-settings"
CHECK_VPN_NETWORKS = "vpn-networks-agree"

# Time sources (`server`, `pool`, `peer`, `refclock`, `sourcedir`), serving an unsynchronised clock (`local`, `orphan`),
# and directives that pull in files this check does not read (`include`, `confdir`, `sourcedir`).
_CHRONY_FORBIDDEN = frozenset(
    {"confdir", "include", "local", "orphan", "peer", "pool", "refclock", "server", "sourcedir"}
)
_RESOLVED_LIMIT = 8192
_HOST_IDENTITY = frozenset({"mydomain", "myhostname", "myorigin"})
_NGINX_ACCESS = frozenset({"http", "limit_except", "location", "server", "stream"})
_RELAY_KEYS = (
    "inet_interfaces",
    "inet_protocols",
    "mailbox_size_limit",
    "masquerade_domains",
    "masquerade_exceptions",
    "mydestination",
    "mynetworks",
    "relayhost",
    "smtp_sasl_auth_enable",
    "smtp_sasl_security_options",
    "smtp_sasl_tls_security_options",
    "smtp_tls_security_level",
    "smtpd_tls_security_level",
)


def check_hosts(home_dir: Path) -> list[AgreementResult]:
    """Every per-host check, in a fixed order, over the files under `home_dir`."""
    dhcp4 = _read(home_dir / "dhcp" / "dhcpd.conf")
    dhcp6 = _read(home_dir / "dhcp" / "dhcpd6.conf")
    dhcp6_problem = _dhcp6_problem(dhcp6, _exists(home_dir / "dhcp" / "dhcpd6.conf"))
    view = _dhcp_view(dhcp4) if dhcp4 is not None else None
    return [
        _chrony_serves_the_lan(home_dir, dhcp4, dhcp6, dhcp6_problem),
        _relays_agree(home_dir, _lan_networks(dhcp4, dhcp6), dhcp6_problem),
        _vpn_pushes_dhcp(home_dir, view),
        _vpn_networks_agree(home_dir),
        _search_domains_match(home_dir, view),
    ]


def _chrony_serves_the_lan(
    home_dir: Path, dhcp4: str | None, dhcp6: str | None, dhcp6_problem: str | None
) -> AgreementResult:
    files = sorted((home_dir / "hosts").glob("*/chrony/*.conf"))
    if not files:
        return AgreementResult(CHECK_CHRONY, "no hosts/*/chrony/*.conf file exists", "skip")
    if dhcp4 is None:
        return AgreementResult(CHECK_CHRONY, "dhcp/dhcpd.conf is not readable, so the house LAN is not known", "skip")
    lan = _lan_networks(dhcp4, dhcp6)
    if not lan:
        return AgreementResult(
            CHECK_CHRONY,
            "DHCP declares no subnet, so no allow directive can be compared with the house LAN"
            + (f"; {dhcp6_problem}" if dhcp6_problem else ""),
            "fail",
        )
    problems: list[str] = []
    if dhcp6_problem:
        problems.append(dhcp6_problem)
    for path in files:
        name = _relative(path, home_dir)
        text = _read(path)
        if text is None:
            problems.append(f"{name} cannot be read")
            continue
        allowed: set[str] = set()
        saw_allow = False
        for directive in _chrony_directives(text):
            keyword = directive[0].lower()
            if keyword in _CHRONY_FORBIDDEN:
                problems.append(f"{name} has a '{keyword}' directive, which chrony.conf here must not set")
            elif keyword in ("cmddeny", "deny"):
                problems.append(
                    f"{name} has a '{keyword}' directive; the check does not model rule order, so remove it"
                )
            elif keyword in ("allow", "cmdallow"):
                saw_allow = saw_allow or keyword == "allow"
                problem = _chrony_allow_problem(directive[1:], lan)
                if problem:
                    problems.append(f"{name}: {keyword} {problem.removeprefix('allow ')}")
                elif keyword == "allow":
                    allowed.add(str(ipaddress.ip_network(directive[1], strict=False)))
        if not saw_allow:
            problems.append(f"{name} has no allow directive, so it serves no NTP clients")
        problems.extend(
            f"{name} does not allow {network}, which DHCP serves, so those clients get no time from it"
            for network in sorted(lan - allowed)
            if allowed
        )
    if problems:
        return AgreementResult(CHECK_CHRONY, "; ".join(problems), "fail")
    return AgreementResult(
        CHECK_CHRONY, f"{', '.join(_relative(p, home_dir) for p in files)}: allow only {', '.join(sorted(lan))}", "ok"
    )


def _chrony_allow_problem(arguments: list[str], lan: set[str]) -> str | None:
    if len(arguments) != 1:
        return "allow must name exactly one network (allow all, allow with no argument, and other forms are refused)"
    try:
        network = ipaddress.ip_network(arguments[0], strict=False)
    except ValueError:
        return f"allow {arguments[0]} is not a network"
    if str(network) not in lan or "/" not in arguments[0]:
        return f"allow {arguments[0]} is not a network DHCP serves ({', '.join(sorted(lan))})"
    return None


def _chrony_directives(text: str) -> list[list[str]]:
    return [
        line.split()
        for line in (raw.split("#", 1)[0].strip() for raw in text.splitlines())
        if line and not line.startswith(("!", ";", "%"))
    ]


def _lan_lists_problem(lists: tuple[tuple[str, ...], ...], what: str) -> tuple[tuple[str, ...] | None, str | None]:
    """The one list DHCP hands out as `what` (empty when it hands out none, which a file may agree with by setting none
    either), or a problem: different lists in different subnets (one of which may be empty: a subnet that gets none),
    so there is no single list for a file to agree with."""
    non_empty = [found for found in lists if found]
    if not non_empty:
        return (), None
    if len(lists) > 1:
        shown = "; ".join(", ".join(found) or "none" for found in lists)
        return None, f"DHCP hands out different {what}s to different subnets ({shown})"
    return non_empty[0], None


def _lan_networks(dhcp4: str | None, dhcp6: str | None) -> set[str]:
    networks: set[str] = set()
    for text in (dhcp4,) if dhcp4 is not None else ():
        for statement, terminator in _dhcp_statements(text):
            match = re.fullmatch(r"subnet\s+(\S+)\s+netmask\s+(\S+)", statement.strip(), flags=re.IGNORECASE)
            if terminator == "{" and match:
                try:
                    networks.add(str(ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False)))
                except ValueError:
                    continue
    for text in (dhcp6,) if dhcp6 is not None else ():
        for statement, terminator in _dhcp_statements(text):
            match = re.fullmatch(r"subnet6\s+(\S+)", statement.strip(), flags=re.IGNORECASE)
            if terminator == "{" and match:
                try:
                    networks.add(str(ipaddress.ip_network(match.group(1), strict=False)))
                except ValueError:
                    continue
    return networks


def _main_cf_settings(path: Path) -> dict[str, str] | None:
    text = _read(path)
    if text is None:
        return None
    settings: dict[str, str] = {}
    logical: list[str] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] in " \t" and logical:  # Postfix: an indented line continues the previous setting
            logical[-1] += " " + raw.strip()
        else:
            logical.append(raw)
    for line in logical:
        if "=" in line:
            key, value = line.split("=", 1)
            settings[key.strip()] = value.strip()
    return settings


def _within(network: ipaddress.IPv4Network | ipaddress.IPv6Network, served: set[str]) -> bool:
    """Whether `network` is a served DHCP or VPN network, or part of one: a relay for a globally routed network has to
    trust it, and trusting exactly those networks is not trusting public address space at large."""
    for item in served:
        candidate = ipaddress.ip_network(item, strict=False)
        if isinstance(network, ipaddress.IPv4Network) and isinstance(candidate, ipaddress.IPv4Network):
            if network.subnet_of(candidate):
                return True
        elif isinstance(network, ipaddress.IPv6Network) and isinstance(candidate, ipaddress.IPv6Network):
            if network.subnet_of(candidate):
                return True
    return False


def _may_use_ipv4(settings: dict[str, str]) -> bool:
    protocols = (_resolved(settings.get("inet_protocols", "all"), settings) or "all").lower()
    return "all" in protocols or "ipv4" in protocols or "$" in protocols  # unresolved: assume it may


def _may_use_ipv6(settings: dict[str, str]) -> bool:
    protocols = (_resolved(settings.get("inet_protocols", "all"), settings) or "all").lower()
    return "all" in protocols or "ipv6" in protocols or "$" in protocols  # unresolved: assume it may


def _ipv6_problems(settings: dict[str, str], lan6: set[str]) -> list[str]:
    """A relay that may speak IPv6 (`inet_protocols` is `all`, the default, or names ipv6) needs an IPv6 LAN prefix in
    `mynetworks` that covers the IPv6 network(s) DHCP serves (any non-loopback, non-link-local IPv6 network when DHCP
    declares none): without one a client that tried IPv6 is refused relaying ("Relay access denied") instead of falling
    back to IPv4."""
    if not _may_use_ipv6(settings):
        return []
    trusted: list[ipaddress.IPv6Network] = []
    for item in re.split(r"[,\s]+", (_resolved(settings.get("mynetworks", ""), settings) or "").strip()):
        try:
            network = ipaddress.ip_network(item.strip("[]").replace("]/", "/"), strict=False)
        except ValueError:
            continue
        if isinstance(network, ipaddress.IPv6Network) and not (network.is_loopback or network.is_link_local):
            trusted.append(network)
    wanted = [ipaddress.IPv6Network(n) for n in sorted(lan6)]
    if wanted:
        together = list(ipaddress.collapse_addresses(trusted))  # adjacent entries cover a network together
        missing = [str(n) for n in wanted if not any(n.subnet_of(t) for t in together)]
        if missing:
            return [f"inet_protocols allows IPv6 but mynetworks does not cover {', '.join(missing)}, which DHCP serves"]
        return []
    if trusted:
        return []
    return ["inet_protocols allows IPv6 but mynetworks has no IPv6 LAN prefix, so an IPv6 client is refused relaying"]


def _mynetworks_problems(value: str | None, served: set[str]) -> list[str]:
    if value is None:
        return ["mynetworks is not set"]
    problems: list[str] = []
    for item in re.split(r"[,\s]+", value.strip()):
        if not item:
            continue
        try:
            network = ipaddress.ip_network(item.strip("[]").replace("]/", "/"), strict=False)
        except ValueError:
            problems.append(f"mynetworks has {item!r}, which is not a network")
            continue
        if not (network.is_private or network.is_loopback or network.is_link_local or _within(network, served)):
            problems.append(f"mynetworks trusts {item}, which is public address space")
    return problems


def _dhcp6_problem(dhcp6: str | None, exists: bool) -> str | None:
    """Why the `subnet6` blocks read from `dhcp/dhcpd6.conf` cannot be taken as all the IPv6 networks DHCP serves: the
    file exists and cannot be read, or it has an `include`, whose file is not read here."""
    if dhcp6 is None:
        return (
            "dhcp/dhcpd6.conf exists but cannot be read, so the IPv6 networks DHCP serves are not known"
            if exists
            else None
        )
    for statement, _ in _dhcp_statements(dhcp6):
        if statement.split(None, 1)[:1] == ["include"]:
            return "dhcp/dhcpd6.conf has an include statement, so the IPv6 networks DHCP serves are not all known"
    return None


def _classless_binding(statement: str) -> tuple[int, bool] | None:
    """The code and whether the type is an RFC 3442 byte array, or None when the definition is not readable."""
    words = [word.lower() for word in statement.replace("=", " = ").split()]
    code = words[3] if len(words) > 3 else ""
    if len(words) < 8 or words[0] != "option" or words[2] != "code" or words[4] != "=":
        return None
    if not code.isascii() or not code.isdigit():
        return None
    kind = words[5:]
    type_ok = kind in (["array", "of", "integer", "8"], ["array", "of", "unsigned", "integer", "8"])
    try:
        number = int(code)
    except ValueError:
        # int() rejects a decimal string above sys.get_int_max_str_digits() (4300 by default).
        return None
    return number, type_ok


def _dhcp_vpn_scopes(
    text: str,
) -> tuple[
    list[
        tuple[
            str,
            list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None,
            ipaddress.IPv4Network | None,
        ]
    ],
    dict[str, set[str]],
    str | None,
]:
    """Classless routes in effect for each DHCP client scope, and each host block's fixed addresses.

    A scope is a `subnet` block, or the file itself when it has none. A subnet with no option of its own inherits the
    `shared-network` option, and otherwise the global option. None for a scope means that scope hands out no classless
    routes. The string is a parse problem. A route value counts only while the name is bound to option 121.
    """
    binding: tuple[int, bool] | None = None
    global_routes: list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None = None
    global_seen = False
    pending: list[
        tuple[
            str,
            list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None,
            int | None,
            ipaddress.IPv4Network | None,
        ]
    ] = []
    addresses: dict[str, set[str]] = {}
    stack: list[str] = []
    shared_frames: list[tuple[list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None, bool]] = []
    shared_depth: list[int] = []
    host_name = ""
    subnet_name = ""
    subnet_network: ipaddress.IPv4Network | None = None
    subnet_routes: list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None = None
    subnet_seen = False
    subnet_shared: int | None = None
    saw_subnet = False
    for statement, terminator in _dhcp_statements(text):
        words = statement.split()
        keyword = words[0].lower() if words else ""
        if keyword == "include":
            return [], {}, "dhcp/dhcpd.conf has an include statement, so the VPN routes are not all known"
        if terminator == "{":
            kind = keyword
            stack.append(kind)
            if kind == "shared-network":
                shared_frames.append((None, False))
                shared_depth.append(len(shared_frames) - 1)
            elif kind == "subnet" and len(words) >= 4 and words[2].lower() == "netmask":
                saw_subnet = True
                subnet_name = f"{words[1]} netmask {words[3]}"
                try:
                    subnet_network = ipaddress.IPv4Network(f"{words[1]}/{words[3]}", strict=False)
                except ValueError:
                    return [], {}, "dhcp/dhcpd.conf has a subnet that is not an IPv4 network"
                subnet_routes = None
                subnet_seen = False
                subnet_shared = shared_depth[-1] if shared_depth else None
            elif kind == "host" and len(words) >= 2:
                host_name = words[1].strip("\"'")
                addresses.setdefault(host_name, set())
            continue
        if terminator == "}":
            if not stack:
                return [], {}, "dhcp/dhcpd.conf has unbalanced braces, so the VPN routes are not checked"
            kind = stack.pop()
            if kind == "subnet":
                pending.append((subnet_name, subnet_routes if subnet_seen else None, subnet_shared, subnet_network))
                subnet_name = ""
                subnet_network = None
            elif kind == "shared-network" and shared_depth:
                shared_depth.pop()
            elif kind == "host":
                host_name = ""
            continue
        # Normalize `=` before matching the option name so `option name=expr` is not mistaken for a different
        # option, and so a compact expression assignment cannot leave an earlier route list in effect.
        option_tokens = [word.lower() for word in statement.replace("=", " = ").split()]
        if (
            len(option_tokens) >= 2
            and option_tokens[0] == "option"
            and option_tokens[1] == "rfc3442-classless-static-routes"
            and terminator == ";"
        ):
            if "=" in statement:
                # `option name = expr` is an expression assignment (unsupported here). `option name code N = type`
                # is the binding. Treating the former as a binding would leave an earlier route list in effect.
                if len(option_tokens) >= 3 and option_tokens[2] == "=":
                    return (
                        [],
                        {},
                        (
                            "dhcp/dhcpd.conf assigns rfc3442-classless-static-routes with an expression, "
                            "which is not modelled"
                        ),
                    )
                if stack:
                    return [], {}, "dhcp/dhcpd.conf defines the classless static route option inside a block"
                binding = _classless_binding(statement)
                continue
            if binding is None or binding[0] != 121 or not binding[1]:
                return (
                    [],
                    {},
                    (
                        "dhcp/dhcpd.conf does not bind rfc3442-classless-static-routes to option 121 "
                        "as an array of integer 8"
                    ),
                )
            parsed = _classless_routes(statement.split(None, 2)[2] if len(words) > 2 else "")
            if parsed is None:
                return [], {}, "dhcp/dhcpd.conf has a classless static route list that is not RFC 3442"
            if stack and stack[-1] == "subnet":
                subnet_routes = parsed
                subnet_seen = True
            elif stack and stack[-1] == "shared-network" and shared_depth:
                shared_frames[shared_depth[-1]] = (parsed, True)
            elif not stack:
                global_routes = parsed
                global_seen = True
            else:
                where = stack[-1] if stack else "the file"
                return [], {}, f"dhcp/dhcpd.conf sets classless static routes in a {where} block, which is not modelled"
        if host_name and keyword == "fixed-address" and len(words) >= 2:
            for item in statement.split(None, 1)[1].split(","):
                token = item.strip()
                if token:
                    addresses[host_name].add(token)
    if stack:
        return [], {}, "dhcp/dhcpd.conf has unbalanced braces, so the VPN routes are not checked"
    scopes: list[
        tuple[
            str,
            list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None,
            ipaddress.IPv4Network | None,
        ]
    ] = []
    if not saw_subnet:
        scopes.append(("dhcp/dhcpd.conf", global_routes if global_seen else None, None))
    for name, own, shared_index, network in pending:
        if own is not None:
            scopes.append((name, own, network))
        elif shared_index is not None and shared_frames[shared_index][1]:
            scopes.append((name, shared_frames[shared_index][0], network))
        elif global_seen:
            scopes.append((name, global_routes, network))
        else:
            scopes.append((name, None, network))
    return scopes, addresses, None


def _exists(path: Path) -> bool:
    """Whether `path` exists. A path that cannot be examined (a permission error on a parent) counts as existing, so
    it is reported as unreadable and not as absent. `Path.exists()` is not used: from Python 3.14 it answers False for
    every OS error, which would make the two look alike."""
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return True


def _in_scope_relays(home_dir: Path) -> tuple[list[str], list[str]]:
    """Postfix hosts that also have a `hosts/<host>/` directory, and a problem when that tree cannot be listed."""
    root = home_dir / "postfix"
    try:
        entries = sorted(root.iterdir())
    except FileNotFoundError:
        if root.is_symlink():
            return [], ["postfix cannot be listed, so the VPN networks cannot be checked against mynetworks"]
        return [], []
    except OSError:
        return [], ["postfix cannot be listed, so the VPN networks cannot be checked against mynetworks"]
    hosts: list[str] = []
    problems: list[str] = []
    for entry in entries:
        if entry.name.startswith("."):
            continue
        host_dir = _path_state(home_dir / "hosts" / entry.name)
        if host_dir == "unreadable":
            problems.append(f"hosts/{entry.name} cannot be examined")
            continue
        if host_dir != "dir":
            continue
        state = _path_state(entry)
        if state == "unreadable" or (state == "missing" and entry.is_symlink()):
            problems.append(f"{_relative(entry, home_dir)} cannot be examined")
            continue
        if state != "dir":
            problems.append(f"{_relative(entry, home_dir)} cannot be examined")
            continue
        chain = entry
        chain_ok = True
        for part in ("etc", "postfix"):
            chain = chain / part
            part_state = _path_state(chain)
            if part_state == "missing" and not chain.is_symlink():
                chain_ok = False
                break
            if part_state == "unreadable" or part_state == "missing" or part_state != "dir":
                problems.append(f"{_relative(chain, home_dir)} cannot be examined")
                chain_ok = False
                break
        if not chain_ok:
            continue
        main_cf = chain / "main.cf"
        main_state = _path_state(main_cf)
        if main_state == "missing":
            if main_cf.is_symlink():
                problems.append(f"postfix/{entry.name}/etc/postfix/main.cf cannot be examined")
            continue
        if main_state == "unreadable":
            problems.append(f"postfix/{entry.name}/etc/postfix/main.cf cannot be examined")
            continue
        if main_state != "file":
            problems.append(f"postfix/{entry.name}/etc/postfix/main.cf cannot be read")
            continue
        hosts.append(entry.name)
    return hosts, problems


def _nginx_collect_lists(
    block: dict[str, object],
    inherited: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]],
    lists: list[tuple[str, list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]]]],
) -> None:
    """Record each server, location and limit_except whose finished access list contains a deny.

    A location or `limit_except` is reported only when it has its own rules. A server is reported when it may apply,
    including when it inherits from `http` or `stream`. A server list is left out when every location defines its own
    rules and one of them matches every URI.
    """
    rules = block.get("rules")
    own = block.get("own") is True
    source: list[object] = list(rules) if own and isinstance(rules, list) else list(inherited)
    effective: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]] = []
    for item in source:
        if (
            isinstance(item, tuple)
            and len(item) == 2
            and isinstance(item[0], str)
            and (item[1] is None or isinstance(item[1], ipaddress.IPv4Network | ipaddress.IPv6Network))
        ):
            effective.append((item[0], item[1]))
    locations = block.get("locations")
    kind = block.get("kind")
    replaced = (
        kind == "server"
        and block.get("covers_all") is True
        and isinstance(locations, int)
        and locations > 0
        and locations == block.get("own_locations")
    )
    if kind in {"limit_except", "location", "server"} and not replaced:
        if any(action == "deny" for action, _ in effective) and (kind == "server" or own):
            lists.append((str(block.get("where") or ""), effective))
    children = block.get("children")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                _nginx_collect_lists(child, effective, lists)


def _nginx_deny_lists(
    home_dir: Path,
) -> tuple[
    list[tuple[str, list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]]]],
    list[str],
]:
    """Every nginx block that contains a deny, as (where, rules in order).
    A rule is `allow` or `deny`, and its network is None for `all`. Problems name a file that cannot be read.
    Inheritance is resolved after each block is complete, so a parent rule written after a child still applies."""
    root = home_dir / "nginx" / "conf" / "nginx.conf"
    prefix = root.parent
    lists: list[tuple[str, list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]]]] = []
    problems: list[str] = []

    def walk(path: Path, blocks: list[dict[str, object]], active: set[Path]) -> None:
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError):
            problems.append(f"{_relative(path, home_dir)} cannot be resolved")
            return
        if resolved in active:
            problems.append(f"{_relative(path, home_dir)} is included in a cycle, so its allow lists are not checked")
            return
        active.add(resolved)
        state = _path_state(path)
        if state != "file":
            problems.append(f"{_relative(path, home_dir)} cannot be read")
            active.remove(resolved)
            return
        text = _read(path)
        if text is None:
            problems.append(f"{_relative(path, home_dir)} cannot be read")
            active.remove(resolved)
            return
        pending = ""
        start = 0
        quote = ""
        boundary = True
        continued = False
        for number, raw in enumerate(text.splitlines(), 1):
            start_quote = quote
            if not quote and not continued:
                boundary = True
            start_boundary = boundary
            kept, quote, boundary = _without_nginx_comment(raw, quote, boundary)
            continues = _nginx_escapes_newline(kept, start_quote, start_boundary)
            # Keep raw whitespace: trimming a trailing backslash-plus-spaces line would move where a quote
            # can open on the next line and can turn an `allow` inside a multiline string into a rule.
            if not kept.strip() and not pending and not continues:
                continued = False
                continue
            if not pending:
                start = number
                pending = kept
            else:
                pending = f"{pending}\n{kept}"
            continued = continues
            while pending:
                cut = _nginx_statement_end(pending)
                if cut is None:
                    break
                statement, pending = pending[:cut], pending[cut:]
                statement = statement.strip()
                # Between statements only whitespace is insignificant; leaving it in `pending` would keep the
                # previous line as `start` and can fail a valid file as an unfinished directive at EOF.
                if not pending.strip():
                    pending = ""
                words = statement.split()
                if words:
                    words[0] = _nginx_directive(words[0])
                if words[:1] == ["include"] and statement.endswith(";"):
                    included = statement.split(None, 1)[1][:-1].strip().strip("\"'")
                    _nginx_include(home_dir, prefix, path, included, blocks, active, walk, problems)
                if statement.endswith("{"):
                    head = statement[:-1].split()
                    kind = _nginx_directive(head[0]) if head else ""
                    block: dict[str, object] = {
                        "children": [],
                        "rules": [],
                        "own": False,
                        "line": 0,
                        "kind": kind,
                        "header": statement,
                        "locations": 0,
                        "own_locations": 0,
                        "covers_all": False,
                        "where": "",
                    }
                    if blocks:
                        children = blocks[-1].get("children")
                        if isinstance(children, list):
                            children.append(block)
                    blocks.append(block)
                elif statement == "}":
                    if len(blocks) < 2:
                        problems.append(
                            f"{_relative(path, home_dir)} line {start}: extra '}}', so its allow lists are not checked"
                        )
                        active.remove(resolved)
                        return
                    block = blocks.pop()
                    block["where"] = f"{_relative(path, home_dir)} line {block['line'] or start}"
                    if block.get("kind") == "location" and blocks and blocks[-1].get("kind") == "server":
                        parent = blocks[-1]
                        locations = parent.get("locations")
                        own_locations = parent.get("own_locations")
                        parent["locations"] = (locations if isinstance(locations, int) else 0) + 1
                        if block.get("own"):
                            parent["own_locations"] = (own_locations if isinstance(own_locations, int) else 0) + 1
                        if _nginx_location_covers_all(str(block.get("header") or "")):
                            parent["covers_all"] = True
                elif words[:1] in (["allow"], ["deny"]) and statement.endswith(";"):
                    if not blocks:
                        problems.append(f"{_relative(path, home_dir)} line {start}: access rule outside a block")
                        continue
                    if blocks[-1].get("kind") not in _NGINX_ACCESS:
                        continue
                    action = words[0]
                    token = statement.split(None, 1)[1][:-1].strip().strip("\"'") if len(words) > 1 else ""
                    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None
                    if token == "all":
                        network = None
                    elif token == "unix:" or token.startswith("unix:"):
                        blocks[-1]["own"] = True
                        if not blocks[-1]["line"]:
                            blocks[-1]["line"] = start
                        continue
                    else:
                        try:
                            network = ipaddress.ip_network(token, strict=False)
                        except ValueError:
                            problems.append(
                                f"{_relative(path, home_dir)} line {start}: {action} {token} is not an address"
                            )
                            continue
                    rules = blocks[-1]["rules"]
                    if isinstance(rules, list):
                        rules.append((action, network))
                    blocks[-1]["own"] = True
                    if not blocks[-1]["line"]:
                        blocks[-1]["line"] = start
        if pending:
            problems.append(f"{_relative(path, home_dir)} line {start}: directive is not finished")
        active.remove(resolved)

    if not _exists(root):
        problems.append("nginx/conf/nginx.conf does not exist")
        return [], problems
    try:
        inside = root.resolve().is_relative_to(home_dir.resolve())
    except (OSError, RuntimeError):
        problems.append("nginx/conf/nginx.conf cannot be resolved")
        return [], problems
    if not inside:
        problems.append("nginx/conf/nginx.conf resolves outside the checkout")
        return [], problems
    root_block: dict[str, object] = {
        "children": [],
        "rules": [],
        "own": False,
        "line": 0,
        "kind": "",
    }
    blocks: list[dict[str, object]] = [root_block]
    walk(root, blocks, set())
    if len(blocks) != 1:
        problems.append("nginx/conf/nginx.conf has unbalanced braces, so its allow lists are not checked")
        return lists, problems
    _nginx_collect_lists(root_block, [], lists)
    return lists, problems


def _nginx_directive(word: str) -> str:
    """An nginx directive or block name. A surrounding quote pair is not part of the name."""
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


def _nginx_escapes_newline(line: str, quote: str, boundary: bool) -> bool:
    """Whether `line` ends with a backslash that escapes the following newline.

    nginx 1.28.3 keeps the next character (including a newline) inside the current token when a backslash
    precedes it, inside or outside quotes. A backslash followed by any other character on the same line
    escapes that character instead, so trailing spaces after a backslash do not continue the line.
    """
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and index + 1 == len(line):
                return True
            if char == "\\" and index + 1 < len(line):
                index += 2
                continue
            if char == quote:
                quote = ""
            boundary = False
            index += 1
            continue
        if char in "\"'" and boundary:
            quote = char
            boundary = False
            index += 1
            continue
        if char == "\\" and index + 1 == len(line):
            return True
        if char == "\\" and index + 1 < len(line):
            index += 2
            boundary = False
            continue
        if char == "$" and line.startswith("${", index):
            close = line.find("}", index + 2)
            if close < 0:
                return False
            index = close + 1
            boundary = False
            continue
        boundary = boundary if char == "}" else char.isspace() or char in ";{}"
        index += 1
    return False


@functools.cache
def _nginx_fnmatch() -> Callable[..., int]:
    """The C library `fnmatch`, loaded once. Ubuntu's `find_library` runs `ldconfig` on every call."""
    library = ctypes.util.find_library("c")
    if library is None:
        raise OSError("C library fnmatch is unavailable")
    matcher = ctypes.CDLL(library).fnmatch
    matcher.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
    matcher.restype = ctypes.c_int
    return matcher


def _nginx_glob_matches(base: Path, pattern: str, home_dir: Path) -> list[Path]:
    """Paths matching an nginx include pattern. `base` and every literal component stay literal.

    A missing directory, or a pattern that matches nothing, yields no paths. A path that is not a directory is skipped
    when the pattern continues past it, which nginx 1.28.3 also does. A directory that exists and cannot be listed
    raises OSError, because an empty result would hide files nginx may still read. A directory that resolves outside
    the checkout is left alone, so a symlink escape cannot list outside the checkout. An absolute pattern starts at
    its literal directory prefix inside the checkout, so a match under the checkout is not skipped because `/` is
    outside.
    """
    try:
        home = home_dir.resolve()
    except (OSError, RuntimeError) as error:
        raise PermissionError(home_dir) from error
    parts = [part for part in pattern.split("/") if part not in ("", ".")]
    if pattern.startswith("/"):
        start = Path("/")
        index = 0
        while index < len(parts) and not any(char in parts[index] for char in "*?["):
            start = start / parts[index]
            index += 1
        if not _nginx_path_inside(start, home):
            return []
        current = [start]
        parts = parts[index:]
    else:
        current = [base]
    for part in parts:
        nxt: list[Path] = []
        wildcard = any(char in part for char in "*?[")
        for directory in current:
            if not _nginx_path_inside(directory, home):
                continue
            if not wildcard:
                candidate = directory / part
                state = _path_state(candidate)
                if state == "missing":
                    if candidate.is_symlink() and _nginx_path_inside(candidate, home):
                        nxt.append(candidate)
                    continue
                if state == "unreadable":
                    raise PermissionError(candidate)
                if _nginx_path_inside(candidate, home):
                    nxt.append(candidate)
                continue
            try:
                entries = list(directory.iterdir())
            except (FileNotFoundError, NotADirectoryError):
                continue
            for entry in entries:
                if entry.name.startswith(".") and not part.startswith("."):
                    continue
                if _nginx_name_matches(entry.name, part) and _nginx_path_inside(entry, home):
                    nxt.append(entry)
        current = nxt
    return sorted(current)


def _nginx_include(
    home_dir: Path,
    prefix: Path,
    current: Path,
    included: str,
    blocks: list[dict[str, object]],
    active: set[Path],
    walk: Callable[[Path, list[dict[str, object]], set[Path]], None],
    problems: list[str],
) -> None:
    """Read an include that stays inside the checkout, in the block that included it.
    A relative include is resolved from the main config directory. An absolute include outside the checkout is a
    distro file and is left alone."""
    pattern = Path(included) if Path(included).is_absolute() else prefix / included
    if any(char in included for char in "*?["):
        if not _nginx_pattern_inside(included, prefix, home_dir):
            return
        try:
            matches = _nginx_glob_matches(prefix, included, home_dir)
        except OSError:
            problems.append(f"{_relative(current, home_dir)} includes {included}, which cannot be examined")
            return
        for match in matches:
            try:
                inside = match.resolve().is_relative_to(home_dir.resolve())
            except (OSError, RuntimeError):
                problems.append(f"{_relative(current, home_dir)} includes {included}, which cannot be resolved")
                return
            if not inside:
                continue
            state = _path_state(match)
            if state == "missing":
                problems.append(f"{_relative(current, home_dir)} includes {included}, which cannot be read")
                return
            if state == "unreadable":
                problems.append(f"{_relative(current, home_dir)} includes {included}, which cannot be examined")
                return
            if state == "file":
                walk(match, blocks, active)
                continue
            problems.append(f"{_relative(current, home_dir)} includes {included}, which cannot be read")
            return
        return
    try:
        inside = pattern.resolve().is_relative_to(home_dir.resolve())
    except (OSError, RuntimeError):
        problems.append(f"{_relative(current, home_dir)} includes {included}, which cannot be resolved")
        return
    if inside:
        walk(pattern, blocks, active)


def _nginx_location_covers_all(header: str) -> bool:
    """Whether a location header matches every URI. Prefix `/` and `^~ /` do; an exact or regex location does not."""
    words = [word.strip("\"'") for word in header[:-1].split()]
    if words[:1] != ["location"]:
        return False
    args = words[1:]
    if args[:1] == ["^~"]:
        args = args[1:]
    return args == ["/"]


def _nginx_name_matches(name: str, pattern: str) -> bool:
    """Whether one path component matches an nginx include pattern.

    nginx 1.28.3 uses POSIX globbing: `[[:alpha:]]` is a character class and `[^x]` negates the class. The C library
    `fnmatch` implements that; Python's `fnmatch` does not.
    """
    return _nginx_fnmatch()(os.fsencode(pattern), os.fsencode(name), 0) == 0


def _nginx_path_inside(path: Path, home: Path) -> bool:
    """Whether `path` resolves inside the already-resolved checkout root.

    Raises OSError when `path` cannot be resolved, so a symlink loop is reported rather than treated as outside.
    """
    try:
        return path.resolve().is_relative_to(home)
    except RuntimeError as error:
        raise OSError(path) from error


def _nginx_pattern_inside(included: str, prefix: Path, home_dir: Path) -> bool:
    """Whether the literal prefix of an include pattern resolves inside the checkout."""
    cut = len(included)
    for index, char in enumerate(included):
        if char in "*?[":
            cut = index
            break
    literal = included[:cut]
    if included.startswith("/"):
        current = Path(literal or "/")
    else:
        current = prefix / literal if literal else prefix
    if cut < len(included) and not literal.endswith("/"):
        current = current.parent
    try:
        home = home_dir.resolve()
    except (OSError, RuntimeError):
        return True
    while True:
        state = _path_state(current)
        if state == "unreadable":
            return True
        if state != "missing":
            try:
                return current.resolve().is_relative_to(home)
            except (OSError, RuntimeError):
                return True
        if current.parent == current:
            return False
        current = current.parent


def _nginx_statement_end(text: str) -> int | None:
    """Index just past the first `;` or `{`, or a `}` that starts a token, outside quotes and `${...}`.

    None means the statement is unfinished. The braces of `${host}` are part of the variable, not a block.
    A `}` inside an unquoted token stays in that token.
    """
    quote = ""
    boundary = True
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and index + 1 < len(text):
                index += 2
                continue
            if char == quote:
                quote = ""
            boundary = False
            index += 1
            continue
        if char in "\"'" and boundary:
            quote = char
            boundary = False
            index += 1
            continue
        if char == "\\" and index + 1 < len(text):
            index += 2
            boundary = False
            continue
        if char == "$" and text.startswith("${", index):
            close = text.find("}", index + 2)
            if close < 0:
                return None
            index = close + 1
            boundary = False
            continue
        if char in ";{" or (char == "}" and boundary):
            return index + 1
        boundary = char.isspace()
        index += 1
    return None


def _nginx_permits(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    rules: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]],
) -> bool:
    """Whether nginx's first matching access rule allows every address of `network`.
    An address no rule matches is allowed. A deny that covers only part of the network rejects it."""
    pending: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [network]
    for action, spec in rules:
        if not pending:
            return True
        if spec is None:
            return action == "allow"
        kept: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for part in pending:
            if part.version != spec.version or not part.overlaps(spec):
                kept.append(part)
                continue
            if action == "deny":
                return False
            if isinstance(part, ipaddress.IPv4Network) and isinstance(spec, ipaddress.IPv4Network):
                if part.subnet_of(spec):
                    continue
                if spec.subnet_of(part):
                    kept.extend(part.address_exclude(spec))
                    continue
            elif isinstance(part, ipaddress.IPv6Network) and isinstance(spec, ipaddress.IPv6Network):
                if part.subnet_of(spec):
                    continue
                if spec.subnet_of(part):
                    kept.extend(part.address_exclude(spec))
                    continue
            kept.append(part)
        pending = kept
    return True


def _path_state(path: Path) -> str:
    """`file`, `dir`, `other`, `missing` or `unreadable`.

    `Path.exists()`, `is_file()` and `is_dir()` are not used: from Python 3.14 each answers False for a permission
    error, which would hide a path the check still has to read.
    """
    try:
        mode = path.stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError:
        return "unreadable"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    return "other"


def _read(path: Path) -> str | None:
    try:
        return path.read_text()
    except (OSError, UnicodeDecodeError):
        return None


def _networks_in(value: str | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The networks in a Postfix `mynetworks` value.
    An entry that is not a network is left out; `relays-agree` reports it."""
    found: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    if value is None:
        return found
    for item in re.split(r"[,\s]+", value.strip()):
        if not item:
            continue
        try:
            found.append(ipaddress.ip_network(item.strip("[]").replace("]/", "/"), strict=False))
        except ValueError:
            continue
    return found


def _relative(path: Path, home_dir: Path) -> str:
    """`path` as a name under the checkout. An absolute include is still named relative to a relative `--home-dir`."""
    try:
        return str(path.relative_to(home_dir))
    except ValueError:
        pass
    try:
        return str(path.resolve().relative_to(home_dir.resolve()))
    except (OSError, RuntimeError, ValueError):
        return str(path)


def _resolved(value: str | None, settings: dict[str, str]) -> str | None:
    """`value` with `$name` and `${name}` replaced by that setting of the same file, until nothing changes (at most 50
    passes, which also stops a cycle). The settings that name the host itself (`$myhostname` and the ones derived from
    it) stay as written: they differ per host by design."""
    if value is None:
        return None
    for _ in range(50):
        replaced = re.sub(
            r"\$\{?(\w+)\}?",
            lambda m: m.group(0) if m.group(1) in _HOST_IDENTITY else settings.get(m.group(1), m.group(0)),
            value,
        )
        if replaced == value:
            break
        if len(replaced) > _RESOLVED_LIMIT:  # a value naming a setting twice doubles each pass: give up, unresolved
            return "$"
        value = replaced
    return value


def _relays_agree(home_dir: Path, served: set[str], dhcp6_problem: str | None) -> AgreementResult:
    hosts, relay_problems = _in_scope_relays(home_dir)
    if not hosts:
        if relay_problems:
            return AgreementResult(CHECK_RELAYS, "; ".join(relay_problems), "fail")
        return AgreementResult(CHECK_RELAYS, "no host under hosts/ has a postfix/<host>/etc/postfix/main.cf", "skip")
    settings: dict[str, dict[str, str]] = {}
    problems: list[str] = [*relay_problems]
    trusted = set(served)
    servers, _unread = _vpn_server_networks(home_dir)
    trusted.update(str(network) for _path, network, _routed in servers)
    lan6 = {n for n in served if ":" in n}
    for host in hosts:
        found = _main_cf_settings(home_dir / "postfix" / host / "etc" / "postfix" / "main.cf")
        if found is None:
            problems.append(f"postfix/{host}/etc/postfix/main.cf cannot be read")
            continue
        settings[host] = found
        problems.extend(
            f"postfix/{host}: {problem}"
            for problem in _mynetworks_problems(_resolved(found.get("mynetworks"), found), trusted)
        )
        problems.extend(f"postfix/{host}: {problem}" for problem in _ipv6_problems(found, lan6))
    if len(settings) > 1:
        first, *others = sorted(settings)
        for key in _RELAY_KEYS:
            for other in others:
                mine, theirs = settings[first].get(key), settings[other].get(key)
                mine, theirs = _resolved(mine, settings[first]), _resolved(theirs, settings[other])
                if mine != theirs:
                    problems.append(f"{key} is {mine!r} on {first} but {theirs!r} on {other}")
    if dhcp6_problem and any(_may_use_ipv6(found) for found in settings.values()):
        problems.append(dhcp6_problem)
    for host, found in settings.items():
        if "$" in (_resolved(found.get("relayhost"), found) or ""):
            problems.append(f"postfix/{host}: relayhost refers to a parameter that is not set in main.cf")
    if problems:
        return AgreementResult(CHECK_RELAYS, "; ".join(dict.fromkeys(problems)), "fail")
    return AgreementResult(CHECK_RELAYS, f"{', '.join(hosts)} relay with the same settings", "ok")


def _search_domains_match(home_dir: Path, view: _DhcpView | None) -> AgreementResult:
    files = sorted([*(home_dir / "hosts").glob("*/network/*.yaml"), *(home_dir / "hosts").glob("*/network/*.yml")])
    lists: list[tuple[Path, list[str]]] = []
    problems: list[str] = []
    for path in files:
        try:
            found_lists = _search_lists(_load_yaml(path), set())
        except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError, RecursionError):
            problems.append(f"{_relative(path, home_dir)} cannot be read")
            continue
        lists.extend((path, found) for found in found_lists)
    if not lists and not problems:
        return AgreementResult(CHECK_SEARCH, "no hosts/*/network/*.yaml file sets a search list", "skip")
    if view is None:
        return AgreementResult(CHECK_SEARCH, "dhcp/dhcpd.conf is not readable", "skip")
    problems.extend(f"{override}; set the search list in a subnet" for override in view.search_overrides)
    wanted, problem = _lan_lists_problem(view.search_lists, "search list")
    if wanted is None:
        if problem:
            problems.append(problem)
        return AgreementResult(CHECK_SEARCH, "; ".join(problems), "fail")
    for path, found in lists:
        if tuple(found) != wanted:
            handed_out = ", ".join(wanted) or "none"
            problems.append(f"{_relative(path, home_dir)} searches {', '.join(found)} but DHCP hands out {handed_out}")
    if problems:
        return AgreementResult(CHECK_SEARCH, "; ".join(problems), "fail")
    return AgreementResult(
        CHECK_SEARCH, f"{len(lists)} static search list(s) equal DHCP's: {', '.join(wanted) or 'none'}", "ok"
    )


def _search_lists(data: object, seen: set[int]) -> list[list[str]]:
    """Every `search:` list in a parsed YAML document. A node reached through an alias is visited once, so a file of
    chained aliases cannot make the walk grow with the number of paths through it."""
    found: list[list[str]] = []
    if not isinstance(data, (dict, list)) or id(data) in seen:
        return found
    seen.add(id(data))
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "search" and isinstance(value, list):
                found.append([str(item) for item in value])
            else:
                found.extend(_search_lists(value, seen))
    else:
        for item in data:
            found.extend(_search_lists(item, seen))
    return found


def _vpn_pushes_dhcp(home_dir: Path, view: _DhcpView | None) -> AgreementResult:
    servers: list[tuple[Path, str, list[list[str]]]] = []
    unreadable: list[str] = []
    for path in _vpn_server_files(home_dir, unreadable):
        text = _read(path)
        if text is not None:
            text = re.sub(r"(?m)^([ \t]*)--", r"\1", text)  # OpenVPN accepts a leading -- on a directive in a file
        if text is None:
            unreadable.append(f"{_relative(path, home_dir)} cannot be read")
            continue
        plain = _vpn_without_comments(text)
        directives = [_vpn_tokens(line) for line in plain.splitlines() if line.strip()]
        if any(tokens[:1] in (["server"], ["server-bridge"], ["server-ipv6"]) for tokens in directives):
            servers.append((path, text, directives))
    if not servers and not unreadable:
        return AgreementResult(CHECK_VPN, "no OpenVPN server configuration exists", "skip")
    if view is None:
        if unreadable:
            return AgreementResult(
                CHECK_VPN,
                "; ".join([*unreadable, "dhcp/dhcpd.conf is not readable"]),
                "fail",
            )
        return AgreementResult(CHECK_VPN, "dhcp/dhcpd.conf is not readable", "skip")
    problems: list[str] = [*unreadable, *view.resolver_order_overrides, *view.search_overrides]
    resolvers, problem = _lan_lists_problem(view.resolver_lists, "resolver list")
    searches, search_problem = _lan_lists_problem(view.search_lists, "search list")
    allowed = _recursor_allow_from(home_dir / "dns" / "recursor.yml")
    if resolvers is None:
        problems.append(problem or "")
    if searches is None:
        problems.append(search_problem or "")
    if allowed is None:
        problems.append("dns/recursor.yml has no readable allow_from list, so the VPN networks cannot be checked")
    for path, _text, directives in servers:
        name = _relative(path, home_dir)
        if any(tokens[:1] == ["config"] for tokens in directives):
            problems.append(f"{name} has a config directive (an include), so its pushes are not all read")
        bridges: list[tuple[str, str, str, str]] = []
        bridge_directives = 0
        saw_empty_server = False
        specs: list[str] = []
        pushed_dns: list[str] = []
        pushed_search: list[str] = []
        for tokens in directives:
            option = tokens[0] if tokens else ""
            if option == "server":
                if len(tokens) >= 3:
                    specs.append(f"{tokens[1]}/{tokens[2]}")
                else:
                    saw_empty_server = True
            elif option == "server-ipv6":
                if len(tokens) >= 2:
                    specs.append(tokens[1])
                else:
                    saw_empty_server = True
            elif option == "server-bridge":
                bridge_directives += 1
                if len(tokens) >= 5:
                    bridges.append((tokens[1], tokens[2], tokens[3], tokens[4]))
            elif option == "push" and len(tokens) >= 2:
                argument = tokens[1]
                words = argument.split()
                # OpenVPN option names and DHCP option types are case-sensitive; clients ignore a mismatched push.
                if words and words[0] == "dns":
                    problems.append(
                        f"{name} pushes a dns option, which this check does not read (and which overrides dhcp-option)"
                    )
                elif len(words) >= 3 and words[0] == "dhcp-option" and words[1] == "DNS":
                    pushed_dns.append(words[2])
                elif len(words) >= 3 and words[0] == "dhcp-option" and words[1] == "DOMAIN-SEARCH":
                    pushed_search.append(words[2])
        if bridge_directives > len(bridges):
            problems.append(f"{name} is a server-bridge with no client pool, so allow_from coverage is not checked")
        if resolvers is not None and tuple(pushed_dns) != resolvers:
            problems.append(
                f"{name} pushes resolvers {', '.join(pushed_dns) or 'none'}, DHCP {', '.join(resolvers) or 'none'}"
            )
        if searches is not None and tuple(pushed_search) != searches:
            pushed = ", ".join(pushed_search) or "none"
            problems.append(f"{name} pushes the search list {pushed}, DHCP {', '.join(searches) or 'none'}")
        for bridge_net, bridge_mask, pool_start, pool_end in bridges:
            pool = _vpn_bridge_pool(path, home_dir, bridge_net, bridge_mask, pool_start, pool_end)
            if isinstance(pool, str):
                problems.append(pool)
                continue
            specs.extend(str(network) for network in pool)
        if not specs and saw_empty_server:
            problems.append(f"{name} has a server directive with no network, so allow_from coverage is not checked")
        if allowed is None:
            continue
        for spec in specs:
            try:
                vpn = ipaddress.ip_network(spec, strict=False)
            except ValueError:
                problems.append(f"{name} has a server directive ({spec}) that is not a network")
                continue
            if not _covered(vpn, allowed):
                problems.append(f"{name}: its VPN network {vpn} is not in the recursor's allow_from")
    if problems:
        return AgreementResult(CHECK_VPN, "; ".join(dict.fromkeys(problems)), "fail")
    return AgreementResult(CHECK_VPN, f"{len(servers)} VPN server(s) push DHCP's resolvers and search list", "ok")


def _classless_routes(value: str) -> list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None:
    """RFC 3442 routes in an option-121 value, or None when the list is not a complete set of routes."""
    parts = [part.strip() for part in value.split(",")]
    if not parts or any(not part.isascii() or not part.isdigit() for part in parts):
        return None
    try:
        numbers = [int(part) for part in parts]
    except ValueError:
        # int() rejects a decimal string above sys.get_int_max_str_digits() (4300 by default).
        return None
    if any(number > 255 for number in numbers):
        return None
    routes: list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] = []
    index = 0
    while index < len(numbers):
        width = numbers[index]
        index += 1
        if width > 32:
            return None
        count = (width + 7) // 8
        if index + count + 4 > len(numbers):
            return None
        octets = numbers[index : index + count] + [0] * (4 - count)
        index += count
        gateway = ipaddress.IPv4Address(bytes(numbers[index : index + 4]))
        index += 4
        routes.append((ipaddress.IPv4Network((bytes(octets), width), strict=False), gateway))
    return routes


def _covered(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network, allowed: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
) -> bool:
    """Whether every address of `network` is allowed, also when adjacent entries together cover it."""
    if isinstance(network, ipaddress.IPv4Network):
        v4 = ipaddress.collapse_addresses(a for a in allowed if isinstance(a, ipaddress.IPv4Network))
        return any(network.network_address in a and network.broadcast_address in a for a in v4)
    v6 = ipaddress.collapse_addresses(a for a in allowed if isinstance(a, ipaddress.IPv6Network))
    return any(network.network_address in a and network.broadcast_address in a for a in v6)


def _recursor_allow_from(path: Path) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None:
    """The networks of the recursor's `incoming.allow_from` (the DNS ACL; the webservice has its own). None when the
    list is absent, unreadable or uses a negated entry (`!net`), which this check does not model."""
    try:
        data = _load_yaml(path)
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError, RecursionError):
        return None
    incoming = data.get("incoming") if isinstance(data, dict) else None
    entries = incoming.get("allow_from") if isinstance(incoming, dict) else None
    if not isinstance(entries, list):
        return None
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in entries:
        try:
            networks.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            return None  # a negated or malformed entry: do not guess
    return networks or None


def _vpn_host(path: Path) -> str | None:
    """The host that serves a config: `openvpn-clients-servers/server-at-<host>/` or `hosts/<host>/openvpn/`.

    None when the directory does not say.
    """
    parent = path.parent.name
    if parent.startswith("server-at-") and parent != "server-at-":
        return parent.removeprefix("server-at-")
    if parent == "openvpn" and path.parent.parent.parent.name == "hosts" and path.parent.parent.name:
        return path.parent.parent.name
    return None


def _vpn_networks_agree(home_dir: Path) -> AgreementResult:
    servers, problems = _vpn_server_networks(home_dir)
    if not servers and not problems:
        return AgreementResult(CHECK_VPN_NETWORKS, "no OpenVPN server configuration exists", "skip")
    if not servers:
        return AgreementResult(CHECK_VPN_NETWORKS, "; ".join(problems), "fail")
    nginx_lists, nginx_problems = _nginx_deny_lists(home_dir)
    problems.extend(nginx_problems)
    relays, relay_problems = _in_scope_relays(home_dir)
    problems.extend(relay_problems)
    relay_ipv4: dict[str, bool] = {}
    relay_ipv6: dict[str, bool] = {}
    relay_networks: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
    for host in relays:
        settings = _main_cf_settings(home_dir / "postfix" / host / "etc" / "postfix" / "main.cf")
        if settings is None:
            problems.append(f"postfix/{host}/etc/postfix/main.cf cannot be read")
            continue
        relay_networks[host] = _networks_in(_resolved(settings.get("mynetworks"), settings))
        relay_ipv4[host] = _may_use_ipv4(settings)
        relay_ipv6[host] = _may_use_ipv6(settings)
    allowed = _recursor_allow_from(home_dir / "dns" / "recursor.yml")
    if allowed is None:
        problems.append("dns/recursor.yml has no readable allow_from list, so the VPN networks cannot be checked")
    dhcp: str | None = None
    scopes: list[
        tuple[
            str,
            list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]] | None,
            ipaddress.IPv4Network | None,
        ]
    ] = []
    addresses: dict[str, set[str]] = {}
    if any(routed and isinstance(network, ipaddress.IPv4Network) for _, network, routed in servers):
        dhcp = _read(home_dir / "dhcp" / "dhcpd.conf")
        if dhcp is None:
            problems.append("dhcp/dhcpd.conf cannot be read, so the VPN routes cannot be checked")
        else:
            scopes, addresses, route_problem = _dhcp_vpn_scopes(dhcp)
            if route_problem:
                problems.append(route_problem)
            else:
                addresses = _resolved_fixed_addresses(addresses, _zones_for_fixed_addresses(home_dir))
    hosts_by_network: dict[ipaddress.IPv4Network | ipaddress.IPv6Network, set[str]] = {}
    for path, network, _routed in servers:
        served_by = _vpn_host(path)
        if served_by is not None:
            hosts_by_network.setdefault(network, set()).add(served_by)
    for path, network, routed in servers:
        name = _relative(path, home_dir)
        for where, rules in nginx_lists:
            if not _nginx_permits(network, rules):
                problems.append(f"{where}: the allow list does not cover VPN network {network} from {name}")
        for host, networks in relay_networks.items():
            if isinstance(network, ipaddress.IPv6Network) and not relay_ipv6.get(host):
                continue
            if isinstance(network, ipaddress.IPv4Network) and not relay_ipv4.get(host):
                continue
            if not _covered(network, networks):
                problems.append(f"postfix/{host}/etc/postfix/main.cf: mynetworks does not cover VPN network {network}")
        if allowed is not None and not _covered(network, allowed):
            problems.append(f"dns/recursor.yml: allow_from does not cover VPN network {network} from {name}")
        if not routed or not isinstance(network, ipaddress.IPv4Network) or dhcp is None or not scopes:
            continue
        host = _vpn_host(path)
        if host is None:
            problems.append(
                f"{name} is not under server-at-<host>/ or hosts/<host>/openvpn/, "
                "so its DHCP route gateway cannot be checked"
            )
            continue
        # A network may be served by more than one host (a primary and a backup): DHCP may route it to any of them.
        serving = sorted(hosts_by_network[network])
        gateways = set().union(*(_vpn_gateways(h, addresses) for h in serving))
        if not gateways:
            problems.append(
                f"dhcp/dhcpd.conf has no fixed-address for {', '.join(serving)}, the host(s) that serve {network}"
            )
            continue
        for scope, routes, subnet in scopes:
            if routes is None:
                problems.append(f"dhcp/dhcpd.conf {scope} hands out no classless route for VPN network {network}")
                continue
            usable = (
                gateways if subnet is None else {addr for addr in gateways if ipaddress.IPv4Address(addr) in subnet}
            )
            if not usable:
                problems.append(
                    f"dhcp/dhcpd.conf {scope} has no fixed-address of {', '.join(serving)} on that subnet "
                    f"for VPN network {network}"
                )
                continue
            wrong = _vpn_route_problem(network, routes, usable)
            if wrong:
                problems.append(f"dhcp/dhcpd.conf {scope} {wrong}")
    if problems:
        return AgreementResult(CHECK_VPN_NETWORKS, "; ".join(dict.fromkeys(problems)), "fail")
    nets = ", ".join(sorted({str(network) for _, network, _routed in servers}))
    return AgreementResult(CHECK_VPN_NETWORKS, f"VPN networks {nets} are allowed and routed", "ok")


def _resolved_fixed_addresses(addresses: dict[str, set[str]], zones: dict | None) -> dict[str, set[str]]:
    """`fixed-address` values as IPv4 addresses. A host name is read through the zones' `a` records, as dhcpd does."""
    resolved: dict[str, set[str]] = {}
    for name, values in addresses.items():
        found: set[str] = set()
        for value in values:
            try:
                found.add(str(ipaddress.IPv4Address(value)))
            except ValueError:
                if zones is not None:
                    found.update(_a_records(zones, value))
        resolved[name] = found
    return resolved


def _vpn_bridge_pool(
    path: Path, home_dir: Path, gateway: str, netmask: str, start: str, end: str
) -> list[ipaddress.IPv4Network] | str:
    """The networks covering a server-bridge client pool, or a problem when the pool cannot be read."""
    name = _relative(path, home_dir)
    try:
        lan = ipaddress.ip_network(f"{gateway}/{netmask}", strict=False)
        first = ipaddress.IPv4Address(start)
        last = ipaddress.IPv4Address(end)
    except ValueError:
        return f"{name} has a server-bridge pool that is not an IPv4 range"
    if not isinstance(lan, ipaddress.IPv4Network) or first not in lan or last not in lan or first > last:
        return f"{name} has a server-bridge pool outside its bridged network"
    return list(ipaddress.summarize_address_range(first, last))


def _vpn_gateways(host: str, addresses: dict[str, set[str]]) -> set[str]:
    """Fixed addresses of DHCP host blocks named for `host`, including numbered interfaces such as `host-0`."""
    found: set[str] = set()
    prefix = f"{host}-"
    for name, values in addresses.items():
        if name == host or (name.startswith(prefix) and name[len(prefix) :].isdigit()):
            found.update(values)
    return found


def _vpn_route_problem(
    network: ipaddress.IPv4Network,
    routes: list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]],
    gateways: set[str],
) -> str | None:
    """Why DHCP does not send `network` to one of `gateways`, or None when the longest matching routes do.
    Several routes may cover the network together. The default route does not count.

    Every equally specific route that still overlaps the uncovered addresses is checked before any of them
    consumes coverage, so a wrong gateway listed after a correct one for the same prefix is still reported.
    """
    overlapping = [(route, gateway) for route, gateway in routes if route.prefixlen > 0 and route.overlaps(network)]
    pending: list[ipaddress.IPv4Network] = [network]
    wrong: set[str] = set()
    for prefix in sorted({route.prefixlen for route, _gateway in overlapping}, reverse=True):
        if not pending:
            break
        for route, gateway in overlapping:
            if route.prefixlen != prefix:
                continue
            if any(part.overlaps(route) for part in pending) and str(gateway) not in gateways:
                wrong.add(str(gateway))
        kept: list[ipaddress.IPv4Network] = []
        for part in pending:
            remaining = [part]
            for route, _gateway in overlapping:
                if route.prefixlen != prefix:
                    continue
                next_remaining: list[ipaddress.IPv4Network] = []
                for piece in remaining:
                    if not piece.overlaps(route):
                        next_remaining.append(piece)
                    elif piece.subnet_of(route):
                        continue
                    else:
                        next_remaining.extend(piece.address_exclude(route))
                remaining = next_remaining
            kept.extend(remaining)
        pending = kept
    if wrong:
        names = ", ".join(sorted(wrong))
        return f"routes VPN network {network} via {names}, not a fixed-address of the VPN host"
    if pending:
        return f"has no classless route for VPN network {network}"
    return None


def _vpn_host_server_files(home_dir: Path, problems: list[str]) -> list[Path]:
    """OpenVPN `server*.conf` files in `hosts/<host>/openvpn/`, for a host that keeps its configs with its notes.

    A directory that cannot be listed is recorded in `problems`, as for `openvpn-clients-servers`. A missing `hosts/`
    or `hosts/<host>/openvpn/` is not a problem: the `server-at-<host>` layout may be all there is.
    """
    hosts = home_dir / "hosts"
    state = _path_state(hosts)
    if state == "missing" and not hosts.is_symlink():
        return []
    if state != "dir":
        problems.append("hosts cannot be listed")
        return []
    try:
        entries = sorted(hosts.iterdir())
    except OSError:
        problems.append("hosts cannot be listed")
        return []
    found: list[Path] = []
    for host_dir in entries:
        if host_dir.name.startswith("."):
            continue
        host_state = _path_state(host_dir)
        if host_state == "unreadable" or (host_state == "missing" and host_dir.is_symlink()):
            problems.append(f"{_relative(host_dir, home_dir)} cannot be listed")
            continue
        if host_state != "dir":
            continue  # a file in hosts/ (a notes page) is not a host directory
        directory = host_dir / "openvpn"
        state = _path_state(directory)
        if state == "missing" and not directory.is_symlink():
            continue
        if state != "dir":
            problems.append(f"{_relative(directory, home_dir)} cannot be listed")
            continue
        try:
            children = sorted(directory.iterdir())
        except OSError:
            problems.append(f"{_relative(directory, home_dir)} cannot be listed")
            continue
        for child in children:
            if child.name.startswith(".") or not (child.name.startswith("server") and child.name.endswith(".conf")):
                continue
            child_state = _path_state(child)
            if child_state == "unreadable":
                problems.append(f"{_relative(child, home_dir)} cannot be examined")
            elif child_state == "file" or (child_state == "missing" and child.is_symlink()):
                found.append(child)
            elif child_state != "missing":
                problems.append(f"{_relative(child, home_dir)} cannot be read")
    return found


def _vpn_server_files(home_dir: Path, problems: list[str]) -> list[Path]:
    """OpenVPN server `*.conf` files: one directory below `openvpn-clients-servers`, and `hosts/<host>/openvpn/`.

    A directory that cannot be listed is recorded in `problems`.
    """
    found_in_hosts = _vpn_host_server_files(home_dir, problems)
    return _vpn_clients_servers_files(home_dir, problems) + found_in_hosts


def _vpn_clients_servers_files(home_dir: Path, problems: list[str]) -> list[Path]:
    """OpenVPN `*.conf` files one directory below `openvpn-clients-servers`."""
    root = home_dir / "openvpn-clients-servers"
    try:
        entries = sorted(root.iterdir())
    except FileNotFoundError:
        if root.is_symlink():
            problems.append("openvpn-clients-servers cannot be listed")
        return []
    except OSError:
        problems.append("openvpn-clients-servers cannot be listed")
        return []
    found: list[Path] = []
    for directory in entries:
        state = _path_state(directory)
        if state == "unreadable" or (state == "missing" and directory.is_symlink()):
            problems.append(f"{_relative(directory, home_dir)} cannot be listed")
            continue
        if state != "dir" or directory.name.startswith("."):
            if (
                state in {"file", "other"}
                and directory.name.startswith("server-at-")
                and directory.name != "server-at-"
            ):
                problems.append(f"{_relative(directory, home_dir)} cannot be listed")
            continue
        try:
            children = sorted(directory.iterdir())
        except OSError:
            problems.append(f"{_relative(directory, home_dir)} cannot be listed")
            continue
        for child in children:
            if child.name.startswith(".") or not child.name.endswith(".conf"):
                continue
            child_state = _path_state(child)
            if child_state == "unreadable":
                problems.append(f"{_relative(child, home_dir)} cannot be examined")
                continue
            if child_state == "file" or (child_state == "missing" and child.is_symlink()):
                found.append(child)
                continue
            if child_state != "missing":
                problems.append(f"{_relative(child, home_dir)} cannot be read")
    return found


def _vpn_server_networks(
    home_dir: Path,
) -> tuple[list[tuple[Path, ipaddress.IPv4Network | ipaddress.IPv6Network, bool]], list[str]]:
    """Each OpenVPN server network, and a problem for a server file or directive that cannot be read as one.

    The flag is true for a routed `server` or `server-ipv6` network, which needs a DHCP return route. A
    `server-bridge` client pool is on the bridged LAN, so it is checked and not routed.
    """
    found: list[tuple[Path, ipaddress.IPv4Network | ipaddress.IPv6Network, bool]] = []
    problems: list[str] = []
    for path in _vpn_server_files(home_dir, problems):
        text = _read(path)
        if text is not None:
            text = _vpn_without_comments(re.sub(r"(?m)^([ \t]*)--", r"\1", text))
        if text is None:
            problems.append(f"{_relative(path, home_dir)} cannot be read")
            continue
        directives = [_vpn_tokens(line) for line in text.splitlines() if line.strip()]
        server_directive = any(tokens[:1] in (["server"], ["server-bridge"], ["server-ipv6"]) for tokens in directives)
        if any(tokens[:1] in (["client"], ["tls-client"]) for tokens in directives) and not server_directive:
            continue
        server_file = _vpn_host(path) is not None or server_directive
        if any(tokens[:1] == ["config"] for tokens in directives) and server_file:
            problems.append(
                f"{_relative(path, home_dir)} has a config directive (an include), so its network is not read"
            )
            continue
        if not server_directive:
            continue
        specs: list[str] = []
        bridges: list[tuple[str, str, str, str]] = []
        bridge_directives = 0
        saw_empty_server = False
        for tokens in directives:
            name = tokens[0] if tokens else ""
            if name == "server":
                if len(tokens) >= 3:
                    specs.append(f"{tokens[1]}/{tokens[2]}")
                else:
                    saw_empty_server = True
            elif name == "server-ipv6":
                if len(tokens) >= 2:
                    specs.append(tokens[1])
                else:
                    saw_empty_server = True
            elif name == "server-bridge":
                bridge_directives += 1
                if len(tokens) >= 5:
                    bridges.append((tokens[1], tokens[2], tokens[3], tokens[4]))
        if bridge_directives > len(bridges):
            problems.append(f"{_relative(path, home_dir)} has a server-bridge with no client pool")
        if not specs and not bridges:
            if saw_empty_server or bridge_directives == 0:
                problems.append(f"{_relative(path, home_dir)} has a server directive with no network")
            continue
        for spec in specs:
            try:
                found.append((path, ipaddress.ip_network(spec, strict=False), True))
            except ValueError:
                problems.append(f"{_relative(path, home_dir)} has a server directive ({spec}) that is not a network")
        for bridge_net, bridge_mask, pool_start, pool_end in bridges:
            problem = _vpn_bridge_pool(path, home_dir, bridge_net, bridge_mask, pool_start, pool_end)
            if isinstance(problem, str):
                problems.append(problem)
                continue
            found.extend((path, network, False) for network in problem)
    return found, problems


def _vpn_tokens(line: str) -> list[str]:
    """OpenVPN tokens on one line, with surrounding quotes removed.

    A double- or single-quoted string is one token, including an empty `\"\"`. The closing quote ends that token, so
    adjacent quoted arguments stay separate. A backslash inside double quotes escapes the next character.
    """
    tokens: list[str] = []
    current: list[str] = []
    quote = ""
    started = False
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if quote == '"' and char == "\\" and index + 1 < len(line):
                current.append(line[index + 1])
                started = True
                index += 2
                continue
            if char == quote:
                quote = ""
                tokens.append("".join(current))
                current = []
                started = False
                index += 1
                continue
            current.append(char)
            started = True
            index += 1
            continue
        if char in " \t":
            if started:
                tokens.append("".join(current))
                current = []
                started = False
            index += 1
            continue
        if char in "\"'":
            quote = char
            started = True
            index += 1
            continue
        current.append(char)
        started = True
        index += 1
    if started:
        tokens.append("".join(current))
    return tokens


def _vpn_without_comments(text: str) -> str:
    """OpenVPN text with comments removed. `#` and `;` start a comment only at the start of a token.

    OpenVPN 2.7.0 accepts `server-bridge 192.0.2.1 255.255.255.0 192.0.2.100 192.0.2.200 # LAN pool` and the same
    line with `;`. A `#` glued to the last address is part of that address, and a quoted `#` is not a comment.
    """
    lines: list[str] = []
    for line in text.splitlines():
        quote = ""
        boundary = True
        cut = len(line)
        index = 0
        while index < len(line):
            char = line[index]
            if quote:
                if quote == '"' and char == "\\":
                    index += 2
                    boundary = False
                    continue
                if char == quote:
                    quote = ""
                index += 1
                boundary = False
                continue
            if char in " \t":
                boundary = True
                index += 1
                continue
            if boundary and char in "#;":
                cut = index
                break
            if boundary and char in "\"'":
                quote = char
            boundary = False
            index += 1
        lines.append(line[:cut])
    return "\n".join(lines)


def _without_nginx_comment(line: str, quote: str, boundary: bool) -> tuple[str, str, bool]:
    """`line` up to a `#` that starts a comment, plus the quote and token-boundary state at the end.

    nginx 1.28.3 starts a comment or a quoted string only at a token boundary. A newline is that boundary
    unless a quoted string is still open. Quote state continues across lines. A backslash keeps the next
    character in the token, and the braces of `${...}` do not end that token. A `}` ends the token only
    when it starts that token.
    """
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and index + 1 < len(line):
                index += 2
                continue
            if char == quote:
                quote = ""
            boundary = False
            index += 1
            continue
        if char in "\"'" and boundary:
            quote = char
            boundary = False
            index += 1
            continue
        if char == "\\" and index + 1 < len(line):
            index += 2
            boundary = False
            continue
        if char == "$" and line.startswith("${", index):
            close = line.find("}", index + 2)
            if close < 0:
                return line, quote, False
            index = close + 1
            boundary = False
            continue
        if char == "#" and boundary:
            return line[:index], quote, boundary
        boundary = boundary if char == "}" else char.isspace() or char in ";{}"
        index += 1
    return line, quote, boundary


def _zones_for_fixed_addresses(home_dir: Path) -> dict | None:
    """`dns/zones.yml` when it can be read as a mapping, so a hostname `fixed-address` can be resolved."""
    path = home_dir / "dns" / "zones.yml"
    if not _exists(path):
        return None
    try:
        data = _load_yaml(path)
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    domains = data.get("domains")
    if domains is not None and not isinstance(domains, list):
        return None
    return data
