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

`<domain-name>` is each `option domain-name` DHCP declares (they can differ per subnet). An option may repeat (per
subnet or host), and every statement is read wherever it sits: DHCP's statements end at `;`, not at a line end. A DHCP
option the reader needs that is malformed (no `;`) or lists a name instead of an address is a problem, never a silently
missing service. Nothing here is generated, written or validated: a file that is missing or does not parse is reported
in `InfraCatalog.problems` and the services that depend on it are left out, so one broken file cannot make the others
disappear from a report.
"""

from __future__ import annotations

import ipaddress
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
    domains = tuple(
        dict.fromkeys(_dns_name(d) for d in _dhcp_string_options(dhcp4, "domain-name", problems))
        if dhcp4 is not None
        else ()
    )

    services: list[InfraService] = []
    if zones is not None:
        problems.extend(_non_ipv4_a_problems(zones))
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
    ntp_names = [f"ntp.{d}" for d in domains if zones is not None and _a_records(zones, f"ntp.{d}")]
    zone_ntp = [a for name in ntp_names for a in _a_records(zones or {}, name)]
    if ntp_addresses or zone_ntp:
        services.append(
            InfraService(
                addresses=_sorted_unique([*ntp_addresses, *zone_ntp]),
                hosts=(),
                names=tuple(ntp_names),
                role=ROLE_NTP,
            )
        )
    if dhcp6_present:
        services.append(InfraService(addresses=(), hosts=(), names=(), role=ROLE_DHCP6))
    smtp_names = [f"smtp.{d}" for d in domains if zones is not None and _a_records(zones, f"smtp.{d}")]
    if smtp_names:
        services.append(
            InfraService(
                addresses=_sorted_unique(a for name in smtp_names for a in _a_records(zones or {}, name)),
                hosts=(),
                names=tuple(smtp_names),
                role=ROLE_SMTP_RELAY,
            )
        )
    return InfraCatalog(problems=tuple(problems), services=tuple(sorted(services, key=lambda s: s.role)))


def _a_records(zones: dict, owner: str) -> list[str]:
    """The addresses of the `a` records of `owner`, in any zone. Names are compared as DNS does, ignoring case and a
    trailing dot, on both sides: an owner key of `DNS1.lan.example.test.` is the owner `dns1.lan.example.test`."""
    wanted = _dns_name(owner)
    found: list[str] = []
    for domain in zones.get("domains") or []:
        records = domain.get("records") if isinstance(domain, dict) else None
        entries: list = []
        for key, value in records.items() if isinstance(records, dict) else []:
            if isinstance(key, str) and _dns_name(key) == wanted and isinstance(value, list):
                entries.extend(value)
        for entry in entries:
            content = _record_content(entry, "a")
            if content is not None and _is_ipv4(content):
                found.append(content)
    return found


def _record_content(entry: object, record_type: str) -> str | None:
    """The stripped content of an `a`/`ns` entry in either form the converter writes: a bare value (`- a: 192.0.2.10`,
    the zone's default ttl applies) or a mapping with its own ttl (`- a: {content: 192.0.2.10, ttl: 300}`)."""
    value = entry.get(record_type) if isinstance(entry, dict) else None
    if isinstance(value, dict):
        value = value.get("content")
    return value.strip() if isinstance(value, str) else None


def _non_ipv4_a_problems(zones: dict) -> list[str]:
    """A problem for every `a` record whose content is not an IPv4 address (a name would be probed through the system
    resolver, and could pass for an address the zone never declared)."""
    problems: list[str] = []
    for domain in zones.get("domains") or []:
        records = domain.get("records") if isinstance(domain, dict) else None
        for owner, entries in (records or {}).items():
            for entry in entries or []:
                content = _record_content(entry, "a")
                if content is not None and not _is_ipv4(content):
                    problems.append(f"zones.yml: {owner} has an a record {content!r}, which is not an IPv4 address")
    return problems


def _dns_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


def _dhcp_address_list(text: str, option: str, problems: list[str]) -> tuple[str, ...]:
    """The IPv4 addresses of every `option <option> a, b;` statement, or () when the option is absent. A statement
    that is malformed, or that lists anything but addresses (dhcpd allows names), is a problem, and the addresses of
    the others are still returned."""
    found: list[str] = []
    for value in _dhcp_option_values(text, option, problems):
        for item in (part.strip() for part in value.split(",")):
            if _is_ipv4(item):
                found.append(item)
            elif item:
                problems.append(f"dhcpd.conf: option {option} lists {item!r}, which is not an IPv4 address")
            else:
                problems.append(f"dhcpd.conf: option {option} has an empty value or list element")
    return _sorted_unique(found)


def _dhcp_option_values(text: str, option: str, problems: list[str]) -> list[str]:
    """The value text of every well-formed `option <option> ...;` statement; a malformed one (no `;` before the next
    option, statement or block) is a problem and is left out, and the statements after it are still read."""
    values: list[str] = []
    for statement, terminator in _dhcp_statements(text):
        tokens = statement.split(None, 2)
        if len(tokens) < 2 or tokens[0].lower() != "option" or tokens[1].lower() != option.lower():
            continue
        rest = tokens[2] if len(tokens) > 2 else ""
        if terminator != ";":
            problems.append(f"dhcpd.conf: option {option} is malformed (a statement has no ';')")
            continue
        values.append(rest)
    return values


def _dhcp_statements(text: str) -> list[tuple[str, str]]:
    """The text split into (statement, terminator) pairs, where the terminator is the `;`, `{` or `}` that ended it
    (an empty string at the end of the text). Statements do not depend on line breaks, as in dhcpd.conf itself. A `#`
    outside double quotes starts a comment that runs to the end of the line, whether it has the line to itself or
    follows a statement, and a `;`, `{`, `}` or `"` inside a comment means nothing. A `}` with no text before it is kept
    as an empty statement, so a caller can see where a block ends."""
    statements: list[tuple[str, str]] = []
    current: list[str] = []
    quoted = False
    in_comment = False
    escaped = False
    for char in text:
        if in_comment:
            if char == "\n":
                in_comment = False
                current.append(char)
            continue
        if escaped:  # the character after a backslash inside a string is string content, a `"` included
            escaped = False
            current.append(char)
            continue
        if quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == "#" and not quoted:
            in_comment = True
            continue
        if not quoted and char in ";{}":
            statements.append(("".join(current).strip(), char))
            current = []
        else:
            current.append(char)
    tail = "".join(current).strip()
    if tail:
        statements.append((tail, ""))
    split: list[tuple[str, str]] = []
    for statement, terminator in statements:
        pieces = _split_at_options(statement)
        split.extend((piece, "") for piece in pieces[:-1])
        split.append((pieces[-1], terminator))
    # A lone `}` has no text but still ends a block, so callers that track scopes see it.
    return [(statement, terminator) for statement, terminator in split if statement or terminator == "}"]


def _dhcp_string_options(text: str, option: str, problems: list[str]) -> tuple[str, ...]:
    """The distinct values of every `option <option> "value";` statement (in order), or () when it is absent. A value
    that is not a double-quoted string is a problem."""
    found: list[str] = []
    for value in _dhcp_option_values(text, option, problems):
        match = re.fullmatch(r'"([^"]+)"', value.strip())
        if match is None:
            problems.append(f"dhcpd.conf: option {option} is not a quoted string")
        elif match.group(1) not in found:
            found.append(match.group(1))
    return tuple(found)


def _ns_names(zones: dict) -> list[str]:
    """Every name that an `ns` record of a zone's apex or any owner points at, sorted, without the trailing dot."""
    names: set[str] = set()
    for domain in zones.get("domains") or []:
        records = domain.get("records") if isinstance(domain, dict) else None
        for entries in (records or {}).values():
            for entry in entries or []:
                content = _record_content(entry, "ns")
                if content is not None and _dns_name(content):
                    names.add(_dns_name(content))
    return sorted(names)


def _read_text(path: Path, problems: list[str]) -> str | None:
    """The file's text, or None (and a problem) when it cannot be read. Comments are left for `_dhcp_statements`, which
    knows quotes."""
    try:
        text = path.read_text()
    except FileNotFoundError:
        problems.append(f"{path.name} not found under {path.parent}")
        return None
    except (OSError, UnicodeDecodeError) as exc:
        problems.append(f"cannot read {path}: {type(exc).__name__}")
        return None
    return text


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


def _is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _split_at_options(statement: str) -> list[str]:
    """`statement` cut before every `option` keyword that is not its first word (outside double quotes), so a
    statement that lost its `;` does not swallow the one after it. Each piece but the last is unterminated."""
    masked = re.sub(r'"(?:[^"\\]|\\.)*"', lambda match: "x" * len(match.group(0)), statement)
    cuts = [
        m.start()
        for m in re.finditer(r"(?<![\w-])option(?![\w-])", masked, re.IGNORECASE)
        if m.start() > 0 and not _is_expression_operand(masked[: m.start()])
    ]
    bounds = [0, *cuts, len(statement)]
    return [statement[start:end].strip() for start, end in zip(bounds, bounds[1:], strict=False)]


_EXPRESSION_WORDS = frozenset({"and", "concat", "elsif", "exists", "if", "known", "not", "or", "while"})


def _is_expression_operand(before: str) -> bool:
    """True when an `option` that follows `before` reads a value inside an expression (`if option domain-name = "x"`,
    `... and option ntp-servers ...`), not when it starts a declaration that lost its `;`."""
    before = before.rstrip()
    if before.endswith(("=", "(", ",", "!", "~")):
        return True
    words = re.findall(r"[\w-]+", before)
    return bool(words) and words[-1].lower() in _EXPRESSION_WORDS


def _zones_shape_ok(data: dict) -> bool:
    """A `domains` list (required), each domain a mapping whose `records` is a mapping of owner to a list of one-key
    mappings, and every `a` and `ns` entry a mapping with a string `content`: the shape the lookups above read."""
    domains = data.get("domains")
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
            for entry in entries:
                for record_type in ("a", "ns"):
                    if record_type in entry and _record_content(entry, record_type) is None:
                        return False
    return True
