"""Agreement checks for the Recursor RPZ zone files in the served-config repository (thehcma/home#143).

The house loads RPZ files into PowerDNS Recursor (`allow` → ads feed → optional threat feed → `block`). The two small
files live in the configuration repository (`dns/rpz-allow.zone`, `dns/rpz-block.zone`); the ads and threat feeds are
written by fetchers and are not checked here (live freshness is `app.infra_rpz_freshness` via infra-health). These
checks are read-only and offline:

- `rpz-allow-covers-forward-zones`: every zone in `recursor.forward_zones` has both an apex and a wildcard
  `CNAME rpz-passthru.` in `dns/rpz-allow.zone`, so a public feed cannot shadow a house name.
- `rpz-local-zones-are-well-formed`: both local zone files have a SOA and an NS, absolute owners, only
  `CNAME .` or `CNAME rpz-passthru.` besides SOA and NS, and no duplicate owners.

When neither RPZ file exists the checks skip (RPZ not adopted in that checkout). If either file exists, both must
exist and pass.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from app.dns_declared import _load_yaml
from app.infra_agreement import AgreementResult

CHECK_RPZ_ALLOW = "rpz-allow-covers-forward-zones"
CHECK_RPZ_SHAPE = "rpz-local-zones-are-well-formed"

_ALLOW_NAME = "dns/rpz-allow.zone"
_BLOCK_NAME = "dns/rpz-block.zone"
_RECURSOR_NAME = "dns/recursor.yml"

# Absolute owner (trailing dot) or `@` (zone apex under $ORIGIN). Relative owners are refused.
_OWNER_ABS = re.compile(r"^(?:@|[A-Za-z0-9_.*=-]+\.)$")
_HOSTNAME_OK = re.compile(r"^(?:[A-Za-z0-9_-]+\.)*[A-Za-z0-9_-]+\.?$")
_RR_LINE = re.compile(
    r"^(?P<owner>\S+)\s+(?:(?P<ttl>\d+)\s+)?(?:IN\s+)?(?P<rtype>SOA|NS|CNAME)\s+(?P<rdata>.+?)\s*$",
    re.IGNORECASE,
)


def check_rpz(home_dir: Path) -> list[AgreementResult]:
    """The two RPZ agreement checks over `home_dir`, in a fixed order."""
    allow_path = home_dir / _ALLOW_NAME
    block_path = home_dir / _BLOCK_NAME
    allow_exists = allow_path.is_file()
    block_exists = block_path.is_file()
    if not allow_exists and not block_exists:
        return [
            AgreementResult(CHECK_RPZ_ALLOW, f"neither {_ALLOW_NAME} nor {_BLOCK_NAME} exists", "skip"),
            AgreementResult(CHECK_RPZ_SHAPE, f"neither {_ALLOW_NAME} nor {_BLOCK_NAME} exists", "skip"),
        ]

    shape = _local_zones_shape(allow_path, block_path, allow_exists, block_exists)
    allow = _allow_covers_forward_zones(home_dir, allow_path, allow_exists)
    return [allow, shape]


def _allow_covers_forward_zones(home_dir: Path, allow_path: Path, allow_exists: bool) -> AgreementResult:
    if not allow_exists:
        return AgreementResult(CHECK_RPZ_ALLOW, f"{_ALLOW_NAME} is missing while {_BLOCK_NAME} exists", "fail")
    zones = _forward_zones(home_dir / _RECURSOR_NAME)
    if zones is None:
        return AgreementResult(
            CHECK_RPZ_ALLOW,
            f"{_RECURSOR_NAME} has no readable recursor.forward_zones list",
            "fail",
        )
    if not zones:
        return AgreementResult(CHECK_RPZ_ALLOW, f"{_RECURSOR_NAME} declares no forward_zones", "skip")
    parsed = _parse_rpz_zone(allow_path, allow=True)
    if parsed.problems:
        return AgreementResult(CHECK_RPZ_ALLOW, "; ".join(parsed.problems), "fail")
    missing: list[str] = []
    for zone in zones:
        apex = _absolute(zone).lower()
        wild = f"*.{apex}"
        if (apex, "cname", "rpz-passthru.") not in parsed.triggers:
            missing.append(apex)
        if (wild, "cname", "rpz-passthru.") not in parsed.triggers:
            missing.append(wild)
    if missing:
        return AgreementResult(
            CHECK_RPZ_ALLOW,
            f"{_ALLOW_NAME} is missing passthru for: {', '.join(missing)}",
            "fail",
        )
    return AgreementResult(
        CHECK_RPZ_ALLOW,
        f"{_ALLOW_NAME} passthru covers every forward_zones apex and wildcard",
        "ok",
    )


def _local_zones_shape(allow_path: Path, block_path: Path, allow_exists: bool, block_exists: bool) -> AgreementResult:
    problems: list[str] = []
    if not allow_exists:
        problems.append(f"{_ALLOW_NAME} is missing while {_BLOCK_NAME} exists")
    if not block_exists:
        problems.append(f"{_BLOCK_NAME} is missing while {_ALLOW_NAME} exists")
    if allow_exists:
        parsed = _parse_rpz_zone(allow_path, allow=True)
        problems.extend(parsed.problems)
        if not parsed.problems and not parsed.has_soa:
            problems.append(f"{_ALLOW_NAME} has no SOA")
        if not parsed.problems and not parsed.has_ns:
            problems.append(f"{_ALLOW_NAME} has no NS")
    if block_exists:
        parsed = _parse_rpz_zone(block_path, allow=False)
        problems.extend(parsed.problems)
        if not parsed.problems and not parsed.has_soa:
            problems.append(f"{_BLOCK_NAME} has no SOA")
        if not parsed.problems and not parsed.has_ns:
            problems.append(f"{_BLOCK_NAME} has no NS")
    if problems:
        return AgreementResult(CHECK_RPZ_SHAPE, "; ".join(problems), "fail")
    return AgreementResult(
        CHECK_RPZ_SHAPE,
        f"{_ALLOW_NAME} and {_BLOCK_NAME} have SOA, NS, absolute owners and only allowed CNAMEs",
        "ok",
    )


class _ParsedRpz:
    def __init__(self) -> None:
        self.problems: list[str] = []
        self.has_soa = False
        self.has_ns = False
        # (owner_lower_abs, rtype_lower, target_lower_abs) for CNAME triggers; SOA/NS only set the flags.
        self.triggers: set[tuple[str, str, str]] = set()
        self.owners_seen: set[str] = set()


def _parse_rpz_zone(path: Path, *, allow: bool) -> _ParsedRpz:
    """Parse one local RPZ file. `allow=True` permits only `rpz-passthru.`; `allow=False` only `.` (NXDOMAIN)."""
    out = _ParsedRpz()
    name = _ALLOW_NAME if allow else _BLOCK_NAME
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        out.problems.append(f"{name} cannot be read: {exc}")
        return out
    origin = "."
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        directive_parts = line.split(None, 1)
        directive = directive_parts[0].upper()
        if directive == "$ORIGIN":
            parts = line.split()
            if len(parts) != 2:
                out.problems.append(f"{name}:{lineno}: malformed $ORIGIN")
                continue
            origin_tok = parts[1]
            if origin_tok != "." and not _HOSTNAME_OK.match(origin_tok.rstrip(".")):
                out.problems.append(f"{name}:{lineno}: malformed $ORIGIN")
                continue
            origin = origin_tok if origin_tok.endswith(".") else f"{origin_tok}."
            continue
        if directive == "$TTL":
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[0-9]+", parts[1]):
                out.problems.append(f"{name}:{lineno}: malformed $TTL")
            continue
        if directive.startswith("$"):
            out.problems.append(f"{name}:{lineno}: unknown directive {directive_parts[0]}")
            continue
        match = _RR_LINE.match(line)
        if match is None:
            out.problems.append(f"{name}:{lineno}: only SOA, NS and CNAME records are allowed")
            continue
        owner_tok = match.group("owner")
        rtype = match.group("rtype").upper()
        rdata = match.group("rdata").strip()
        owner = _resolve_owner(owner_tok, origin)
        if owner is None or not _OWNER_ABS.match(owner if owner != "@" else "@"):
            # _resolve_owner already returns absolute form or None.
            out.problems.append(f"{name}:{lineno}: owner must be absolute (trailing dot) or @")
            continue
        owner_key = owner.lower()
        # Duplicate owners: any second RR for the same owner fails (SOA+NS share @, which is allowed once each type).
        owner_rtype_key = f"{owner_key}|{rtype.lower()}"
        if owner_rtype_key in out.owners_seen:
            out.problems.append(f"{name}:{lineno}: duplicate owner {owner} {rtype}")
            continue
        out.owners_seen.add(owner_rtype_key)
        apex = "@" if origin == "." else origin.lower()
        if rtype == "SOA":
            if owner_key != apex:
                out.problems.append(f"{name}:{lineno}: SOA must be at the zone apex")
                continue
            soa_problem = _soa_rdata_problem(rdata)
            if soa_problem:
                out.problems.append(f"{name}:{lineno}: {soa_problem}")
                continue
            out.has_soa = True
            continue
        if rtype == "NS":
            if owner_key != apex:
                out.problems.append(f"{name}:{lineno}: NS must be at the zone apex")
                continue
            ns_problem = _ns_rdata_problem(rdata)
            if ns_problem:
                out.problems.append(f"{name}:{lineno}: {ns_problem}")
                continue
            out.has_ns = True
            continue
        # CNAME: resolve a relative target against $ORIGIN (a trailing-dot target is already absolute).
        target_abs = _resolve_rdata_name(rdata, origin)
        if target_abs is None:
            out.problems.append(f"{name}:{lineno}: CNAME target is empty")
            continue
        if allow:
            if target_abs.lower() != "rpz-passthru.":
                out.problems.append(f"{name}:{lineno}: allow file CNAME must be rpz-passthru., got {rdata}")
                continue
        else:
            if target_abs != ".":
                out.problems.append(f"{name}:{lineno}: block file CNAME must be . (NXDOMAIN), got {rdata}")
                continue
        out.triggers.add((owner_key, "cname", target_abs.lower()))
    return out


def _soa_rdata_problem(rdata: str) -> str | None:
    parts = rdata.split()
    if len(parts) != 7:
        return f"SOA RDATA needs exactly mname rname and five timers, got {rdata}"
    mname, rname = parts[0], parts[1]
    if not _HOSTNAME_OK.match(mname) or not _HOSTNAME_OK.match(rname):
        return f"SOA mname/rname must be hostnames, got {rdata}"
    for token in parts[2:7]:
        if not re.fullmatch(r"[0-9]+", token):
            return f"SOA timers must be unsigned integers, got {rdata}"
    return None


def _ns_rdata_problem(rdata: str) -> str | None:
    parts = rdata.split()
    if len(parts) != 1 or not _HOSTNAME_OK.match(parts[0]):
        return f"NS RDATA must be one hostname, got {rdata}"
    return None


def _resolve_owner(token: str, origin: str) -> str | None:
    if token == "@":
        # Apex of the RPZ itself (under $ORIGIN .); not a trigger name we compare with forward_zones.
        return "@" if origin == "." else origin
    if token.endswith("."):
        return token
    # Relative: glue under origin. Refuse so a missing trailing dot cannot silently nest under the wrong apex.
    return None


def _resolve_rdata_name(token: str, origin: str) -> str | None:
    """Absolute DNS name for a CNAME target, applying $ORIGIN when the token is relative."""
    raw = token.strip()
    if raw == ".":
        return "."
    if not raw:
        return None
    if raw.endswith("."):
        return raw
    # Relative: under origin. Origin "." means "root", so relative "rpz-passthru" → "rpz-passthru.".
    if origin == ".":
        return f"{raw}."
    return f"{raw}.{origin}"


def _absolute(zone: str) -> str:
    return zone if zone.endswith(".") else f"{zone}."


def _forward_zones(path: Path) -> list[str] | None:
    """Zone names from `recursor.forward_zones`, or None when the file/list is unreadable."""
    try:
        data = _load_yaml(path)
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError, RecursionError):
        return None
    recursor = data.get("recursor") if isinstance(data, dict) else None
    entries = recursor.get("forward_zones") if isinstance(recursor, dict) else None
    if not isinstance(entries, list):
        return None
    zones: list[str] = []
    for item in entries:
        if not isinstance(item, dict):
            return None
        zone = item.get("zone")
        if not isinstance(zone, str) or not zone.strip():
            return None
        zones.append(zone.strip().rstrip(".").lower())
    return zones
