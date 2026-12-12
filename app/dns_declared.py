"""Reconcile Cloudflare to a declared file of public records, and export a zone in that shape (issue 83 of the
served-config repository).

The file is that repository's `dns/external.yml`: `zone:`, then `records:` mapping a name to one entry per type
(`a` / `aaaa` with `addresses:`, or `cname` with `target:`, each with an optional `ttl:` and `proxied:`). `reconcile`
applies it one name and type at a time through the existing, snapshot-backed syncers (`sync_dns_address_set`,
`sync_dns_record`), so a write is read back and checked against the zone's own nameserver like any other `dns-sync`
write. It only ever touches the names and types the file lists: a record of any other type or name (MX, TXT, CAA, an
undeclared host) is neither read for change nor written, and `undeclared_records` names the A, AAAA and CNAME ones so
they show as drift. That repository's validator (`dns/scripts/validate-external`) is the pull-request check; this
loader re-checks what a write depends on, because a bad file here costs a real record.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard

import yaml

from app.catalog_checks import CF_API_BASE, SyncResult, _cf_request, candidate_zone_names, sync_dns_record
from app.dns_address_set import parse_address_set, sync_dns_address_set

AUTO_TTL = 1  # Cloudflare's "automatic"


@dataclass(frozen=True)
class Declared:
    zone: str
    records: tuple[DeclaredRecord, ...]


@dataclass(frozen=True)
class DeclaredRecord:
    name: str
    rtype: str  # "A" | "AAAA" | "CNAME"
    values: tuple[str, ...]  # the addresses, or the one CNAME target
    ttl: int  # seconds, AUTO_TTL for automatic
    proxied: bool


TTL_MAX = 86400


TTL_MIN = 60


def change_diff(declared: Declared, before: list[dict], results: list[SyncResult]) -> str:
    """The records `results` created or updated (or would, on a dry run), as a diff against the `before` listing:
    `###` names the record set, `@@` the zone, `-` a record that goes, `+` one that arrives, a space one that stays.
    A TTL or proxied change shows as a `-` and a `+` of the same address. Empty when nothing changes."""
    changing = {r.service for r in results if r.status in ("created", "updated", "would-create", "would-update")}
    lines: list[str] = []
    for record in declared.records:
        if f"{record.name} {record.rtype}" not in changing:
            continue
        old = [
            _record_line(str(r.get("content")).rstrip("."), r.get("ttl"), bool(r.get("proxied", False)))
            for r in before
            if str(r["name"]).lower() == record.name and r["type"] == record.rtype
        ]
        new = [_record_line(value, record.ttl, record.proxied) for value in record.values]
        lines += [f"### {record.name} {record.rtype}", f"@@ zone {declared.zone} @@"]
        lines += [f"-{line}" for line in sorted(set(old) - set(new))]
        lines += [f" {line}" for line in new if line in old]
        lines += [f"+{line}" for line in new if line not in old]
    return "\n".join(lines)


def export_yaml(zone: str, live: list[dict]) -> str:
    """The zone's A, AAAA and CNAME records in the declared-file shape, names sorted ASCII. Raises ValueError for a
    set whose records differ in TTL or proxied flag (the file holds one of each per set)."""
    grouped: dict[str, dict[str, dict]] = {}
    for record in live:
        name = str(record["name"]).lower()
        rtype = str(record["type"]).lower()
        if rtype not in _TYPES:
            continue
        entry = grouped.setdefault(name, {}).setdefault(
            rtype, {"values": [], "ttl": record.get("ttl"), "proxied": bool(record.get("proxied", False))}
        )
        if entry["ttl"] != record.get("ttl") or entry["proxied"] != bool(record.get("proxied", False)):
            raise ValueError(f"{name} {rtype.upper()} has records with different TTL or proxied flag: cannot export")
        entry["values"].append(str(record["content"]).rstrip(".") if rtype == "cname" else str(record["content"]))
    lines = [
        f"# Exported from the Cloudflare zone {zone}: A, AAAA and CNAME records only.",
        f"zone: {_scalar(zone)}",
        "records:",
    ]
    for name in sorted(grouped):
        lines.append(f"  {_scalar(name, key=True)}:")
        for rtype in _TYPES:
            entry = grouped[name].get(rtype)
            if entry is None:
                continue
            lines.append(f"    {rtype}:")
            if rtype == "cname":
                lines.append(f"      target: {_scalar(entry['values'][0])}")
            else:
                lines.append(f"      addresses: [{', '.join(_scalar(v) for v in sorted(entry['values']))}]")
            lines.append(f"      ttl: {'auto' if entry['ttl'] == AUTO_TTL else entry['ttl']}")
            if entry["proxied"]:
                lines.append("      proxied: true")
    return "\n".join(lines) + "\n"


def list_zone_records(zone: str, cf_headers: dict[str, str], timeout: float, max_retries: int) -> list[dict]:
    """Every A, AAAA and CNAME record of the Cloudflare zone `zone`, across all pages. Raises RuntimeError when the
    zone is not found or the listing cannot be shown complete (a partial list would hide records from the drift
    report and from an export), and lets a Cloudflare API error through."""
    zones = _cf_request(f"{CF_API_BASE}/zones?name={urllib.parse.quote(zone)}", cf_headers, timeout, max_retries)
    found = zones.get("result") or []
    if not found:
        raise RuntimeError(f"no Cloudflare zone named {zone}")
    zone_id = found[0]["id"]
    records: list[dict] = []
    page = 1
    while True:
        url = f"{CF_API_BASE}/zones/{zone_id}/dns_records?per_page={_PER_PAGE}&page={page}"
        data = _cf_request(url, cf_headers, timeout, max_retries)
        batch = data.get("result") or []
        pages = (data.get("result_info") or {}).get("total_pages")
        if pages is None and len(batch) >= _PER_PAGE:
            raise RuntimeError(f"the listing of {zone} has {_PER_PAGE} records or more on a page and no page count")
        records += [r for r in batch if r.get("type") in ("A", "AAAA", "CNAME")]
        if pages is None or page >= int(pages):
            return records
        if page >= _MAX_PAGES:
            raise RuntimeError(f"the listing of {zone} has more than {_MAX_PAGES} pages of {_PER_PAGE} records")
        page += 1


def load_declared(path: Path, *, content: bytes | None = None) -> Declared:
    """Read and check the declared file. Raises ValueError (message names the file) for anything a write depends on:
    structure, duplicate keys, names inside the zone, one address family per set, canonical TTLs.

    Pass `content` to parse those bytes instead of reading the path again (so `--require-committed` can hash the
    same bytes it applies against HEAD).
    """
    try:
        data = _load_yaml(path, content=content)
    except OSError as e:
        raise ValueError(f"{path}: cannot read: {e}") from e
    except yaml.YAMLError as e:
        raise ValueError(f"{path}: not valid YAML: {e}") from e
    try:
        return _parse(data)
    except ValueError as e:
        raise ValueError(f"{path}: {e}") from None


def reconcile(
    declared: Declared,
    cf_headers: dict[str, str],
    timeout: float,
    max_retries: int,
    *,
    dry_run: bool = False,
    verify_resolution: bool = True,
    skip_names: frozenset[str] = frozenset(),
) -> list[SyncResult]:
    """Sync every declared record, in file order, and return one result per name and type.

    `skip_names` (lowercased) are names dynamic DNS keeps current. Those records are not written; each comes
    back `manual` so the apply fails closed instead of putting a stale address back.
    """
    results: list[SyncResult] = []
    for record in declared.records:
        label = f"{record.name} {record.rtype}"
        if record.name.lower() in skip_names:
            results.append(
                SyncResult(
                    label,
                    "manual",
                    f"{record.name} is kept current by dynamic DNS; remove it from the declared file",
                )
            )
            continue
        service = {"name": label, "server_name": record.name}
        common = {
            "proxied": record.proxied,
            "dry_run": dry_run,
            "verify_resolution": verify_resolution,
            "ttl": record.ttl,
        }
        if record.rtype == "CNAME":
            results.append(
                sync_dns_record(label, service, record.values[0], cf_headers, timeout, max_retries, **common)
            )
        else:
            # An A and an AAAA may sit side by side at a dual-stack name; a CNAME never may, so it gets no such leave.
            results.append(
                sync_dns_address_set(
                    label,
                    service,
                    list(record.values),
                    cf_headers,
                    timeout,
                    max_retries,
                    allow_other_family=True,
                    **common,
                )
            )
    return results


def zone_conflicts(declared: Declared, cf_headers: dict[str, str], timeout: float, max_retries: int) -> list[str]:
    """The other zones of the Cloudflare account that the syncers could pick for a declared name instead of the
    declared zone. They choose the most specific existing zone that already holds a record, so a declared sub-zone with
    its parent zone also in the account could have a record written to the parent while the listing, the diff and the
    snapshot describe the sub-zone. Reconcile refuses to run while this list is not empty. Raises on an API error."""
    candidates: set[str] = set()
    for record in declared.records:
        candidates.update(candidate_zone_names(record.name))
    candidates.discard(declared.zone)
    found = []
    for candidate in sorted(candidates):
        data = _cf_request(
            f"{CF_API_BASE}/zones?name={urllib.parse.quote(candidate)}", cf_headers, timeout, max_retries
        )
        if data.get("result"):
            found.append(candidate)
    return found


def undeclared_records(declared: Declared, live: list[dict]) -> list[dict]:
    """The live A, AAAA and CNAME records whose name and type the file does not list (drift, never written)."""
    listed = {(r.name, r.rtype) for r in declared.records}
    return sorted(
        (r for r in live if (str(r["name"]).lower(), r["type"]) not in listed),
        key=lambda r: (str(r["name"]), str(r["type"]), str(r.get("content"))),
    )


_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


_MAX_PAGES = 20  # so a huge zone cannot turn a listing into an unbounded loop
_PER_PAGE = 100


_TYPES = ("a", "aaaa", "cname")


def _scalar(text: str, *, key: bool = False) -> str:
    """`text` as a YAML scalar that loads back as exactly that string: plain when YAML reads it plain, double-quoted
    otherwise (a leading `*` is an alias, `2001:1:2:3:4:5:6:7` is a base-60 integer in YAML 1.1, and so on)."""
    probe = f"{{{text}: 1}}" if key else f"[{text}]"
    try:
        loaded = yaml.safe_load(probe)
        same = loaded == ({text: 1} if key else [text])
    except yaml.YAMLError:
        same = False
    return text if same else json.dumps(text)


def _is_name(value: object) -> TypeGuard[str]:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 253
        and value == value.lower()
        and not value.endswith(".")
        and all(_LABEL.fullmatch(label) for label in value.split("."))
    )


def _load_yaml(path: Path, *, content: bytes | None = None) -> object:
    """safe_load that refuses a duplicate mapping key (PyYAML would silently keep the last one)."""

    class _Loader(yaml.SafeLoader):
        pass

    def mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
        seen: set[object] = set()
        for key_node, _ in node.value:
            key = loader.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
            except TypeError:  # a complex key such as `? [a, b]` loads as a list, which cannot be a mapping key
                raise yaml.YAMLError(f"unhashable key at line {key_node.start_mark.line + 1}") from None
            if duplicate:
                raise yaml.YAMLError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return yaml.SafeLoader.construct_mapping(loader, node, deep)

    _Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    if content is not None:
        return yaml.load(content, Loader=_Loader)  # noqa: S506 - a SafeLoader subclass
    with open(path) as handle:
        return yaml.load(handle, Loader=_Loader)  # noqa: S506 - a SafeLoader subclass


def _parse(data: object) -> Declared:
    if not isinstance(data, dict):
        raise ValueError("must be a mapping with `zone:` and `records:`")
    unknown = sorted(str(k) for k in set(data) - {"records", "split_horizon", "zone"})
    if unknown:
        raise ValueError(f"unknown top-level key(s): {', '.join(unknown)}")
    zone = data.get("zone")
    if not _is_name(zone):
        raise ValueError(f"zone {zone!r} is not a valid lower-case zone name")
    records = data.get("records")
    if not isinstance(records, dict) or not records:
        raise ValueError("records must be a non-empty mapping of name to record entries")
    parsed: list[DeclaredRecord] = []
    for name, entry in records.items():
        if not _is_name(name) or not (name == zone or name.endswith("." + zone)):
            raise ValueError(f"{name!r} is not a valid lower-case name inside the zone {zone}")
        if not isinstance(entry, dict) or not entry:
            raise ValueError(f"{name}: must hold at least one of a, aaaa, cname")
        extra = sorted(str(k) for k in set(entry) - set(_TYPES))
        if extra:
            raise ValueError(f"{name}: unknown record type(s) {', '.join(extra)} (only a, aaaa, cname are declared)")
        if "cname" in entry and len(entry) > 1:
            raise ValueError(f"{name}: a CNAME cannot sit next to an address record")
        if "cname" in entry and name == zone:
            raise ValueError(f"{name}: the zone apex cannot be a CNAME")
        for rtype in _TYPES:
            if rtype in entry:
                parsed.append(_parse_record(name, rtype, entry[rtype]))
    return Declared(zone=zone, records=tuple(parsed))


def _parse_record(name: str, rtype: str, body: object) -> DeclaredRecord:
    where = f"{name} {rtype}"
    if not isinstance(body, dict):
        raise ValueError(f"{where}: must be a mapping")
    allowed = {"proxied", "target", "ttl"} if rtype == "cname" else {"addresses", "proxied", "ttl"}
    unknown = sorted(str(k) for k in set(body) - allowed)
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {', '.join(unknown)}")
    ttl = body.get("ttl", "auto")
    if ttl == "auto":
        ttl = AUTO_TTL
    elif not (isinstance(ttl, int) and not isinstance(ttl, bool) and TTL_MIN <= ttl <= TTL_MAX):
        raise ValueError(f"{where}: ttl must be `auto` or a whole number from {TTL_MIN} to {TTL_MAX}, not {ttl!r}")
    proxied = body.get("proxied", False)
    if not isinstance(proxied, bool):
        raise ValueError(f"{where}: proxied must be true or false, not {proxied!r}")
    if proxied and ttl != AUTO_TTL:
        # Cloudflare stores and returns automatic for a proxied record, so any other TTL would differ on every run.
        raise ValueError(f"{where}: a proxied record's ttl must be `auto`, not {body.get('ttl')!r}")
    if rtype == "cname":
        target = body.get("target")
        if not _is_name(target):
            raise ValueError(f"{where}: target {target!r} is not a valid lower-case host name without a trailing dot")
        if target == name:
            raise ValueError(f"{where}: a CNAME cannot point at itself")
        try:
            ipaddress.ip_address(target)
        except ValueError:
            return DeclaredRecord(name, "CNAME", (str(target),), ttl, proxied)
        raise ValueError(f"{where}: target {target} is an IP address: declare an a/aaaa record instead")
    addresses = body.get("addresses")
    if not isinstance(addresses, list) or not addresses or not all(isinstance(a, str) for a in addresses):
        raise ValueError(f"{where}: addresses must be a non-empty list of strings")
    family, canonical = parse_address_set(addresses)
    if family != rtype.upper():
        raise ValueError(f"{where}: holds {family} addresses")
    return DeclaredRecord(name, family, tuple(canonical), ttl, proxied)


def _record_line(value: str, ttl: object, proxied: bool) -> str:
    return f"{value}  (ttl {'auto' if ttl == AUTO_TTL else ttl}, {'proxied' if proxied else 'dns only'})"
