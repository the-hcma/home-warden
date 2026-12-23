"""One-shot CLI for DNS record sync: `catalog-dns-sync` (see pyproject.toml
[project.scripts]) / `uv run python -m app.catalog_dns_sync_cli`.

Usage:
  catalog-dns-sync --target 203.0.113.10
  catalog-dns-sync --target 203.0.113.10 --dry-run
  catalog-dns-sync --target 203.0.113.10 --service my-service
  catalog-dns-sync --target 203.0.113.10 --old-target 198.51.100.7   # also list leftovers
  catalog-dns-sync --target 203.0.113.10 --dns-only mail.example.com   # a name with no catalog vhost
  catalog-dns-sync --target 203.0.113.10 --dns-only mail.example.com=203.0.113.11
  catalog-dns-sync --target 203.0.113.10 --dns-only mail.example.com=203.0.113.11,203.0.113.12   # two A records
  catalog-dns-sync --restore ~/scratch/home-warden/dns-sync-snapshots/<file>.json [--dry-run]
  catalog-dns-sync --declared <served-config>/dns/external.yml [--dry-run]   # reconcile to the declared records
  catalog-dns-sync --export example.com > external.yml   # read-only: a zone in the declared-file shape

`--declared FILE` reconciles Cloudflare to the served-config repository's declared public records: every
name and type the file lists is synced (a round-robin set, a CNAME, an A and an AAAA side by side), nothing else is
touched, and the A, AAAA and CNAME records it does not list are printed as `NOT DECLARED` (drift, never deleted).
`--export ZONE` prints a zone's A, AAAA and CNAME records in that file's shape. Neither takes --target, --service,
--dns-only, --old-target or --proxied (the file carries each record's own TTL and proxied flag).

Before writing anything (unless --dry-run or --no-snapshot), the current records are saved to a
0600 snapshot under $SCRATCH_DIR/dns-sync-snapshots/ (#190), and the write is refused if that can't be
done. `--restore FILE` puts those records back (content, proxied flag, TTL); a record the sync created
is reported, not deleted.

Exit: 0 all synced services created/updated/noop/skipped, 1 any sync
failed (or, with --old-target, records outside the catalog still point at it; or, with --restore,
anything was left for a human), 2 usage/config error.

Refuses to run anywhere but the host pinned by
`scripts/setup-service --confirm-host` (see scripts/lib/host-guard).
"""

from __future__ import annotations

import argparse
import datetime
import html
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from app.catalog_checks import SyncResult, load_catalog, parse_cloudflare_credentials, sync_dns_record
from app.catalog_health_settings import (
    cloudflare_credentials_path,
    dns_sync_target,
    enforce_host_guard,
    max_retries,
    scratch_dir,
    services_json_path,
    timeout_seconds,
)
from app.dns_address_set import parse_address_set, sync_dns_address_set
from app.dns_change_mail import (
    ChangeMail,
    commit_links,
    committed_blob_matches,
    declared_file_commit,
    mail_settings,
    repo_url_for,
    send,
)
from app.dns_cutover import find_stragglers, load_snapshot, restore_snapshot, take_snapshot, write_snapshot
from app.dns_declared import (
    Declared,
    change_diff,
    export_yaml,
    list_zone_records,
    load_declared,
    reconcile,
    undeclared_records,
    zone_conflicts,
)
from app.dynamic_dns import DynamicDnsStorageError, conflicting_owned_names, owned_names


def build_arg_parser() -> argparse.ArgumentParser:
    # No abbreviated flags: --declared and --export refuse the catalog-sync flags by their exact spelling, and an
    # accepted prefix (`--targ`) would slip past that check and be silently ignored.
    parser = argparse.ArgumentParser(
        description="Create/update Cloudflare DNS records for catalog services.", allow_abbrev=False
    )
    parser.add_argument("--services-json", type=Path, default=services_json_path())
    parser.add_argument("--cloudflare-credentials", type=Path, default=cloudflare_credentials_path())
    parser.add_argument("--timeout", type=float, default=timeout_seconds())
    parser.add_argument("--max-retries", type=int, default=max_retries())
    parser.add_argument(
        "--target",
        default=dns_sync_target(),
        help="IP or hostname every synced record should point at (default: $DNS_SYNC_TARGET)",
    )
    parser.add_argument("--proxied", action="store_true", help="Enable Cloudflare proxy (orange-cloud)")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--no-verify-resolution", action="store_true", help="Skip the authoritative-nameserver dig check"
    )
    parser.add_argument("--restore", type=Path, metavar="SNAPSHOT", help="Put the records in this snapshot back")
    parser.add_argument("--snapshot-dir", type=Path, default=scratch_dir() / "dns-sync-snapshots")
    parser.add_argument("--no-snapshot", action="store_true", help="Skip the pre-write snapshot (not recommended)")
    parser.add_argument(
        "--old-target",
        help="Also list records in the catalog's zones still pointing at this IP/hostname that aren't in the catalog",
    )
    parser.add_argument("--service", action="append", dest="services", help="Limit to this service name (repeatable)")
    parser.add_argument(
        "--dns-only",
        action="append",
        default=[],
        metavar="NAME[=TARGET]",
        help=(
            "Also sync this name, which has a Cloudflare record but no catalog vhost, to TARGET (default: --target); "
            "TARGET may be several comma-separated addresses of one family (round-robin A or AAAA). "
            "Repeatable. --service limits catalog services only; names given here are always synced, "
            "snapshotted and, with --old-target, not reported as leftovers"
        ),
    )
    parser.add_argument(
        "--declared",
        type=Path,
        metavar="FILE",
        help="Reconcile Cloudflare to the declared public records in FILE (the served-config repository's file)",
    )
    parser.add_argument(
        "--export",
        metavar="ZONE",
        help="Print ZONE's A, AAAA and CNAME records in the declared-file shape (read-only)",
    )
    parser.add_argument(
        "--no-mail",
        action="store_true",
        help="With --declared: do not mail the change (the mail goes to $DNS_SYNC_MAIL_TO, default root)",
    )
    parser.add_argument(
        "--require-committed",
        action="store_true",
        help=(
            "With --declared: refuse to write (exit 2) unless FILE is exactly what a commit holds "
            "(unattended runs; a manual apply without this flag still warns and writes)"
        ),
    )
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def main() -> int:
    # Same two-error-boundary shape as catalog_health_cli.main: config
    # resolution (argparse defaults calling the settings module's env
    # getters) first, then the load-and-sync flow -- one exit-2 contract
    # for the whole module rather than a try per call.
    try:
        args = build_arg_parser().parse_args()
    except ValueError as e:
        print(f"catalog-dns-sync: {e}", file=sys.stderr)
        return 2

    # --require-committed is declared-only: check before the generic --target requirement so
    # `--require-committed` alone (or with --export) names the real problem instead of "need --target".
    if args.require_committed and args.declared is None:
        print("catalog-dns-sync: --require-committed needs --declared", file=sys.stderr)
        return 2

    # `is not None`: an empty --export "" is a (bad) zone name, not "no mode", and must never fall through to the
    # catalog sync that DNS_SYNC_TARGET would otherwise enable.
    if not args.target and not args.restore and args.declared is None and args.export is None:
        print("catalog-dns-sync: --target is required (or set DNS_SYNC_TARGET)", file=sys.stderr)
        return 2

    if not enforce_host_guard("catalog-dns-sync"):
        return 2

    if args.declared is not None or args.export is not None:
        if args.export is not None and not args.export.strip():
            print("catalog-dns-sync: --export needs a zone name", file=sys.stderr)
            return 2
        conflicts = _mode_conflicts(args)
        if conflicts:
            mode = "--declared" if args.declared is not None else "--export"
            print(f"catalog-dns-sync: {mode} can't be combined with {', '.join(conflicts)}", file=sys.stderr)
            return 2
        return _declared(args) if args.declared is not None else _export(args)

    if args.restore:
        ignored = [
            flag
            for flag, given in (
                ("--target", any(a == "--target" or a.startswith("--target=") for a in sys.argv[1:])),
                ("--service", bool(args.services)),
                ("--old-target", bool(args.old_target)),
                ("--proxied", args.proxied),
                ("--dns-only", bool(args.dns_only)),
            )
            if given
        ]
        if ignored:
            print(
                "catalog-dns-sync: --restore replays the whole snapshot; "
                f"it can't be combined with {', '.join(ignored)}",
                file=sys.stderr,
            )
            return 2
        return _restore(args)

    try:
        catalog = load_catalog(args.services_json)
        cf_headers = parse_cloudflare_credentials(args.cloudflare_credentials)
    except (FileNotFoundError, ValueError) as e:
        print(f"catalog-dns-sync: {e}", file=sys.stderr)
        return 2

    if cf_headers is None:
        print(f"catalog-dns-sync: no Cloudflare credentials at {args.cloudflare_credentials}", file=sys.stderr)
        return 2

    services = catalog.get("services") or []
    if args.services:
        matched = [s for s in services if s.get("name") in args.services]
        unmatched = sorted(set(args.services) - {s.get("name") for s in matched})
        if unmatched:
            print(f"catalog-dns-sync: --service not found in catalog: {', '.join(unmatched)}", file=sys.stderr)
            return 2
        services = matched

    catalog_names = {_normalize_name(str(s.get("server_name", ""))) for s in catalog.get("services") or []}
    try:
        extras = parse_dns_only(args.dns_only, catalog_names)
    except ValueError as e:
        print(f"catalog-dns-sync: {e}", file=sys.stderr)
        return 2
    # (service, target) pairs: the catalog services at --target, then the --dns-only names at theirs.
    jobs = [(s, args.target) for s in services] + [(svc, target or args.target) for svc, target in extras]
    code, protected = _protected_names()
    if code:
        return code
    blocked = _refuse_owned_names(
        [_normalize_name(str(service.get("server_name") or "")) for service, _target in jobs], protected
    )
    if blocked:
        return blocked
    try:
        for _, job_target in jobs:
            _validate_target(job_target)
    except ValueError as e:
        print(f"catalog-dns-sync: {e}", file=sys.stderr)
        return 2

    if not args.dry_run and not args.no_snapshot:
        try:
            snapshot = take_snapshot([svc for svc, _ in jobs], cf_headers, args.timeout, args.max_retries)
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
            snapshot_path = args.snapshot_dir / f"{stamp}.json"
            write_snapshot(snapshot_path, snapshot)
        except Exception as e:
            print(f"catalog-dns-sync: could not snapshot the current records, refusing to write: {e}", file=sys.stderr)
            return 1
        print(f"catalog-dns-sync: snapshot written to {snapshot_path}", file=sys.stderr)

    results = [_sync_job(s, job_target, cf_headers, args) for s, job_target in jobs]

    if args.verbose:
        for r in results:
            print(f"{r.status:14} {r.service:24} {r.detail}", file=sys.stderr)

    print(json.dumps([_result_json(r) for r in results], indent=2))
    if args.old_target:
        try:
            # The whole catalog, not the --service subset: a record of a service we didn't touch isn't a leftover.
            leftovers = find_stragglers(
                (catalog.get("services") or []) + [svc for svc, _ in extras],
                args.old_target,
                cf_headers,
                args.timeout,
                args.max_retries,
            )
        except Exception as e:
            print(f"catalog-dns-sync: could not list records still pointing at {args.old_target}: {e}", file=sys.stderr)
            return 1
        for rec in leftovers:
            print(
                f"catalog-dns-sync: NOT IN CATALOG, still points at {args.old_target}: "
                f"{rec['type']} {rec['name']} (zone {rec['zone']})",
                file=sys.stderr,
            )
        if not leftovers:
            print(f"catalog-dns-sync: no records outside the catalog point at {args.old_target}", file=sys.stderr)
        if leftovers:
            return 1
    return 1 if any(r.status == "failed" for r in results) else 0


def parse_dns_only(specs: list[str], catalog_names: set[str]) -> list[tuple[dict, str | None]]:
    """`--dns-only NAME[=TARGET]` -> [(service-like dict, target or None)]. A name with a Cloudflare record but no
    vhost (no cert, no upstream) is synced like a catalog service. Raises ValueError for a malformed or repeated name,
    or one that is already a catalog server_name (give that one to --service instead)."""
    parsed: list[tuple[dict, str | None]] = []
    seen: set[str] = set()
    for spec in specs:
        name, _, target = spec.partition("=")
        name = _normalize_name(name)
        target = target.strip()
        if not _DNS_ONLY_NAME.match(name):
            raise ValueError(f"--dns-only {spec!r}: {name!r} is not a fully qualified host name")
        if "=" in spec and not target:
            raise ValueError(f"--dns-only {spec!r}: nothing after '='")
        if name in catalog_names:
            raise ValueError(f"--dns-only {name}: already a catalog server_name; it is synced as a catalog service")
        if name in seen:
            raise ValueError(f"--dns-only {name}: given twice")
        seen.add(name)
        parsed.append(({"name": name, "server_name": name}, target or None))
    return parsed


_DNS_ONLY_NAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{0,58}[a-z0-9])$"
)


def _normalize_name(name: str) -> str:
    """Lower-case and drop at most one trailing root dot (two dots stay malformed)."""
    name = name.strip().lower()
    return name[:-1] if name.endswith(".") else name


def _declared(args: argparse.Namespace) -> int:
    """Reconcile to the declared file, then name the live records it does not list."""
    # When --require-committed, pin (commit, subject) first, then require the read bytes to match that
    # commit's blob (not a floating HEAD) so mail and apply stay on the same revision.
    applied_commit: tuple[str, str] | None = None
    if args.require_committed:
        meta = _require_committed_meta(args.declared)
        if isinstance(meta, int):
            return meta
        applied_commit = meta
        try:
            raw = args.declared.read_bytes()
            declared = load_declared(args.declared, content=raw)
            cf_headers = parse_cloudflare_credentials(args.cloudflare_credentials)
        except (FileNotFoundError, OSError, ValueError) as e:
            print(f"catalog-dns-sync: {e}", file=sys.stderr)
            return 2
        refused = _refuse_if_bytes_not_commit(args.declared, raw, applied_commit[0])
        if refused is not None:
            return refused
    else:
        try:
            declared = load_declared(args.declared)
            cf_headers = parse_cloudflare_credentials(args.cloudflare_credentials)
        except (FileNotFoundError, ValueError) as e:
            print(f"catalog-dns-sync: {e}", file=sys.stderr)
            return 2
    code, protected = _protected_names()
    if code:
        return code
    blocked = _refuse_owned_names([record.name for record in declared.records], protected)
    if blocked:
        return blocked
    if cf_headers is None:
        print(f"catalog-dns-sync: no Cloudflare credentials at {args.cloudflare_credentials}", file=sys.stderr)
        return 2

    # The zone as it is now: the "before" of the diff and the base of the drift report. A real run refuses to write
    # without it, like it refuses to write without a snapshot.
    try:
        before = list_zone_records(declared.zone, cf_headers, args.timeout, args.max_retries)
    except Exception as e:
        print(f"catalog-dns-sync: could not list {declared.zone}, refusing to reconcile: {e}", file=sys.stderr)
        return 1

    # The syncers pick the most specific existing zone that holds a name. With a second candidate zone in the
    # account (a declared sub-zone and its parent) a write could land outside the declared zone, so refuse first.
    try:
        conflicts = zone_conflicts(declared, cf_headers, args.timeout, args.max_retries)
    except Exception as e:
        print(f"catalog-dns-sync: could not check the account's zones, refusing to reconcile: {e}", file=sys.stderr)
        return 1
    if conflicts:
        print(
            f"catalog-dns-sync: the account also holds {', '.join(conflicts)}, which the record syncers could pick "
            f"instead of {declared.zone}; refusing to reconcile until that is resolved",
            file=sys.stderr,
        )
        return 1

    snapshot_path: Path | None = None
    if not args.dry_run and not args.no_snapshot:
        names = sorted({r.name for r in declared.records})
        try:
            snapshot = take_snapshot(
                [{"name": n, "server_name": n} for n in names], cf_headers, args.timeout, args.max_retries
            )
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
            path = Path(args.snapshot_dir) / f"{stamp}.json"
            write_snapshot(path, snapshot)
        except Exception as e:
            print(f"catalog-dns-sync: could not snapshot the current records, refusing to write: {e}", file=sys.stderr)
            return 1
        snapshot_path = path
        print(f"catalog-dns-sync: snapshot written to {snapshot_path}", file=sys.stderr)

    results = reconcile(
        declared,
        cf_headers,
        args.timeout,
        args.max_retries,
        dry_run=args.dry_run,
        verify_resolution=not args.no_verify_resolution,
        skip_names=protected,
    )
    if args.verbose:
        for r in results:
            print(f"{r.status:14} {r.service:36} {r.detail}", file=sys.stderr)
    print(json.dumps([_result_json(r) for r in results], indent=2))
    exit_code = 1 if any(r.status in ("failed", "manual") for r in results) else 0

    extra = undeclared_records(declared, before)
    for record in extra:
        print(
            f"catalog-dns-sync: NOT DECLARED: {record['type']} {record['name']} {record.get('content')}",
            file=sys.stderr,
        )
    diff = change_diff(declared, before, results)
    if args.dry_run:
        if diff:
            print(diff, file=sys.stderr)
        changing = [r for r in results if r.status.startswith("would-")]
        print(
            f"catalog-dns-sync: dry run: {len(changing)} of {len(results)} declared record set(s) would change, "
            f"{len(extra)} live record(s) not declared",
            file=sys.stderr,
        )
        return exit_code

    changed = [r for r in results if r.status in ("created", "updated")]
    problems = [r for r in results if r.status in ("failed", "manual")]
    if (changed or problems) and not args.no_mail:
        mail = _change_mail(args, declared, results, extra, diff, snapshot_path, applied_commit=applied_commit)
        recipient, mail_cmd = mail_settings()
        if send(mail, recipient, mail_cmd):
            print(f"catalog-dns-sync: change mail sent to {recipient}", file=sys.stderr)
        else:
            print(
                f"ERROR: DNS_SYNC_MAIL_FAILED to={recipient} (the changes above were applied; "
                f"the mail command {mail_cmd!r} failed)",
                file=sys.stderr,
            )
            exit_code = 1
    return exit_code


def _change_mail(
    args: argparse.Namespace,
    declared: Declared,
    results: list[SyncResult],
    extra: list[dict],
    diff: str,
    snapshot_path: Path | None,
    *,
    applied_commit: tuple[str, str] | None = None,
) -> ChangeMail:
    """The mail for a real `--declared` run, laid out like home-wardenette's apply mail.

    `applied_commit` is (hash, subject) pinned at `--require-committed` check time so a later pull cannot
    rename the source of the change in the mail.
    """
    host = os.uname().nodename
    repo_url = repo_url_for(args.declared)
    counts = {s: sum(1 for r in results if r.status == s) for s in ("created", "updated", "noop", "failed", "manual")}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n)
    facts: list[tuple[str, str, str | None]] = [
        ("Host", host, None),
        ("Zone", declared.zone, None),
        ("Declared file", str(args.declared), None),
        ("Result", summary, f"<b>{html.escape(summary)}</b>"),
    ]
    if applied_commit is not None:
        found: tuple[str, str, bool] | None = (applied_commit[0], applied_commit[1], True)
    else:
        try:
            found = declared_file_commit(args.declared)
        except subprocess.TimeoutExpired:
            # Writes already happened: mail without a commit name rather than traceback after the fact.
            found = None
    unfinished = [r for r in results if r.status in ("failed", "manual")]
    notes = [f"{r.status.upper()}: {r.service}: {r.detail}" for r in unfinished]
    if unfinished:
        notes.insert(
            0,
            f"{len(unfinished)} record set(s) did not finish, and a failed write may have partly applied: the change "
            "below lists only what is confirmed. Run --dry-run to see what remains.",
        )
    if found and not found[2]:
        # The file on disk is not what that commit holds, so naming the commit would point at the wrong content.
        facts.append(("Declared file state", "has uncommitted changes; no commit is named", None))
        notes.insert(0, "The declared file has uncommitted changes: what was applied is not what any commit holds.")
    elif found:
        commit, subject, _ = found
        facts.append(("Subject", subject, None))
        links = commit_links(repo_url, commit, subject)
        for label, text, url in links:
            link = f'<a href="{html.escape(url, quote=True)}" style="color:#0969da">{html.escape(text)}</a>'
            facts.append((label, f"{text} {url}", link))
        if not links:
            # No repository URL to link under: the commit is still known, so name it without a link.
            facts.append(("Commit", commit[:12], None))
    if snapshot_path is not None:
        facts.append(("Snapshot", str(snapshot_path), None))
        # Skip shutdown when the units were never installed (manual --declared only); still
        # fail closed if an installed writer cannot be stopped. Revert prose stays in the note —
        # Put back must remain valid Bash (no trailing "then …" after a semicolon).
        put_back = (
            "if systemctl cat home-warden-declared-dns.path >/dev/null 2>&1 || "
            "systemctl cat home-warden-declared-dns.timer >/dev/null 2>&1; then "
            "sudo systemctl disable --now home-warden-declared-dns.path "
            "home-warden-declared-dns.timer && "
            "sudo systemctl stop home-warden-declared-dns.service; "
            "fi && "
            f"catalog-dns-sync --restore {shlex.quote(str(snapshot_path))} "
            f"--cloudflare-credentials {shlex.quote(str(args.cloudflare_credentials))}"
        )
        facts.append(("Put back", put_back, None))
        notes.append(
            "Put back stops the declared-dns path/timer and oneshot when those units exist: a "
            "restore that only rewrites Cloudflare is undone by the next reconcile unless the "
            "committed declaration is reverted before automation resumes (see docs/declared-public-dns.md)."
        )
    notes += [f"NOT DECLARED (left alone): {r['type']} {r['name']} {r.get('content')}" for r in extra]
    subject_line = f"dns-sync on {host}: reconciled {declared.zone} to the declared records ({summary})"
    nothing = "No change is confirmed." if unfinished else "No record changed."
    return ChangeMail(subject=subject_line, facts=facts, notes=notes, diff=diff or nothing)


def _export(args: argparse.Namespace) -> int:
    try:
        cf_headers = parse_cloudflare_credentials(args.cloudflare_credentials)
    except (FileNotFoundError, ValueError) as e:
        print(f"catalog-dns-sync: {e}", file=sys.stderr)
        return 2
    if cf_headers is None:
        print(f"catalog-dns-sync: no Cloudflare credentials at {args.cloudflare_credentials}", file=sys.stderr)
        return 2
    try:
        text = export_yaml(args.export, list_zone_records(args.export, cf_headers, args.timeout, args.max_retries))
    except Exception as e:
        print(f"catalog-dns-sync: could not export {args.export}: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 0


def _mode_conflicts(args: argparse.Namespace) -> list[str]:
    """The catalog-sync flags (and the other modes) given on the command line next to --declared or --export. The
    environment's DNS_SYNC_TARGET is not a conflict, so this reads the arguments, not the parsed defaults."""

    def given(flag: str) -> bool:
        return any(a == flag or a.startswith(flag + "=") for a in sys.argv[1:])

    flags = ["--target", "--service", "--old-target", "--proxied", "--dns-only", "--restore"]
    conflicts = [flag for flag in flags if given(flag)]
    if args.declared is not None and args.export is not None:
        conflicts.append("--export" if given("--export") else "--declared")
    return conflicts


def _require_committed_meta(path: Path) -> tuple[str, str] | int:
    """(commit, subject) when FILE matches a commit; else exit code 2 (message already printed)."""
    try:
        found = declared_file_commit(path)
    except subprocess.TimeoutExpired:
        print(
            f"catalog-dns-sync: --require-committed: git timed out checking {path}; refusing to reconcile",
            file=sys.stderr,
        )
        return 2
    if found is None:
        print(
            f"catalog-dns-sync: --require-committed: {path} is not in a git checkout "
            "(or git is missing or failed); refusing to reconcile",
            file=sys.stderr,
        )
        return 2
    commit, subject, clean = found
    if not clean or not commit:
        print(
            f"catalog-dns-sync: --require-committed: {path} has uncommitted changes "
            "(or was never committed); refusing to reconcile",
            file=sys.stderr,
        )
        return 2
    return commit, subject


def _refuse_if_bytes_not_commit(path: Path, content: bytes, commit: str) -> int | None:
    """Exit 2 when the bytes about to be applied are not exactly `commit`'s blob for `path`."""
    try:
        matched = committed_blob_matches(path, content, commit=commit)
    except subprocess.TimeoutExpired:
        print(
            f"catalog-dns-sync: --require-committed: git timed out checking {path}; refusing to reconcile",
            file=sys.stderr,
        )
        return 2
    if matched is None:
        print(
            f"catalog-dns-sync: --require-committed: {path} is not in a git checkout "
            "(or git is missing or failed); refusing to reconcile",
            file=sys.stderr,
        )
        return 2
    if not matched:
        print(
            f"catalog-dns-sync: --require-committed: {path} changed underfoot "
            f"(read bytes are not {commit[:12]}); refusing to reconcile",
            file=sys.stderr,
        )
        return 2
    return None


def _protected_names() -> tuple[int, frozenset[str]]:
    """(exit code, names the dynamic DNS job owns). Exit 2 when that config cannot be read."""
    try:
        return 0, owned_names()
    except DynamicDnsStorageError as exc:
        print(f"catalog-dns-sync: {exc}", file=sys.stderr)
        return 2, frozenset()


def _refuse_owned_names(names: list[str], protected: frozenset[str]) -> int | None:
    """1 when `names` includes one dynamic DNS keeps current, else None. Printing is the refusal."""
    overlap = conflicting_owned_names(names, protected)
    if not overlap:
        return None
    print(
        "catalog-dns-sync: " + ", ".join(overlap) + " is kept current by dynamic DNS; this command will not write it",
        file=sys.stderr,
    )
    return 1


def _result_json(result: SyncResult) -> dict[str, str]:
    """The machine-readable fields of one sync result."""
    return {"detail": result.detail, "service": result.service, "status": result.status}


def _restore(args: argparse.Namespace) -> int:
    try:
        snapshot = load_snapshot(args.restore)
        cf_headers = parse_cloudflare_credentials(args.cloudflare_credentials)
    except (FileNotFoundError, ValueError) as e:
        print(f"catalog-dns-sync: {e}", file=sys.stderr)
        return 2
    if cf_headers is None:
        print(f"catalog-dns-sync: no Cloudflare credentials at {args.cloudflare_credentials}", file=sys.stderr)
        return 2
    code, protected = _protected_names()
    if code:
        return code
    blocked = _refuse_owned_names([str(entry.get("name") or "") for entry in snapshot["entries"]], protected)
    if blocked:
        return blocked
    results = restore_snapshot(
        snapshot,
        cf_headers,
        args.timeout,
        args.max_retries,
        dry_run=args.dry_run,
        verify_resolution=not args.no_verify_resolution,
    )
    print(json.dumps([_result_json(r) for r in results], indent=2))
    return 1 if any(r.status in ("failed", "manual") for r in results) else 0


def _sync_job(service: dict, target: str, cf_headers: dict[str, str], args: argparse.Namespace):
    """One name to one address (`sync_dns_record`) or, for a comma-separated target, to a set of addresses."""
    common = {"proxied": args.proxied, "dry_run": args.dry_run, "verify_resolution": not args.no_verify_resolution}
    name = service.get("name", "<unnamed>")
    if "," in target:
        return sync_dns_address_set(
            name, service, target.split(","), cf_headers, args.timeout, args.max_retries, **common
        )
    return sync_dns_record(name, service, target, cf_headers, args.timeout, args.max_retries, **common)


def _validate_target(target: str) -> None:
    """Raise ValueError for a target that cannot be published, before anything is written: a bad address set, or an
    IPv6 address with a scope identifier (`fe80::1%eth0` is node-local). A host name (a CNAME target) passes."""
    if "," in target:
        parse_address_set(target.split(","))
        return
    try:
        parsed = ipaddress.ip_address(target)
    except ValueError:
        return
    if parsed.version == 6 and getattr(parsed, "scope_id", None):
        raise ValueError(f"{target!r}: an IPv6 scope identifier is node-local and cannot be published")


if __name__ == "__main__":
    sys.exit(main())
