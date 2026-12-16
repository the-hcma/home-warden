"""One-shot CLI for dynamic DNS: `dynamic-dns` (see pyproject.toml) / `scripts/dynamic-dns`.

Reads `[dynamic_dns]` from config.toml, discovers this host's public addresses, and updates the configured
Cloudflare names when an address has changed. Exit 0 when the check succeeded (nothing to do, unchanged, or
updated). Exit 1 when discovery or a write failed, or when an enabled job's config.toml cannot be read (that path
records a failed check and alerts, then a later readable check can report recovery). Exit 2 on a usage or
host-guard error.

A successful update does not send mail. A new failure emails `$DYNAMIC_DNS_ALERT_TO`, or `$CATALOG_HEAL_ALERT_TO`
when that is unset, if SMTP settings are saved. The same failure emails again after `$DYNAMIC_DNS_RESEND_SEC`
(default 6 hours), and once more when a later check succeeds. The systemd timer runs this with no flags.

Refuses to run anywhere but the host pinned by `scripts/setup-service --confirm-host`.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from app.catalog_checks import parse_cloudflare_credentials
from app.catalog_health_settings import (
    cloudflare_credentials_path,
    dynamic_dns_alert_resend_seconds,
    enforce_host_guard,
    heal_alert_to,
    max_retries,
    scratch_dir,
    timeout_seconds,
)
from app.dynamic_dns import (
    DynamicDnsStorageError,
    dynamic_dns_state_path,
    load_dynamic_dns_config_strict,
    load_dynamic_dns_state,
    record_config_failure,
    run_dynamic_dns,
)
from app.timefmt import format_timestamp


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Update configured Cloudflare names to this host's public addresses.")
    parser.add_argument("--cloudflare-credentials", type=Path, default=cloudflare_credentials_path())
    parser.add_argument("--timeout", type=float, default=timeout_seconds())
    parser.add_argument("--max-retries", type=int, default=max_retries())
    parser.add_argument("--state-file", type=Path, default=dynamic_dns_state_path())
    parser.add_argument("--snapshot-dir", type=Path, default=scratch_dir() / "dns-sync-snapshots")
    parser.add_argument("--alert-to", default=os.environ.get("DYNAMIC_DNS_ALERT_TO") or heal_alert_to())
    parser.add_argument("--dry-run", action="store_true", help="Show what would change; write nothing and send no mail")
    return parser


def main() -> int:
    try:
        args = build_arg_parser().parse_args()
    except ValueError as exc:
        print(f"dynamic-dns: {exc}", file=sys.stderr)
        return 2
    if not enforce_host_guard("dynamic-dns"):
        print("dynamic-dns: this host is not the designated home-warden host", file=sys.stderr)
        return 2
    try:
        config = load_dynamic_dns_config_strict()
        cf_headers = None
        credentials_error = None
        if config.enabled and config.names:
            try:
                cf_headers = parse_cloudflare_credentials(args.cloudflare_credentials)
            except (OSError, ValueError) as exc:
                # PermissionError (and other OSError) when the file exists but is unreadable must record a failed
                # check and alert, same as a malformed credentials file — not crash the timer with the prior UI state.
                credentials_error = str(exc)
    except DynamicDnsStorageError as exc:
        # Only an already-enabled job's broken config is a failed check. The timer is installed everywhere; a host
        # that never turned dynamic DNS on should not alert every two minutes for a malformed config.toml.
        print(f"dynamic-dns: {exc}", file=sys.stderr)
        try:
            previous = load_dynamic_dns_state(args.state_file)
        except DynamicDnsStorageError:
            previous = None
        if previous is None or not previous.enabled:
            return 2
        if not args.dry_run:
            try:
                record_config_failure(
                    str(exc),
                    state_path=args.state_file,
                    alert_to=args.alert_to,
                    resend_seconds=dynamic_dns_alert_resend_seconds(),
                )
            except ValueError as resend_exc:
                print(f"dynamic-dns: {resend_exc}", file=sys.stderr)
                return 2
        return 1
    try:
        state = run_dynamic_dns(
            config,
            cf_headers=cf_headers,
            timeout=args.timeout,
            max_retries=args.max_retries,
            state_path=args.state_file,
            snapshot_dir=args.snapshot_dir,
            dry_run=args.dry_run,
            alert_to=args.alert_to,
            credentials_error=credentials_error,
            resend_seconds=dynamic_dns_alert_resend_seconds(),
        )
    except ValueError as exc:
        print(f"dynamic-dns: {exc}", file=sys.stderr)
        return 2
    when = format_timestamp(state.checked_at) if state.checked_at else ""
    if not config.enabled:
        print(f"dynamic-dns: disabled ({when})")
        return 0
    if not config.names:
        print(f"dynamic-dns: no names configured ({when})")
        return 0
    if not state.ok:
        print(f"dynamic-dns: failed ({when}): {state.error}", file=sys.stderr)
        return 1
    planned = [item.name for item in state.names if item.a == "would-update" or item.aaaa == "would-update"]
    changed = [item.name for item in state.names if item.a == "updated" or item.aaaa == "updated"]
    if planned:
        print(f"dynamic-dns: would update {', '.join(planned)} ({when})")
    elif changed:
        print(f"dynamic-dns: updated {', '.join(changed)} ({when})")
    else:
        print(f"dynamic-dns: unchanged ({when})")
    if state.ipv6_note:
        print(f"dynamic-dns: {state.ipv6_note}", file=sys.stderr)
    for item in state.names:
        if args.dry_run and item.ipv6:
            print(f"dynamic-dns: {item.name} AAAA {item.ipv6} ({item.ipv6_source}): {item.aaaa}")
        elif item.detail and item.aaaa == "skipped":
            print(f"dynamic-dns: {item.name}: {item.detail}", file=sys.stderr)
    return 0
