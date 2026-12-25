"""TEMPORARY (home-warden#273): CLI for cloudflare_token_migrate; delete with it once the migration is done.

Usage:
  scripts/cloudflare-token-migrate                    # preview: lists the zones and permissions, changes nothing
  scripts/cloudflare-token-migrate --apply --zone example.com   # create the token, verify it, swap the file
                                                      # (--zone once per zone in use, or --all-zones)
  scripts/cloudflare-token-migrate --confirm-revoked  # after rolling the global key in the dashboard

Exit: 0 ok, 1 the migration failed, the credentials or bootstrap file is not usable, or the old key still works,
2 usage error or not the pinned host.
Refuses to run anywhere but the host pinned by `scripts/setup-service --confirm-host` (with --apply, which writes
the credentials file, and --confirm-revoked, which reads the backup holding the old key).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.catalog_health_settings import cloudflare_credentials_path, enforce_host_guard, timeout_seconds
from app.cloudflare_token_migrate import DEFAULT_TOKEN_NAME, MigrateOptions, MigrationError, confirm_revoked, migrate


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Replace the Cloudflare global API key with a scoped token (#273).")
    parser.add_argument("--credentials", type=Path, default=cloudflare_credentials_path())
    parser.add_argument("--zone", action="append", default=[], help="Limit the token to this zone (repeatable)")
    parser.add_argument(
        "--all-zones", action="store_true", help="With --apply and no --zone: grant every zone the global key sees"
    )
    parser.add_argument(
        "--bootstrap-token-file",
        type=Path,
        default=None,
        help="0600 file with a token holding 'API Tokens Write', if Cloudflare refuses the global key for tokens",
    )
    parser.add_argument("--token-name", default=DEFAULT_TOKEN_NAME)
    parser.add_argument("--timeout", type=float, default=timeout_seconds())
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--apply", action="store_true", help="Create the token and swap the file (default: preview)")
    action.add_argument(
        "--confirm-revoked", action="store_true", help="Check the old key is rejected (never deletes the backup)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if (args.apply or args.confirm_revoked) and not enforce_host_guard("cloudflare-token-migrate"):
        return 2
    try:
        if args.confirm_revoked:
            lines = [confirm_revoked(args.credentials, timeout=args.timeout)]
        else:
            options = MigrateOptions(
                all_zones=args.all_zones,
                bootstrap_token_file=args.bootstrap_token_file,
                notify=lambda message: print(message, file=sys.stderr),
                only_zones=tuple(args.zone),
                timeout=args.timeout,
                token_name=args.token_name,
            )
            lines = migrate(args.credentials, apply=args.apply, options=options)
    except MigrationError as exc:
        print(f"cloudflare-token-migrate: {exc}", file=sys.stderr)
        _remind_bootstrap(args)
        return 1
    for line in lines:
        print(line)
    _remind_bootstrap(args)
    return 0


def _remind_bootstrap(args: argparse.Namespace) -> None:
    """The bootstrap token only exists for this migration: it must not outlive it."""
    if args.bootstrap_token_file is not None:
        print(
            f"reminder: revoke the 'API Tokens Write' token in {args.bootstrap_token_file} in the dashboard after its "
            "last use, and delete that file",
            file=sys.stderr,
        )


if __name__ == "__main__":
    sys.exit(main())
