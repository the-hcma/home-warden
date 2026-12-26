"""CLI for cloudflare_token_verify: `cloudflare-token-verify` (see pyproject.toml [project.scripts]).

Usage (as root, because it runs transient system units as each unit's owner):
  sudo scripts/cloudflare-token-verify --unit home-warden-certbot.service --unit home-warden-catalog-heal.service
  sudo scripts/cloudflare-token-verify --unit home-warden-catalog-heal.service --dns-target 203.0.113.10

Prints one `RESULT unit=... check=... subject=... status=ok|fail|not-proven detail=...` line per check.
Exit: 0 every check is ok, 1 any check failed or is not proven, 2 usage error or not run as root.
"""

from __future__ import annotations

import argparse
import math
import os
import subprocess  # nosec B404 -- fixed argv from this tool, never a shell
import sys
from pathlib import Path

from app.catalog_health_settings import timeout_seconds
from app.cloudflare_token_verify import STATUS_OK, VerifyOptions, verify_units


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Prove a systemd unit works with a scoped Cloudflare token (#317).")
    parser.add_argument("--unit", action="append", required=True, help="Unit to check (repeatable)")
    parser.add_argument("--extra-domain", action="append", default=[], help="Also require a dns-01 challenge for NAME")
    parser.add_argument("--catalog", type=Path, default=None, help="services.json whose server_names are also checked")
    parser.add_argument(
        "--dns-target", default="", help="Also run dns-sync --dry-run --target IP (as each --unit's account)"
    )
    parser.add_argument(
        "--dns-declared", default="", help="Also run dns-sync --dry-run --declared FILE (as each --unit's account)"
    )
    parser.add_argument(
        "--dns-only",
        action="append",
        default=[],
        help="With --dns-target: also sync NAME[=IP,...] (a name with no vhost)",
    )
    parser.add_argument("--timeout", type=float, default=None, help="Cloudflare request timeout (s)")
    return parser


def _usage_problem(args: argparse.Namespace) -> str:
    """Why the arguments cannot be run, or an empty string."""
    if args.dns_only and not args.dns_target:
        return "--dns-only needs --dns-target"
    if args.dns_target and args.dns_declared:
        return "use --dns-target or --dns-declared, not both"
    return ""


def _timeout(args: argparse.Namespace) -> float:
    """The Cloudflare timeout in seconds, or NaN when the flag or CATALOG_HEALTH_TIMEOUT_SEC is not a number."""
    try:
        return args.timeout if args.timeout is not None else timeout_seconds()
    except ValueError:
        return float("nan")


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if os.geteuid() != 0:
        print(
            "cloudflare-token-verify: run as root (it starts transient system units as each unit's owner)",
            file=sys.stderr,
        )
        return 2
    problem = _usage_problem(args)
    timeout = _timeout(args)
    if not problem and (not math.isfinite(timeout) or timeout <= 0):
        problem = "the timeout must be a positive number of seconds"
    if problem:
        print(f"cloudflare-token-verify: {problem}", file=sys.stderr)
        return 2
    options = VerifyOptions(
        catalog_path=args.catalog,
        dns_declared=os.path.abspath(args.dns_declared) if args.dns_declared else "",  # dns-sync changes directory
        dns_target=args.dns_target,
        dns_only=tuple(args.dns_only),
        extra_domains=tuple(args.extra_domain),
        timeout=timeout,
    )
    results = verify_units(args.unit, runner=_run, options=options)
    for result in results:
        print(result.format())
    if results and all(r.status == STATUS_OK for r in results):
        print(
            "note: all checks passed. That proves the token works for these probes, not that the unit is identical "
            "(PrivateTmp and the rest of its sandbox, relinking and a credentials file changed later are not covered)."
        )
    return 0 if results and all(r.status == STATUS_OK for r in results) else 1


def _run(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", "timed out")
    except OSError as exc:
        return subprocess.CompletedProcess(argv, 127, "", str(exc))


if __name__ == "__main__":
    sys.exit(main())
