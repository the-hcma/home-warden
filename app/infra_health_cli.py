"""One-shot CLI for `infra-health-check` (pyproject.toml [project.scripts]) / `python -m app.infra_health_cli`.

Reads the infrastructure services from the served-config repository (`HOME_REPO_DIR`, default `~/home`), probes each
one (DNS, NTP, SMTP; DHCP is listed, not probed), checks live ads/threat RPZ feed freshness when `RPZ_ADS_PATH` /
`RPZ_TIF_PATH` are set, and prints the results as JSON.

Usage:
  infra-health-check              # report only: nothing is mailed, nothing is written
  infra-health-check --alert      # the scheduled pass: mail on a new failure, on recovery and on resend
  infra-health-check --verbose

Environment: `HOME_REPO_DIR` (the served-config checkout, default `~/home`); `CATALOG_HEALTH_TIMEOUT_SEC` (the default
`--timeout`, 5); with `--alert` the recipient is a non-empty `INFRA_HEALTH_ALERT_TO`, otherwise the
`[infra_health] alert_to` saved in `config.toml` (none means a stderr line), plus `INFRA_HEALTH_RESEND_SEC`
(the re-alert interval for a failure that persists, 6 hours) and `INFRA_HEALTH_STATE_FILE`
(default `$SCRATCH_DIR/infra-health.state.json`); the SMTP relay is the one saved in `config.toml`.

Exit: 0 every probed service answered, 1 any failed, 2 any other error the run reports: usage, config, an
unreadable state file, another run holding the state lock, an unexpected exception in the run.

Refuses to run anywhere but the host pinned by `scripts/setup-service --confirm-host` (see scripts/lib/host-guard).
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from dataclasses import asdict
from pathlib import Path

from app.catalog_health_settings import (
    enforce_host_guard,
    home_repo_dir,
    infra_alert_resend_seconds,
    infra_alert_to,
    infra_state_path,
    timeout_seconds,
)
from app.infra_health import run_infra_health
from app.smtp_config import load_smtp_config


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Probe the house's DNS, NTP and mail-relay services, and live RPZ feed freshness."
    )
    parser.add_argument("--alert", action="store_true", help="mail on a new failure, on recovery and on resend")
    parser.add_argument("--home-dir", type=Path, default=home_repo_dir())
    parser.add_argument(
        "--timeout", type=float, default=None, help="seconds per probe (default CATALOG_HEALTH_TIMEOUT_SEC)"
    )
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def main() -> int:
    try:
        args = build_arg_parser().parse_args()
    except ValueError as e:
        print(f"infra-health-check: {e}", file=sys.stderr)
        return 2

    if not enforce_host_guard("infra-health-check"):
        return 2

    try:
        results = run_infra_health(
            args.home_dir,
            alert=args.alert,
            alert_to=infra_alert_to(),
            resend_seconds=infra_alert_resend_seconds() if args.alert else 0.0,
            smtp_config=load_smtp_config() if args.alert else None,
            state_path=infra_state_path(),
            timeout=args.timeout if args.timeout is not None else timeout_seconds(),
        )
    except (OSError, ValueError) as e:
        print(f"infra-health-check: {e}", file=sys.stderr)
        return 2
    except Exception:
        # Exit 1 means "a probe failed": an unexpected error in the run is told apart from it with exit 2.
        traceback.print_exc()
        return 2

    if args.verbose:
        for r in results:
            marker = {"ok": "OK", "fail": "FAIL", "skip": "SKIP"}[r.status]
            print(f"{marker:4} {r.role:13} {r.address:40} {r.detail}", file=sys.stderr)

    print(json.dumps([asdict(r) for r in results], indent=2))
    return 1 if any(r.status == "fail" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
