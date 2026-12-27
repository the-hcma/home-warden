"""Fetch and install the HaGeZi TIF Mini threat RPZ for PowerDNS Recursor (thehcma/home#154).

Same validate/atomic install/reload/mail path as `app.rpz_ads_fetch`, with TIF Mini defaults and `RPZ_TIF_*`
environment variables. Live path is required (`RPZ_TIF_PATH` or `--path`).

Environment (all optional except the live path when not passed as a flag):

- `RPZ_TIF_URL` — feed URL (default: HaGeZi TIF Mini `rpz/tif.mini.txt`).
- `RPZ_TIF_PATH` — live file the recursor loads (e.g. `/var/lib/pdns-recursor/rpz/tif.rpz`).
- `RPZ_TIF_TIMEOUT_SEC` — per-attempt HTTP timeout (default 60).
- `RPZ_TIF_CONNECT_TIMEOUT_SEC` — connect timeout (default 10); folded into the request timeout.
- `RPZ_TIF_RETRIES` — extra attempts after the first for transient errors only (default 2).
- `RPZ_TIF_MIN_RATIO` — reject a download smaller than this fraction of the last good size (default 0.5).
- `RPZ_TIF_RELOAD_CMD` — optional shell-split command after a successful install (`rec_control reload-lua-config`).
- `RPZ_TIF_RELOAD_RETRIES` — extra reload attempts after the first when the reload fails or times out (default 2,
  at most 5).
- `RPZ_TIF_RELOAD_RETRY_DELAY_SEC` — pause before the first retry, doubled for each later one with no pause above 60
  (default 5, at most 30; `0` for none).
- `RPZ_TIF_MAIL_CMD` — `sendmail -t` argv for outage mail (default `/usr/sbin/sendmail -t`); empty disables mail.
- `RPZ_TIF_ALERT_TO` — recipient for fetch-outage mail; unset skips mail.
- `RPZ_TIF_STATE_FILE` — JSON state for once-per-outage mail and `last_ok_epoch` (default `.tif-fetch-state.json`
  next to the live file).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.rpz_ads_fetch import FetchConfig, config_from_env_prefix, run_fetch

DEFAULT_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif.mini.txt"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fetch and install the threat RPZ feed for PowerDNS Recursor.")
    parser.add_argument("--url", default=None, help="Feed URL (default: RPZ_TIF_URL or HaGeZi TIF Mini)")
    parser.add_argument("--path", type=Path, default=None, help="Live tif.rpz path (default: RPZ_TIF_PATH)")
    parser.add_argument("--dry-run", action="store_true", help="Validate a download without replacing the live file")
    return parser


def config_from_env(args: argparse.Namespace) -> FetchConfig:
    return config_from_env_prefix(
        args,
        env_prefix="RPZ_TIF",
        default_url=DEFAULT_URL,
        default_state_name=".tif-fetch-state.json",
        path_required="RPZ_TIF_PATH or --path is required",
        feed_label="threat",
        unit_name="rpz-tif-fetch",
        user_agent="home-warden-rpz-tif-fetch/1",
        tmp_prefix=".tif-rpz-",
    )


def main() -> int:
    try:
        args = build_arg_parser().parse_args()
        config = config_from_env(args)
    except ValueError as exc:
        print(f"ERROR: BAD_CONFIG {exc}", file=sys.stderr)
        return 2
    result = run_fetch(config, dry_run=args.dry_run)
    if result.ok:
        print(f"NOTE: {result.code} {result.detail}")
        return 0
    print(f"ERROR: {result.code} {result.detail}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
