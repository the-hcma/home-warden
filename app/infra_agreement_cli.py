"""One-shot CLI for `infra-agreement-check` (pyproject.toml [project.scripts]) / `python -m app.infra_agreement_cli`.

Reads the served-config repository (`HOME_REPO_DIR`, default `~/home`, or `--home-dir`) and checks that its facts
agree with each other (see `app/infra_agreement.py`). It opens no network connection and writes nothing, so it can
run in the served-config repository's own CI against a checkout.

Usage:
  infra-agreement-check                    # one line per check on stderr, the results as JSON on stdout
  infra-agreement-check --home-dir PATH    # a checkout other than HOME_REPO_DIR

Exit: 0 every check agreed or was skipped, 1 any check failed, 2 any other error (usage, an unexpected exception).

Unlike `infra-health-check` it is not tied to the designated host: it reads a checkout, it does not probe from it.
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from dataclasses import asdict
from pathlib import Path

from app.catalog_health_settings import home_repo_dir
from app.infra_agreement import check_agreement


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check that the served-config repository's facts agree.")
    parser.add_argument("--home-dir", type=Path, default=home_repo_dir())
    return parser


def main() -> int:
    try:
        args = build_arg_parser().parse_args()
    except ValueError as e:
        print(f"infra-agreement-check: {e}", file=sys.stderr)
        return 2
    try:
        results = check_agreement(args.home_dir)
    except Exception:
        # Exit 1 means "a check failed": an unexpected error is told apart from it with exit 2.
        traceback.print_exc()
        return 2
    for r in results:
        marker = {"ok": "OK", "fail": "FAIL", "skip": "SKIP"}[r.status]
        print(f"{marker:4} {r.check:36} {r.detail}", file=sys.stderr)
    print(json.dumps([asdict(r) for r in results], indent=2))
    return 1 if any(r.status == "fail" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
