"""Run one filesystem check in a child process so a hung mount cannot block the report."""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 -- fixed argv, never a shell
import sys
from pathlib import Path

from app.wardenette_report import ReportedCheck

# Same bound as the other local checks. Kept here so this module does not import the check runner.
COMMAND_TIMEOUT = 15.0


def run_filesystem_check(check_id: str, kind: str, settings: dict[str, object], now: float) -> ReportedCheck:
    """Fail the check when the child does not finish within COMMAND_TIMEOUT."""
    payload = json.dumps({"id": check_id, "kind": kind, "now": now, "settings": settings})
    env = os.environ.copy()
    root = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = root + os.pathsep + env.get("PYTHONPATH", "")
    try:
        proc = subprocess.run(  # nosec B603
            [sys.executable, "-m", "app.wardenette_fs_check"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return ReportedCheck(check_id, f"the check did not finish within {int(COMMAND_TIMEOUT)}s", "fail")
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        return ReportedCheck(check_id, f"the check could not run: {detail}", "fail")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return ReportedCheck(check_id, "the check could not run: unreadable result", "fail")
    status = data.get("status") if isinstance(data, dict) else None
    detail = data.get("detail") if isinstance(data, dict) else None
    if status not in ("ok", "fail", "skip") or not isinstance(detail, str):
        return ReportedCheck(check_id, "the check could not run: unreadable result", "fail")
    return ReportedCheck(check_id, detail, status)
