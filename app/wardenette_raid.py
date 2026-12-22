"""RAID scrub check for a home-wardenette report."""

from __future__ import annotations

import re
from pathlib import Path

from app.wardenette_report import ReportedCheck

_MD_ARRAY = re.compile(r"^(md\d+)\s*:")


def raid_scrub(check_id: str, mdstat: Path) -> ReportedCheck:
    try:
        text = mdstat.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ReportedCheck(check_id, f"cannot read {mdstat}: {exc.strerror or type(exc).__name__}", "fail")
    named = _mdstat_arrays(text)
    if not named:
        return ReportedCheck(check_id, f"{mdstat} names no array", "fail")
    scrubbing = _scrubbing_arrays(text)
    mismatch = Path("/sys/block")
    bad: list[str] = []
    unread = 0
    try:
        present = {path.name for path in mismatch.iterdir() if path.name.startswith("md")}
    except OSError as exc:
        return ReportedCheck(check_id, f"cannot list RAID arrays: {exc.strerror or type(exc).__name__}", "skip")
    for name in named:
        if name in scrubbing:
            # Linux clears mismatch_cnt when a scrub starts. A count read during that array's scrub is not finished.
            continue
        if name not in present:
            unread += 1
            continue
        counter = mismatch / name / "md" / "mismatch_cnt"
        try:
            count = int(counter.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            unread += 1
            continue
        if count:
            bad.append(f"{name} mismatch_cnt={count}")
    if bad:
        return ReportedCheck(check_id, "; ".join(bad), "fail")
    if scrubbing:
        return ReportedCheck(check_id, "a scrub is running", "skip")
    if unread:
        return ReportedCheck(check_id, f"{unread} array counter(s) could not be read", "skip")
    return ReportedCheck(check_id, "no array reports a mismatch", "ok")


def _mdstat_arrays(text: str) -> tuple[str, ...]:
    names: list[str] = []
    for line in text.splitlines():
        match = _MD_ARRAY.match(line)
        if match and match.group(1) not in names:
            names.append(match.group(1))
    return tuple(names)


def _scrubbing_arrays(text: str) -> frozenset[str]:
    """Arrays whose mdstat block shows a check or a repair scrub. recovery and resync are not a scrub."""
    current = ""
    found: set[str] = set()
    for line in text.splitlines():
        match = _MD_ARRAY.match(line)
        if match:
            current = match.group(1)
        elif current and ("check =" in line or "repair =" in line):
            found.add(current)
    return frozenset(found)
