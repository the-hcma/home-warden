"""Console entry for home-wardenette: the stdlib gate, or --report which reads checks.yml with PyYAML."""

from __future__ import annotations

import sys

from app.home_wardenette import main as gate_main

_GATE_MODES = frozenset({"--apply", "--check", "--pull", "--status"})


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--report" in args:
        if any(flag in args for flag in _GATE_MODES):
            print("ERROR: --report cannot be combined with a gate mode", flush=True)
            return 2
        extra = [arg for arg in args if arg not in ("--report", "--dry-run")]
        if extra:
            print(f"ERROR: unexpected argument for --report: {extra[0]}", flush=True)
            return 2
        # Imported here so the gate modes stay usable on an interpreter that has no PyYAML.
        from app.wardenette_report_cli import report

        return report(dry_run="--dry-run" in args)
    if "--dry-run" in args:
        print("ERROR: --dry-run is only valid with --report", flush=True)
        return 2
    return gate_main(args)
