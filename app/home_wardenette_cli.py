"""Console entry for home-wardenette: the stdlib gate, --report (reads checks.yml with PyYAML) or --heartbeat."""

from __future__ import annotations

import os
import signal
import subprocess  # nosec B404 -- the argv is the operator's own cron command, never a shell
import sys

from app.home_wardenette import main as gate_main
from app.wardenette_report_cli import report

_FORWARDED = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
_GATE_MODES = frozenset({"--apply", "--check", "--pull", "--status"})


def heartbeat(path: str, command: list[str]) -> int:
    """Run `command`; touch `path` only when it exits 0, and return its exit code.

    A cron job wrapped this way proves it ran: pair the file with a `file-fresh` check.
    """
    started: list[subprocess.Popen[bytes]] = []
    early: list[int] = []

    def forward(signum: int, _frame: object) -> None:
        # A supervisor that signals only this wrapper must stop the job too, not leave it running unobserved.
        # A signal that lands before the job exists is held and delivered right after it starts.
        if started:
            started[0].send_signal(signum)
        else:
            early.append(signum)

    previous = {sig: signal.signal(sig, forward) for sig in _FORWARDED}
    try:
        try:
            started.append(subprocess.Popen(command))  # nosec B603
        except OSError as exc:
            print(f"ERROR: cannot run {command[0]}: {exc.strerror or type(exc).__name__}", flush=True)
            return 127
        for signum in early:
            started[0].send_signal(signum)
        code = started[0].wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if code < 0:
        # Killed by a signal: report it the way a shell does, so cron sees 143 and not 241.
        code = 128 - code
    if code == 0:
        try:
            # O_NONBLOCK: a FIFO without a reader fails (ENXIO, exit 2) instead of hanging the cron job.
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK, 0o644))
            os.utime(path)
        except OSError as exc:
            print(f"ERROR: cannot write heartbeat {path}: {exc.strerror or type(exc).__name__}", flush=True)
            return 2
    return code


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "--heartbeat":
        if len(args) < 4 or args[2] != "--":
            print("ERROR: usage: --heartbeat PATH -- COMMAND [ARG...]", flush=True)
            return 2
        return heartbeat(args[1], args[3:])
    if "--report" in args:
        if any(flag in args for flag in _GATE_MODES):
            print("ERROR: --report cannot be combined with a gate mode", flush=True)
            return 2
        extra = [arg for arg in args if arg not in ("--report", "--dry-run")]
        if extra:
            print(f"ERROR: unexpected argument for --report: {extra[0]}", flush=True)
            return 2
        return report(dry_run="--dry-run" in args)
    if "--dry-run" in args:
        print("ERROR: --dry-run is only valid with --report", flush=True)
        return 2
    return gate_main(args)
