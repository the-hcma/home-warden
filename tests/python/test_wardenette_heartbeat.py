"""The cron heartbeat wrapper and the file-fresh `when_stale` option (#382)."""

from __future__ import annotations

import io
import json
import os
import signal
import sys
import time
from contextlib import AbstractContextManager
from pathlib import Path
from unittest import mock

import pytest

from app import wardenette_fs_check
from app.home_wardenette_cli import main
from app.wardenette_checks import load_checks, run_checks
from app.wardenette_report import ReportedCheck


def test_heartbeat_forwards_a_termination_signal_and_restores_handlers(tmp_path: Path) -> None:
    child = mock.Mock()
    child.wait.side_effect = lambda: (os.kill(os.getpid(), signal.SIGTERM), -15)[1]
    before = signal.getsignal(signal.SIGTERM)
    with mock.patch("app.home_wardenette_cli.subprocess.Popen", return_value=child):
        assert main(["--heartbeat", str(tmp_path / "beat"), "--", "/bin/job"]) == 143
    child.send_signal.assert_called_once_with(signal.SIGTERM)
    assert signal.getsignal(signal.SIGTERM) == before


def test_heartbeat_delivers_a_signal_that_arrives_before_the_job_starts(tmp_path: Path) -> None:
    child = mock.Mock(wait=lambda: -15)

    def start(*_args: object, **_kwargs: object) -> mock.Mock:
        os.kill(os.getpid(), signal.SIGTERM)
        return child

    with mock.patch("app.home_wardenette_cli.subprocess.Popen", side_effect=start):
        assert main(["--heartbeat", str(tmp_path / "beat"), "--", "/bin/job"]) == 143
    child.send_signal.assert_called_once_with(signal.SIGTERM)


def test_heartbeat_missing_command(tmp_path: Path) -> None:
    with mock.patch("app.home_wardenette_cli.subprocess.Popen", side_effect=FileNotFoundError(2, "no such file")):
        assert main(["--heartbeat", str(tmp_path / "b"), "--", "/nope"]) == 127


def test_heartbeat_not_touched_on_failure_and_code_passes_through(tmp_path: Path) -> None:
    beat = tmp_path / "beat"
    with _exits(7):
        assert main(["--heartbeat", str(beat), "--", "/bin/job"]) == 7
    assert not beat.exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
def test_heartbeat_on_a_fifo_without_a_reader_fails_instead_of_hanging(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with _exits(0):
        assert main(["--heartbeat", str(fifo), "--", "/bin/job"]) == 2


def test_heartbeat_refreshes_an_old_file(tmp_path: Path) -> None:
    beat = tmp_path / "beat"
    beat.write_text("")
    os.utime(beat, (1, 1))
    with _exits(0):
        assert main(["--heartbeat", str(beat), "--", "/bin/job"]) == 0
    assert time.time() - beat.stat().st_mtime < 60


def test_heartbeat_reports_a_signal_death_as_a_shell_does(tmp_path: Path) -> None:
    beat = tmp_path / "beat"
    with _exits(-15):
        assert main(["--heartbeat", str(beat), "--", "/bin/job"]) == 143
    assert not beat.exists()


def test_heartbeat_touches_file_on_success(tmp_path: Path) -> None:
    beat = tmp_path / "beat"
    with _exits(0):
        assert main(["--heartbeat", str(beat), "--", "/bin/job"]) == 0
    assert beat.exists()


@pytest.mark.parametrize("argv", [["--heartbeat"], ["--heartbeat", "x"], ["--heartbeat", "x", "--"]])
def test_heartbeat_usage_errors(argv: list[str]) -> None:
    assert main(argv) == 2


def test_heartbeat_write_failure_returns_2(tmp_path: Path) -> None:
    with _exits(0):
        assert main(["--heartbeat", str(tmp_path / "missing" / "b"), "--", "/bin/job"]) == 2


def test_stale_file_fails_by_default_and_skips_when_asked(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_text("x")
    os.utime(target, (1, 1))
    assert _run(tmp_path, target) == "fail"
    assert _run(tmp_path, target, "    when_stale: skip\n") == "skip"


def test_when_stale_rejects_other_values(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="when_stale"):
        _run(tmp_path, tmp_path / "f", "    when_stale: ok\n")


def test_when_stale_skip_does_not_hide_a_missing_file(tmp_path: Path) -> None:
    assert _run(tmp_path, tmp_path / "gone", "    when_stale: skip\n") == "fail"


def test_when_stale_skip_does_not_hide_a_too_small_file(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_text("")
    os.utime(target, (1, 1))
    assert _run(tmp_path, target, "    when_stale: skip\n", min_size=1) == "fail"


def _exits(code: int) -> AbstractContextManager[object]:
    return mock.patch("app.home_wardenette_cli.subprocess.Popen", return_value=mock.Mock(wait=lambda: code))


def _in_process_child(check_id: str, kind: str, settings: dict[str, object], now: float) -> ReportedCheck:
    """Stands in for the child process: the same JSON payload through the real child entry point, no subprocess."""
    payload = json.dumps({"id": check_id, "kind": kind, "now": now, "settings": settings})
    out = io.StringIO()
    with mock.patch.object(sys, "stdin", io.StringIO(payload)), mock.patch.object(sys, "stdout", out):
        wardenette_fs_check.main()
    data = json.loads(out.getvalue())
    return ReportedCheck(check_id, data["detail"], data["status"])


def _run(tmp_path: Path, target: Path, extra: str = "", min_size: int = 0) -> str:
    checks = tmp_path / "checks.yml"
    head = f"checks:\n  - id: job\n    kind: file-fresh\n    path: {target}\n"
    checks.write_text(head + f"    max_age_sec: 60\n    min_size_bytes: {min_size}\n" + extra)
    with mock.patch("app.wardenette_checks.run_filesystem_check", _in_process_child):
        return run_checks(load_checks(checks))[0].status
