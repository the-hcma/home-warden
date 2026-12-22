"""Local home-wardenette checks and the offline checks.yml validator (#382, #383)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from app.wardenette_check_lists import check_lists
from app.wardenette_checks import load_checks, run_checks


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _proc(stdout: str = "", returncode: int = 0, stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def test_a_non_finite_threshold_is_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n  - id: fresh\n    kind: file-fresh\n    path: /data\n    max_age_sec: .nan\n    min_size_bytes: 1\n",
    )
    with pytest.raises(ValueError, match="positive number"):
        load_checks(path)


def test_a_list_kind_is_rejected(tmp_path: Path) -> None:
    path = _write(tmp_path / "checks.yml", "checks:\n  - id: disk-data\n    kind: []\n    path: /data\n")
    with pytest.raises(ValueError, match="kind must be one of"):
        load_checks(path)


def test_a_missing_threshold_is_rejected(tmp_path: Path) -> None:
    path = _write(tmp_path / "checks.yml", "checks:\n  - id: disk-data\n    kind: disk\n    path: /data\n")
    with pytest.raises(ValueError, match="min_free_bytes or min_free_percent"):
        load_checks(path)


def _usage(free_blocks: int, total_blocks: int) -> os.statvfs_result:
    return os.statvfs_result((1024, 1024, total_blocks, free_blocks, free_blocks, 0, 0, 0, 0, 255))


def test_disk_fails_below_the_declared_free_space(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "statvfs", lambda _path: _usage(1, 100))
    path = _write(
        tmp_path / "checks.yml",
        f"checks:\n  - id: disk-tmp\n    kind: disk\n    path: {tmp_path}\n    min_free_bytes: 2048\n",
    )
    result = run_checks(load_checks(path))[0]
    assert result.status == "fail"
    assert "free of" in result.detail


def test_disk_passes_when_enough_space_is_free(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "statvfs", lambda _path: _usage(50, 100))
    path = _write(
        tmp_path / "checks.yml",
        f"checks:\n  - id: disk-tmp\n    kind: disk\n    path: {tmp_path}\n    min_free_percent: 10\n",
    )
    assert run_checks(load_checks(path))[0].status == "ok"


def test_file_fresh_fails_when_the_newest_match_is_old(tmp_path: Path) -> None:
    recording = tmp_path / "show.mkv"
    recording.write_bytes(b"x" * 20)
    os.utime(recording, (1_000, 1_000))
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n"
        f"  - id: rec-en\n    kind: file-fresh\n    path: {tmp_path}\n    glob: '*.mkv'\n"
        "    max_age_sec: 60\n    min_size_bytes: 10\n",
    )
    result = run_checks(load_checks(path), now=2_000)[0]
    assert result.status == "fail"
    assert "show.mkv" in result.detail


def test_file_fresh_fails_when_the_file_is_too_small(tmp_path: Path) -> None:
    recording = tmp_path / "show.mkv"
    recording.write_bytes(b"tiny")
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n"
        f"  - id: rec-en\n    kind: file-fresh\n    path: {recording}\n"
        "    max_age_sec: 3600\n    min_size_bytes: 100\n",
    )
    assert run_checks(load_checks(path), now=recording.stat().st_mtime + 10)[0].status == "fail"


def test_units_failed_honours_the_ignore_list(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n  - id: user-failed\n    kind: units-failed\n    scope: user\n    ignore: [noise.service]\n",
    )

    def runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        assert timeout == 15.0
        assert argv[:2] == ["systemctl", "--user"]
        return _proc("noise.service loaded failed failed Noise\n")

    assert run_checks(load_checks(path), runner=runner)[0].status == "ok"


def test_a_timer_that_has_not_run_recently_fails(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n  - id: lint-timer\n    kind: unit\n    unit: lint.timer\n    scope: user\n    max_age_sec: 60\n",
    )

    def runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        del timeout
        assert "lint.timer" in argv
        return _proc("ActiveState=active\nLastTriggerUSec=Tue 2026-12-16 10:00:00 UTC\n")

    now = 1_800_000_000.0
    result = run_checks(load_checks(path), now=now, runner=runner)[0]
    assert result.status == "fail"
    assert "last triggered" in result.detail


def test_ups_fails_on_battery(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n  - id: ups\n    kind: ups\n    name: ups@localhost\n    min_charge: 40\n",
    )

    def runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        del timeout
        assert argv[-1] == "ups@localhost"
        return _proc("ups.status: OB\nbattery.charge: 80\n")

    result = run_checks(load_checks(path), runner=runner)[0]
    assert result.status == "fail"
    assert "OB" in result.detail


def test_ups_fails_when_the_ups_is_off_or_shutting_down(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n  - id: ups\n    kind: ups\n    name: ups@localhost\n    min_charge: 40\n",
    )

    def runner_for(status: str):
        def runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            del argv, timeout
            return _proc(f"ups.status: {status}\nbattery.charge: 80\n")

        return runner

    off = run_checks(load_checks(path), runner=runner_for("OFF"))[0]
    shutdown = run_checks(load_checks(path), runner=runner_for("OL FSD"))[0]
    assert off.status == "fail" and "OFF" in off.detail
    assert shutdown.status == "fail" and "FSD" in shutdown.detail


def test_cert_file_fails_inside_the_declared_days(tmp_path: Path) -> None:
    cert = tmp_path / "server.crt"
    cert.write_text("not a real certificate\n", encoding="utf-8")
    path = _write(
        tmp_path / "checks.yml",
        f"checks:\n  - id: cert\n    kind: cert-file\n    path: {cert}\n    days: 14\n",
    )

    def runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        del timeout
        assert argv[0] == "openssl"
        return _proc("notAfter=Jan  1 00:00:00 2020 GMT\n")

    result = run_checks(load_checks(path), now=1_800_000_000.0, runner=runner)[0]
    assert result.status == "fail"
    assert "expires in" in result.detail


def test_raid_recovery_is_not_reported_as_a_scrub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text(
        "md0 : active raid1\n      [==>..................]  recovery = 12.3%\n",
        encoding="utf-8",
    )
    sys_block = tmp_path / "sys"
    counter = sys_block / "md0" / "md" / "mismatch_cnt"
    counter.parent.mkdir(parents=True)
    counter.write_text("0\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "ok"
    assert "scrub is running" not in result.detail


def test_raid_scrub_fails_when_an_array_reports_a_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text("md0 : active raid1\n", encoding="utf-8")
    sys_block = tmp_path / "sys"
    counter = sys_block / "md0" / "md" / "mismatch_cnt"
    counter.parent.mkdir(parents=True)
    counter.write_text("3\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "fail"
    assert "mismatch_cnt=3" in result.detail


def test_raid_missing_array_is_not_cleared_by_another_array(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text("md0 : active raid1\nmd1 : active raid1\n", encoding="utf-8")
    sys_block = tmp_path / "sys"
    counter = sys_block / "md0" / "md" / "mismatch_cnt"
    counter.parent.mkdir(parents=True)
    counter.write_text("0\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "skip"
    assert "could not be read" in result.detail


def test_raid_repair_scrub_in_progress_is_a_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text(
        "md0 : active raid1\n      [==>..................]  repair = 12.3%\n",
        encoding="utf-8",
    )
    sys_block = tmp_path / "sys"
    counter = sys_block / "md0" / "md" / "mismatch_cnt"
    counter.parent.mkdir(parents=True)
    counter.write_text("0\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "skip"
    assert "scrub is running" in result.detail


def test_raid_scrub_in_progress_skips_even_when_a_mismatch_is_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text(
        "md0 : active raid1\n      [==>..................]  check = 12.3%\n",
        encoding="utf-8",
    )
    sys_block = tmp_path / "sys"
    counter = sys_block / "md0" / "md" / "mismatch_cnt"
    counter.parent.mkdir(parents=True)
    counter.write_text("3\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "skip"
    assert "scrub is running" in result.detail


def test_raid_named_and_partitionable_arrays_are_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text("md0 : active raid1\nmd_d0 : active raid1\nmd_home : active raid1\n", encoding="utf-8")
    sys_block = tmp_path / "sys"
    for name, count in (("md0", "0"), ("md_d0", "2"), ("md_home", "4")):
        counter = sys_block / name / "md" / "mismatch_cnt"
        counter.parent.mkdir(parents=True)
        counter.write_text(f"{count}\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "fail"
    assert "md_d0 mismatch_cnt=2" in result.detail
    assert "md_home mismatch_cnt=4" in result.detail


def test_raid_scrub_that_starts_after_the_counter_read_is_a_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text("md0 : active raid1\n", encoding="utf-8")
    sys_block = tmp_path / "sys"
    counter = sys_block / "md0" / "md" / "mismatch_cnt"
    counter.parent.mkdir(parents=True)
    counter.write_text("3\n", encoding="utf-8")
    reads = {"count": 0}
    real_read = Path.read_text

    def read_text(self: Path, encoding: str | None = None, errors: str | None = None) -> str:
        if self == mdstat:
            reads["count"] += 1
            if reads["count"] == 1:
                return "md0 : active raid1\n"
            return "md0 : active raid1\n      [==>..................]  check = 12.3%\n"
        return real_read(self, encoding=encoding, errors=errors)

    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    monkeypatch.setattr(Path, "read_text", read_text)
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "skip"
    assert "scrub is running" in result.detail


def test_raid_scrub_on_one_array_does_not_hide_another_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text(
        "md0 : active raid1\n      [==>..................]  check = 12.3%\nmd1 : active raid1\n",
        encoding="utf-8",
    )
    sys_block = tmp_path / "sys"
    for name, count in (("md0", "0"), ("md1", "3")):
        counter = sys_block / name / "md" / "mismatch_cnt"
        counter.parent.mkdir(parents=True)
        counter.write_text(f"{count}\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "fail"
    assert "md1 mismatch_cnt=3" in result.detail
    assert "md0" not in result.detail


def test_raid_scrub_in_progress_is_a_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mdstat = tmp_path / "mdstat"
    mdstat.write_text(
        "md0 : active raid1\n      [==>..................]  check = 12.3%\n",
        encoding="utf-8",
    )
    sys_block = tmp_path / "sys"
    counter = sys_block / "md0" / "md" / "mismatch_cnt"
    counter.parent.mkdir(parents=True)
    counter.write_text("0\n", encoding="utf-8")
    real_path = Path
    monkeypatch.setattr(
        "app.wardenette_raid.Path",
        lambda value: sys_block if str(value) == "/sys/block" else real_path(value),
    )
    path = _write(tmp_path / "checks.yml", f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {mdstat}\n")
    result = run_checks(load_checks(path))[0]
    assert result.status == "skip"
    assert "scrub is running" in result.detail


def test_run_checks_samples_the_clock_for_each_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recording = tmp_path / "fresh"
    recording.write_text("ok\n", encoding="utf-8")
    path = _write(
        tmp_path / "checks.yml",
        "checks:\n"
        "  - id: first\n"
        "    kind: disk\n"
        f"    path: {tmp_path}\n"
        "    min_free_percent: 0.1\n"
        "  - id: second\n"
        "    kind: file-fresh\n"
        f"    path: {recording}\n"
        "    max_age_sec: 30\n"
        "    min_size_bytes: 1\n",
    )
    samples = iter((recording.stat().st_mtime + 10, recording.stat().st_mtime + 40))
    monkeypatch.setattr("app.wardenette_checks.time.time", lambda: next(samples))
    results = run_checks(load_checks(path))
    assert results[0].status == "ok"
    assert results[1].status == "fail"


def test_a_non_printable_check_list_is_a_configuration_error(tmp_path: Path) -> None:
    path = tmp_path / "checks.yml"
    path.write_bytes(b"checks:\n  - id: disk\n    kind: disk\n    path: /tmp\x00\n")
    with pytest.raises(ValueError):
        load_checks(path)


def test_a_sequence_mapping_key_is_a_configuration_error(tmp_path: Path) -> None:
    path = _write(tmp_path / "checks.yml", "checks:\n  - ? [disk]\n    : {id: disk, kind: disk, path: /tmp}\n")
    with pytest.raises(ValueError, match="mapping keys must be scalars"):
        load_checks(path)


def test_jobs_are_validated_and_not_run(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "checks.yml",
        "checks: []\n"
        "jobs:\n"
        "  - id: recorder\n"
        "    command: [/usr/bin/recorder, en]\n"
        "    user: recorder\n"
        "    timeout: 1800\n"
        "    on_calendar: '*-*-* 18:30:00'\n",
    )
    assert load_checks(path) == ()


def test_a_relative_job_command_is_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "checks.yml",
        "jobs:\n"
        "  - id: recorder\n"
        "    command: [recorder]\n"
        "    user: recorder\n"
        "    timeout: 10\n"
        "    on_calendar: daily\n",
    )
    with pytest.raises(ValueError, match="absolute path"):
        load_checks(path)


def test_checks_valid_fails_a_dangling_hosts_directory(tmp_path: Path) -> None:
    (tmp_path / "hosts").symlink_to(tmp_path / "missing-hosts")
    result = check_lists(tmp_path)[0]
    assert result.status == "fail"
    assert "not a directory" in result.detail


def test_checks_valid_skips_when_no_list_exists(tmp_path: Path) -> None:
    result = check_lists(tmp_path)[0]
    assert result.check == "checks-valid"
    assert result.status == "skip"


def test_checks_valid_fails_a_malformed_list(tmp_path: Path) -> None:
    _write(tmp_path / "hosts" / "alpha" / "home-wardenette" / "checks.yml", "checks:\n  - id: disk\n    kind: disk\n")
    result = check_lists(tmp_path)[0]
    assert result.status == "fail"
    assert "alpha/checks.yml" in result.detail


def test_checks_valid_fails_a_dangling_home_wardenette_directory(tmp_path: Path) -> None:
    host = tmp_path / "hosts" / "alpha"
    host.mkdir(parents=True)
    (host / "home-wardenette").symlink_to(tmp_path / "missing-wardenette")
    result = check_lists(tmp_path)[0]
    assert result.status == "fail"
    assert "home-wardenette is not a directory" in result.detail


def test_checks_valid_fails_a_dangling_host_directory(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    hosts.mkdir()
    (hosts / "alpha").symlink_to(tmp_path / "missing-host")
    result = check_lists(tmp_path)[0]
    assert result.status == "fail"
    assert "not a directory" in result.detail


def test_checks_valid_fails_a_dangling_check_list(tmp_path: Path) -> None:
    declared = tmp_path / "hosts" / "alpha" / "home-wardenette" / "checks.yml"
    declared.parent.mkdir(parents=True)
    declared.symlink_to(tmp_path / "missing.yml")
    result = check_lists(tmp_path)[0]
    assert result.status == "fail"
    assert "not a regular file" in result.detail


def test_checks_valid_fails_when_a_host_directory_cannot_be_examined(tmp_path: Path) -> None:
    host = tmp_path / "hosts" / "alpha"
    _write(host / "home-wardenette" / "checks.yml", "checks: []\n")
    host.chmod(0)
    try:
        result = check_lists(tmp_path)[0]
    finally:
        host.chmod(0o755)
    assert result.status == "fail"
    assert "alpha" in result.detail
