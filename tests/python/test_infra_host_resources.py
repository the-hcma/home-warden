"""Host resource health (#443): disk, inodes, CPU load and network volume, read from a fake /proc."""

from __future__ import annotations

import json
import os
import socket
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from app import infra_host_resources as hr
from app.infra_host_resources import ROLE_HOST_RESOURCES, held_key_prefixes, probe_host_resources
from app.infra_probes import InfraResult

GB = 1000**3


@dataclass(frozen=True)
class FakeVfs:
    f_blocks: int
    f_bavail: int
    f_frsize: int
    f_files: int
    f_favail: int


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in list(os.environ):
        if name.startswith(
            ("HOST_DISK_", "HOST_CPU_", "HOST_NETWORK_", "HOST_RESEND_", "HOST_HEALTH_", "HOST_RESOURCES_")
        ):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOST_RESOURCES_STATE_FILE", str(tmp_path / "state.json"))


def _proc(tmp_path: Path, *, mounts: str = "", loadavg: str = "0.10 0.20 0.30 1/100 1", net: str = "") -> Path:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "mounts").write_text(mounts)
    (proc / "loadavg").write_text(loadavg)
    (proc / "net" / "dev").write_text("Inter-|   Receive\n face |bytes\n" + net)
    return proc


def _dev_line(name: str, received: int, sent: int) -> str:
    return f"  {name}: {received} 1 0 0 0 0 0 0 {sent} 1 0 0 0 0 0 0\n"


def _vfs(total_gb: float, free_gb: float, files: int = 1000, files_free: int = 900) -> Callable[[str], FakeVfs]:
    def stat(_path: str) -> FakeVfs:
        return FakeVfs(int(total_gb * GB), int(free_gb * GB), 1, files, files_free)

    return stat


def _by_address(results: list[InfraResult]) -> dict[str, InfraResult]:
    return {result.address: result for result in results}


def test_disk_levels_by_the_percent_used(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    expected = [(15, ""), (10, "warning"), (5, "high"), (0.2, "critical")]  # free of 100 GB
    for free, level in expected:
        row = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(100, free)))["disk:/"]
        assert row.role == ROLE_HOST_RESOURCES
        assert getattr(row, "level", "") == level
        assert row.status == ("fail" if level else "ok")


def test_a_failing_disk_says_its_level_and_when_the_alarm_repeats(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    row = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(30, 0.2)))["disk:/"]
    assert row.detail.startswith("critical: 99.3% used, 200.0 MB free of 30.0 GB")
    assert getattr(row, "resend_seconds", 0) == 3600.0
    warning = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(100, 10)))["disk:/"]
    high = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(100, 5)))["disk:/"]
    assert getattr(warning, "resend_seconds", 0) == 86400.0
    assert getattr(high, "resend_seconds", 0) == 43200.0


def test_disk_with_room_is_ok(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    rows = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(30, 20)))
    assert rows["disk:/"].status == "ok"
    assert rows["inodes:/"].status == "ok"
    assert getattr(rows["disk:/"], "resend_seconds", 0) == 0.0


def test_a_small_partition_with_some_room_is_not_a_permanent_alarm(tmp_path: Path) -> None:
    # An EFI system partition of 512 MB with 400 MB free is 22% used, nowhere near a level.
    proc = _proc(tmp_path, mounts="/dev/sda1 /boot/efi vfat rw 0 0\n")
    rows = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(0.512, 0.4)))
    assert rows["disk:/boot/efi"].status == "ok"


def test_thresholds_and_intervals_come_from_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOST_DISK_WARNING", "20")
    monkeypatch.setenv("HOST_DISK_HIGH", "30")
    monkeypatch.setenv("HOST_RESEND_WARNING", "50000")
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    row = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(30, 20)))["disk:/"]  # 33% used
    assert getattr(row, "level", "") == "high"  # over 30 but under the critical 99
    monkeypatch.setenv("HOST_DISK_HIGH", "50")
    warning = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(30, 20)))["disk:/"]
    assert getattr(warning, "level", "") == "warning"
    assert getattr(warning, "resend_seconds", 0) == 50000.0


def test_nonsense_settings_are_a_configuration_row_and_the_defaults_stay_in_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_DISK_WARNING", "97")  # above the high limit of 95
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    rows = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(100, 8)))  # 92% used
    assert rows["configuration"].status == "fail"
    assert "must rise from warning to high to critical" in rows["configuration"].detail
    assert getattr(rows["disk:/"], "level", "") == "warning"  # the default 90 still applies


def test_inodes_are_checked_and_a_filesystem_without_a_count_is_left_out(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /data btrfs rw 0 0\n")

    def statvfs(path: str) -> FakeVfs:
        if path == "/data":
            return _vfs(100, 50, files=0, files_free=0)(path)
        return _vfs(30, 20, files=1000, files_free=20)(path)

    rows = _by_address(probe_host_resources(proc=proc, statvfs=statvfs))
    assert rows["inodes:/"].status == "fail"
    assert getattr(rows["inodes:/"], "level", "") == "high"  # 98% used
    assert "inodes:/data" not in rows
    assert rows["disk:/data"].status == "ok"


def test_only_local_filesystems_once_per_device_and_octal_escapes(tmp_path: Path) -> None:
    mounts = (
        "/dev/sda1 / ext4 rw 0 0\n"
        "/dev/sda1 /var/lib/bind ext4 rw 0 0\n"
        "tmpfs /run tmpfs rw 0 0\n"
        "nas:/export /mnt/nas nfs4 rw 0 0\n"
        "/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n"
    )
    seen: list[str] = []

    def statvfs(path: str) -> FakeVfs:
        seen.append(path)
        return _vfs(30, 20)(path)

    rows = _by_address(probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=statvfs))
    assert seen == ["/", "/mnt/my disk"]
    assert {a for a in rows if a.startswith("disk:")} == {"disk:/", "disk:/mnt/my disk"}


def test_a_network_mount_over_a_local_one_is_never_read(tmp_path: Path) -> None:
    mounts = "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /srv ext4 rw 0 0\nnas:/export /srv nfs4 rw 0 0\n"
    seen: list[str] = []

    def statvfs(path: str) -> FakeVfs:
        seen.append(path)
        return _vfs(30, 20)(path)

    probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=statvfs)
    assert seen == ["/"]


def test_a_mount_that_cannot_be_read_is_a_skip_with_a_reason_even_without_strerror(tmp_path: Path) -> None:
    def statvfs(path: str) -> FakeVfs:
        raise OSError()

    rows = _by_address(probe_host_resources(proc=_proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n"), statvfs=statvfs))
    assert rows["disk:/"].status == "skip"
    assert rows["disk:/"].detail == "cannot read /: OSError"


def test_cpu_load_per_core_levels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "cpu_count", lambda: 4)
    expected = [("4.00", ""), ("6.40", "warning"), ("14.00", "high"), ("30.00", "critical")]  # 1, 1.6, 3.5, 7.5 a core
    for load, level in expected:
        proc = _proc(tmp_path / load, loadavg=f"9.00 9.00 {load} 1/100 1")
        row = _by_address(probe_host_resources(proc=proc))["cpu"]
        assert getattr(row, "level", "") == level
        assert row.status == ("fail" if level else "ok")
        if level == "":
            assert "1.00 per core" in row.detail


def test_missing_proc_is_skips_not_failures_and_holds_the_alert_state(tmp_path: Path) -> None:
    results = probe_host_resources(proc=tmp_path / "nope")
    rows = _by_address(results)
    assert {row.status for address, row in rows.items() if address != "configuration"} == {"skip"}
    assert {"disk", "cpu", "network"} <= set(rows)
    assert set(held_key_prefixes(results)) == {
        "host-resources:disk:",
        "host-resources:inodes:",
        "host-resources:network:",
    }


def test_a_readable_host_holds_nothing(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n", net=_dev_line("eth0", 1, 1))
    assert held_key_prefixes(probe_host_resources(proc=proc, statvfs=_vfs(30, 20))) == ()


def _net_limits(monkeypatch: pytest.MonkeyPatch, warning: int, *, passes: int = 2) -> None:
    # The high and critical limits sit well above the warning one, so these tests see the level they ask for.
    monkeypatch.setenv("HOST_NETWORK_WARNING", str(warning))
    monkeypatch.setenv("HOST_NETWORK_HIGH", str(warning * 1000))
    monkeypatch.setenv("HOST_NETWORK_CRITICAL", str(warning * 2000))
    monkeypatch.setenv("HOST_NETWORK_PASSES", str(passes))


def _net_runner(proc: Path) -> Callable[..., dict[str, InfraResult]]:
    def run(received: int, now: float, record: bool = True, extra: str = "") -> dict[str, InfraResult]:
        (proc / "net" / "dev").write_text("h\nh\n" + _dev_line("eth0", received, 0) + _dev_line("lo", 9, 9) + extra)
        return _by_address(probe_host_resources(proc=proc, now=now, record=record))

    return run


def test_network_needs_sustained_volume_over_scheduled_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _net_limits(monkeypatch, 1000)
    run = _net_runner(_proc(tmp_path))
    extra = _dev_line("veth12", 5, 5) + _dev_line("docker0", 5, 5)
    first = run(0, 1000.0, extra=extra)
    assert {a for a in first if a.startswith("network:")} == {"network:eth0"}  # loopback and containers are left out
    assert first["network:eth0"].status == "skip"  # one pass has no rate yet
    building = run(600_000, 1300.0)["network:eth0"]  # 2000 B/s, one pass over: not yet a failure
    assert building.status == "skip"
    assert "1 of 2 passes" in building.detail
    row = run(1_200_000, 1600.0)["network:eth0"]  # a second one in a row
    assert row.status == "fail"
    assert "2 passes in a row" in row.detail
    assert run(1_200_100, 1900.0)["network:eth0"].status == "ok"  # quiet again: the only way an alert recovers


def test_a_read_only_look_shows_the_last_scheduled_pass_and_writes_nothing(tmp_path: Path) -> None:
    run = _net_runner(_proc(tmp_path))
    state = Path(os.environ["HOST_RESOURCES_STATE_FILE"])
    assert run(10, 1.0, record=False)["network:eth0"].status == "skip"
    assert not state.exists()
    run(10, 1000.0)
    run(20, 1300.0)
    assert run(30, 1310.0, record=False)["network:eth0"].status == "ok"


def test_a_counter_that_went_down_or_a_close_pass_does_not_make_a_rate_or_a_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _net_limits(monkeypatch, 10, passes=1)
    run = _net_runner(_proc(tmp_path))
    run(1_000_000, 1000.0)
    assert run(2_000_000, 1100.0)["network:eth0"].status == "fail"
    assert run(5, 1200.0)["network:eth0"].status == "skip"  # reboot: a skip keeps the alert, it is not a recovery
    assert run(5_000_000, 1205.0)["network:eth0"].status == "skip"  # five seconds says nothing about a rate
    state = json.loads(Path(os.environ["HOST_RESOURCES_STATE_FILE"]).read_text())
    assert state["interfaces"]["eth0"]["at"] == 1200.0


def test_a_changed_limit_starts_the_streak_over(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _net_limits(monkeypatch, 1000)
    run = _net_runner(_proc(tmp_path))
    run(0, 1000.0)
    run(600_000, 1300.0)
    assert run(1_200_000, 1600.0)["network:eth0"].status == "fail"
    _net_limits(monkeypatch, 3000)
    assert run(1_800_000, 1900.0)["network:eth0"].status == "ok"  # 2000 B/s is under the new limit
    _net_limits(monkeypatch, 1000)
    # One pass over under this limit is not a recovery of the failing alert, and not a new failure either.
    assert run(2_400_000, 2200.0)["network:eth0"].status == "skip"


def test_an_unreadable_state_file_starts_over(tmp_path: Path) -> None:
    state = Path(os.environ["HOST_RESOURCES_STATE_FILE"])
    state.write_text("{not json")
    proc = _proc(tmp_path, net=_dev_line("eth0", 1, 1))
    row = _by_address(probe_host_resources(proc=proc, now=1.0, record=True))["network:eth0"]
    assert row.status == "skip"
    assert "eth0" in json.loads(state.read_text())["interfaces"]


def test_a_state_file_that_cannot_be_saved_is_a_skip_with_a_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object) -> None:
        raise OSError()

    monkeypatch.setattr(hr, "_save_state", refuse)
    proc = _proc(tmp_path, net=_dev_line("eth0", 1, 1))
    row = _by_address(probe_host_resources(proc=proc, now=1.0, record=True))["network:eth0"]
    assert row.status == "skip"
    assert row.detail.endswith(": OSError")


def test_the_probe_opens_no_subprocess_or_socket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the host resource probe must read the kernel only")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(socket, "socket", refuse)
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n", net=_dev_line("eth0", 1, 1))
    probe_host_resources(proc=proc, statvfs=_vfs(30, 20), now=1.0, record=True)


def test_a_mount_hidden_by_an_ancestor_overmount_is_never_read(tmp_path: Path) -> None:
    mounts = "/dev/sda1 / ext4 rw 0 0\n/dev/sdc1 /srv/data ext4 rw 0 0\nnas:/export /srv nfs4 rw 0 0\n"
    seen: list[str] = []

    def statvfs(path: str) -> FakeVfs:
        seen.append(path)
        return _vfs(30, 20)(path)

    probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=statvfs)
    assert seen == ["/"]


def test_a_mount_that_cannot_be_read_skips_both_its_disk_and_inode_rows(tmp_path: Path) -> None:
    def statvfs(path: str) -> FakeVfs:
        raise PermissionError(13, "Permission denied")

    rows = _by_address(probe_host_resources(proc=_proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n"), statvfs=statvfs))
    assert rows["disk:/"].status == "skip" and rows["inodes:/"].status == "skip"


def test_a_failed_save_leaves_no_temporary_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", refuse)
    scratch = tmp_path / "scratch"
    monkeypatch.setenv("HOST_RESOURCES_STATE_FILE", str(scratch / "state.json"))
    proc = _proc(tmp_path, net=_dev_line("eth0", 1, 1))
    row = _by_address(probe_host_resources(proc=proc, now=1.0, record=True))["network:eth0"]
    assert row.status == "skip" and "No space left" in row.detail
    assert list(scratch.iterdir()) == []


def test_a_local_mount_below_a_network_mount_is_never_read(tmp_path: Path) -> None:
    mounts = "/dev/sda1 / ext4 rw 0 0\nnas:/export /srv nfs4 rw 0 0\n/dev/sdc1 /srv/local ext4 rw 0 0\n"
    seen: list[str] = []

    def statvfs(path: str) -> FakeVfs:
        seen.append(path)
        return _vfs(30, 20)(path)

    probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=statvfs)
    assert seen == ["/"]


def test_a_local_mount_below_a_memory_or_overlay_mount_is_still_read(tmp_path: Path) -> None:
    mounts = "/dev/sda1 / ext4 rw 0 0\ntmpfs /mnt tmpfs rw 0 0\n/dev/sdc1 /mnt/usb ext4 rw 0 0\n"
    seen: list[str] = []

    def statvfs(path: str) -> FakeVfs:
        seen.append(path)
        return _vfs(30, 20)(path)

    probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=statvfs)
    assert seen == ["/", "/mnt/usb"]


def test_a_network_root_filesystem_leaves_nothing_to_read(tmp_path: Path) -> None:
    mounts = "nas:/root / nfs4 rw 0 0\n/dev/sdc1 /data ext4 rw 0 0\n"
    seen: list[str] = []

    def statvfs(path: str) -> FakeVfs:
        seen.append(path)
        return _vfs(30, 20)(path)

    probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=statvfs)
    assert seen == []


def test_a_limit_changed_between_two_close_passes_is_not_a_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _net_limits(monkeypatch, 1000)
    run = _net_runner(_proc(tmp_path))
    run(0, 1000.0)
    run(600_000, 1300.0)
    assert run(1_200_000, 1600.0)["network:eth0"].status == "fail"
    _net_limits(monkeypatch, 5000)
    # Ten seconds after the last pass: the old entry is kept, and it was made under the old limit.
    assert run(1_200_100, 1610.0)["network:eth0"].status == "skip"


def test_a_state_entry_with_a_non_finite_number_is_dropped(tmp_path: Path) -> None:
    from app.infra_host_resources import _load_state

    path = tmp_path / "state.json"
    entry = '{"at": 1, "rx": 1, "tx": 1, "rate_rx": 0, "rate_tx": 0, "over": 1e999, "limit": 1, "valid": 1}'
    path.write_text('{"interfaces": {"eth0": ' + entry + "}}")
    assert _load_state(path) == {}


def test_a_read_only_loop_image_is_not_a_disk_alarm_but_a_read_only_real_disk_is(tmp_path: Path) -> None:
    mounts = (
        "/dev/sda1 / ext4 ro 0 0\n/dev/loop3 /snap/core squashfs ro 0 0\n"
        "/dev/loop4 /img ext4 ro,relatime 0 0\n/dev/loop5 /w ext4 rw 0 0\n"
    )
    rows = _by_address(probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=_vfs(100, 1)))
    assert "disk:/img" not in rows and "disk:/snap/core" not in rows
    assert "disk:/w" in rows and "disk:/" in rows


def test_a_failed_state_write_leaves_no_temporary_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json as json_module

    from app.infra_host_resources import _save_state

    def full(*_args: object, **_kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(json_module, "dump", full)
    with pytest.raises(OSError):
        _save_state(tmp_path / "state.json", {})
    assert list(tmp_path.iterdir()) == []


def test_one_critical_spike_does_not_escalate_but_sustained_critical_traffic_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_NETWORK_WARNING", "100")
    monkeypatch.setenv("HOST_NETWORK_HIGH", "1000")
    monkeypatch.setenv("HOST_NETWORK_CRITICAL", "2000")
    monkeypatch.setenv("HOST_NETWORK_PASSES", "3")
    run = _net_runner(_proc(tmp_path))
    total, now, levels = 0, 1000.0, []
    for rate in (0, 150, 150, 150, 2500, 2500, 2500):  # bytes a second over each 100 second pass
        total += rate * 100
        now += 100.0
        row = run(total, now)["network:eth0"]
        levels.append(getattr(row, "level", ""))
    assert levels[3] == "warning"  # three passes over the warning limit
    assert levels[4] == "warning"  # one pass at the critical rate is not three
    assert levels[5] == "warning"
    assert levels[6] == "critical"  # the third pass in a row at the critical rate


def test_a_streak_counted_under_another_high_or_critical_limit_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_NETWORK_WARNING", "100")
    monkeypatch.setenv("HOST_NETWORK_HIGH", "1000")
    monkeypatch.setenv("HOST_NETWORK_CRITICAL", "2000")
    monkeypatch.setenv("HOST_NETWORK_PASSES", "3")
    run = _net_runner(_proc(tmp_path))
    total, now = 0, 1000.0
    for rate in (0, 2500, 2500, 2500):
        total += rate * 100
        now += 100.0
        row = run(total, now)["network:eth0"]
    assert getattr(row, "level", "") == "critical"
    monkeypatch.setenv("HOST_NETWORK_HIGH", "3000")
    monkeypatch.setenv("HOST_NETWORK_CRITICAL", "4000")
    looked_at = run(total, now, record=False)["network:eth0"]  # a read-only look at the saved entry
    assert getattr(looked_at, "level", "") == "warning"
    assert "4" not in looked_at.detail.split("at or over")[1].split("/s")[0]
