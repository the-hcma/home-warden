"""Host resource health (#443): disk, inodes, CPU load and network volume, read from a fake /proc."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import infra_host_resources as hr
from app.infra_host_resources import ROLE_HOST_RESOURCES, probe_host_resources

GB = 1000**3


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith(("HOST_DISK_", "HOST_INODE_", "HOST_CPU_", "HOST_NET_", "HOST_RESOURCES_")):
            monkeypatch.delenv(name)


def _proc(tmp_path: Path, *, mounts: str = "", loadavg: str = "0.10 0.20 0.30 1/100 1", net: str | None = None) -> Path:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "mounts").write_text(mounts)
    (proc / "loadavg").write_text(loadavg)
    header = "Inter-|   Receive\n face |bytes\n"
    (proc / "net" / "dev").write_text(header + (net if net is not None else ""))
    return proc


def _dev_line(name: str, received: int, sent: int) -> str:
    return f"  {name}: {received} 1 0 0 0 0 0 0 {sent} 1 0 0 0 0 0 0\n"


def _vfs(total_gb: float, free_gb: float, files: int = 1000, files_free: int = 900):
    def stat(_path: str):
        return SimpleNamespace(
            f_blocks=int(total_gb * GB), f_bavail=int(free_gb * GB), f_frsize=1, f_files=files, f_favail=files_free
        )

    return stat


def _by_address(results):
    return {result.address: result for result in results}


def test_disk_below_the_limit_fails_and_says_what_is_needed(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    rows = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(30, 0.2), state_path=tmp_path / "s.json"))
    assert rows["disk:/"].status == "fail"
    assert rows["disk:/"].role == ROLE_HOST_RESOURCES
    assert "200.0 MB free of 30.0 GB" in rows["disk:/"].detail
    assert "needs at least 10%" in rows["disk:/"].detail


def test_disk_with_room_is_ok(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    rows = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(30, 20), state_path=tmp_path / "s.json"))
    assert rows["disk:/"].status == "ok"
    assert rows["inodes:/"].status == "ok"


def test_a_large_disk_under_the_byte_floor_but_over_the_percent_still_fails(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    rows = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(5, 0.9), state_path=tmp_path / "s.json"))
    assert rows["disk:/"].status == "fail"


def test_thresholds_come_from_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOST_DISK_MIN_FREE_PERCENT", "80")
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n")
    rows = _by_address(probe_host_resources(proc=proc, statvfs=_vfs(30, 20), state_path=tmp_path / "s.json"))
    assert rows["disk:/"].status == "fail"


def test_inodes_are_checked_and_a_filesystem_without_a_count_is_left_out(tmp_path: Path) -> None:
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /data btrfs rw 0 0\n")

    def statvfs(path: str):
        if path == "/data":
            return _vfs(100, 50, files=0, files_free=0)(path)
        return _vfs(30, 20, files=1000, files_free=20)(path)

    rows = _by_address(probe_host_resources(proc=proc, statvfs=statvfs, state_path=tmp_path / "s.json"))
    assert rows["inodes:/"].status == "fail"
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

    def statvfs(path: str):
        seen.append(path)
        return _vfs(30, 20)(path)

    rows = _by_address(
        probe_host_resources(proc=_proc(tmp_path, mounts=mounts), statvfs=statvfs, state_path=tmp_path / "s.json")
    )
    assert seen == ["/", "/mnt/my disk"]
    assert {a for a in rows if a.startswith("disk:")} == {"disk:/", "disk:/mnt/my disk"}


def test_a_mount_that_cannot_be_read_is_a_skip(tmp_path: Path) -> None:
    def statvfs(path: str):
        raise PermissionError(13, "Permission denied")

    rows = _by_address(
        probe_host_resources(
            proc=_proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n"), statvfs=statvfs, state_path=tmp_path / "s.json"
        )
    )
    assert rows["disk:/"].status == "skip"


def test_cpu_load_per_core(tmp_path: Path) -> None:
    proc = _proc(tmp_path, loadavg="9.00 9.00 8.00 1/100 1")
    assert _by_address(probe_host_resources(proc=proc, cpu_count=4, state_path=tmp_path / "s.json"))["cpu"].status == (
        "fail"
    )
    ok = _by_address(probe_host_resources(proc=proc, cpu_count=8, state_path=tmp_path / "s.json"))["cpu"]
    assert ok.status == "ok"
    assert "1.00 per core" in ok.detail


def test_missing_proc_is_skips_not_failures(tmp_path: Path) -> None:
    rows = _by_address(probe_host_resources(proc=tmp_path / "nope", state_path=tmp_path / "s.json"))
    assert {row.status for row in rows.values()} == {"skip"}
    assert {"disk", "cpu", "network"} <= set(rows)


def test_network_needs_sustained_volume_over_scheduled_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOST_NET_MAX_BYTES_PER_SEC", "1000")
    monkeypatch.setenv("HOST_NET_SUSTAINED_PASSES", "2")
    state = tmp_path / "state.json"
    proc = _proc(tmp_path, net=_dev_line("eth0", 0, 0) + _dev_line("lo", 5, 5) + _dev_line("veth12", 5, 5))

    def run(received: int, now: float, record: bool = True):
        (proc / "net" / "dev").write_text("h\nh\n" + _dev_line("eth0", received, 0) + _dev_line("lo", 9, 9))
        return _by_address(probe_host_resources(proc=proc, state_path=state, now=now, record=record))

    first = run(0, 1000.0)
    assert set(first) >= {"network:eth0"} and "network:lo" not in first and "network:veth12" not in first
    assert first["network:eth0"].status == "ok"
    assert run(600_000, 1300.0)["network:eth0"].status == "ok"  # 2000 B/s, one pass over
    row = run(1_200_000, 1600.0)["network:eth0"]  # a second one in a row
    assert row.status == "fail"
    assert "2 passes in a row" in row.detail
    assert run(1_200_100, 1900.0)["network:eth0"].status == "ok"  # quiet again


def test_a_read_only_look_shows_the_last_scheduled_pass_and_writes_nothing(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    proc = _proc(tmp_path, net=_dev_line("eth0", 10, 10))
    before = _by_address(probe_host_resources(proc=proc, state_path=state, now=1.0))
    assert before["network:eth0"].status == "skip"
    assert not state.exists()
    probe_host_resources(proc=proc, state_path=state, now=1000.0, record=True)
    assert _by_address(probe_host_resources(proc=proc, state_path=state, now=1010.0))["network:eth0"].status == "ok"


def test_a_counter_that_went_down_or_a_close_pass_does_not_make_a_rate(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOST_NET_MAX_BYTES_PER_SEC", "10")
    monkeypatch.setenv("HOST_NET_SUSTAINED_PASSES", "1")
    state = tmp_path / "state.json"
    proc = _proc(tmp_path)

    def run(received: int, now: float):
        (proc / "net" / "dev").write_text("h\nh\n" + _dev_line("eth0", received, 0))
        return _by_address(probe_host_resources(proc=proc, state_path=state, now=now, record=True))["network:eth0"]

    run(1_000_000, 1000.0)
    assert run(5, 1100.0).status == "ok"  # reboot: counter went down
    assert run(5_000_000, 1105.0).status == "ok"  # five seconds later says nothing about a rate
    assert json.loads(state.read_text())["interfaces"]["eth0"]["at"] == 1100.0


def test_an_unreadable_state_file_starts_over(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text("{not json")
    proc = _proc(tmp_path, net=_dev_line("eth0", 1, 1))
    row = _by_address(probe_host_resources(proc=proc, state_path=state, now=1.0, record=True))["network:eth0"]
    assert row.status == "ok"
    assert "eth0" in json.loads(state.read_text())["interfaces"]


def test_the_probe_opens_no_subprocess_or_socket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket
    import subprocess

    def refuse(*_a, **_k):
        raise AssertionError("the host resource probe must read the kernel only")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(socket, "socket", refuse)
    proc = _proc(tmp_path, mounts="/dev/sda1 / ext4 rw 0 0\n", net=_dev_line("eth0", 1, 1))
    probe_host_resources(proc=proc, statvfs=_vfs(30, 20), state_path=tmp_path / "s.json", now=1.0, record=True)


def test_module_defaults_are_the_documented_ones() -> None:
    assert hr.DEFAULT_DISK_MIN_FREE_PERCENT == 10.0
    assert hr.DEFAULT_NET_SUSTAINED_PASSES == 3
