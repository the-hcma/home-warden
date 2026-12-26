"""Resource health of the machine home-warden runs on (#443): disk, inodes, CPU load and network volume.

Everything is read from the kernel (`os.statvfs`, `/proc/mounts`, `/proc/loadavg`, `/proc/net/dev`); nothing runs a
subprocess or opens a socket. Each result has the role `host-resources` and a fixed address, so every check has its own
alert state in `app.infra_health`:

- `disk:<mount>` fails when the free space is under `HOST_DISK_MIN_FREE_PERCENT` (default 10) or
  `HOST_DISK_MIN_FREE_BYTES` (default 1 GB). Only local filesystems of a known type count, once per device: network
  mounts are never read (a dead one would hang `statvfs`), and a bind mount or a second mount of a device is the same
  space.
- `inodes:<mount>` fails when under `HOST_INODE_MIN_FREE_PERCENT` (default 10) of the inodes are free. A filesystem
  that reports no inode count (btrfs, for one) is left out.
- `cpu` fails when the 15 minute load average per core is over `HOST_CPU_LOAD_PER_CORE` (default 1.5). The kernel
  already averages it over 15 minutes, so a short burst never fails.
- `network:<interface>` fails when the larger of the receive and transmit rate stays over
  `HOST_NET_MAX_BYTES_PER_SEC` (default 25 MB/s) for `HOST_NET_SUSTAINED_PASSES` (default 3) consecutive scheduled
  passes. Rates come from the counters of two passes, kept in `HOST_RESOURCES_STATE_FILE` (default
  `$SCRATCH_DIR/host-resources.json`). Only the scheduled pass (`record=True`) writes it; a read-only look shows what
  the last scheduled pass saw and is a skip when there is none. Loopback and container or VM bridges are left out.
  A counter that went down (reboot, driver reload) or an interface that appeared starts over.

A check that cannot run (no `/proc`, an unreadable file) is a `skip`, which keeps its alert state and is never
mistaken for a recovery.
"""

from __future__ import annotations

import json
import math
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from app.catalog_health_settings import scratch_dir
from app.infra_probes import InfraResult

ROLE_HOST_RESOURCES = "host-resources"

DEFAULT_CPU_LOAD_PER_CORE = 1.5
DEFAULT_DISK_MIN_FREE_BYTES = 1_000_000_000
DEFAULT_DISK_MIN_FREE_PERCENT = 10.0
DEFAULT_INODE_MIN_FREE_PERCENT = 10.0
DEFAULT_NET_MAX_BYTES_PER_SEC = 25_000_000.0
DEFAULT_NET_SUSTAINED_PASSES = 3
# A rate needs a real interval: two passes closer than this say nothing about a rate (a manual run beside the timer).
MIN_SAMPLE_SECONDS = 30.0
# Local filesystems only: a network mount can hang `statvfs`, and a pseudo one has no space of its own.
LOCAL_FILESYSTEMS = frozenset(
    {"btrfs", "exfat", "ext2", "ext3", "ext4", "f2fs", "jfs", "ntfs", "reiserfs", "vfat", "xfs", "zfs"}
)
IGNORED_INTERFACE_PREFIXES = ("br-", "cni", "docker", "lo", "podman", "veth", "virbr", "vnet")

StatVfs = Callable[[str], os.statvfs_result]


def host_resources_state_path() -> Path:
    return Path(os.environ.get("HOST_RESOURCES_STATE_FILE", str(scratch_dir() / "host-resources.json")))


def probe_host_resources(
    *,
    now: float | None = None,
    record: bool = False,
    proc: Path = Path("/proc"),
    statvfs: StatVfs = os.statvfs,
    state_path: Path | None = None,
    cpu_count: int | None = None,
) -> list[InfraResult]:
    """The rows for this host. `record` stores the network counters; the other checks need no state."""
    results = _disk(proc, statvfs)
    results.append(_cpu(proc, cpu_count if cpu_count is not None else os.cpu_count() or 1))
    results.extend(_network(proc, state_path or host_resources_state_path(), now, record))
    return results


def _row(address: str, status: str, detail: str) -> InfraResult:
    return InfraResult(address, detail, ROLE_HOST_RESOURCES, status)


def _size(count: float) -> str:
    value = float(count)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1000 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1000
    return f"{value:.1f} TB"  # unreachable; keeps the type checker content


def _number(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    return value if math.isfinite(value) and value > 0 else default


def _mounts(proc: Path) -> list[tuple[str, str]] | None:
    """(device, mount point) of each local filesystem, once per device, or None when the table cannot be read."""
    try:
        text = (proc / "mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    seen: set[str] = set()
    mounts: list[tuple[str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[2] not in LOCAL_FILESYSTEMS or fields[0] in seen:
            continue
        seen.add(fields[0])
        mounts.append((fields[0], _unescape(fields[1])))
    return sorted(mounts, key=lambda item: (len(item[1]), item[1]))


def _unescape(path: str) -> str:
    """/proc/mounts writes a space, tab, newline or backslash in a path as an octal escape."""
    for escape, char in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
        path = path.replace(escape, char)
    return path


def _disk(proc: Path, statvfs: StatVfs) -> list[InfraResult]:
    mounts = _mounts(proc)
    if mounts is None:
        return [_row("disk", "skip", f"cannot read {proc / 'mounts'}")]
    min_percent = _number("HOST_DISK_MIN_FREE_PERCENT", DEFAULT_DISK_MIN_FREE_PERCENT)
    min_bytes = _number("HOST_DISK_MIN_FREE_BYTES", DEFAULT_DISK_MIN_FREE_BYTES)
    min_inodes = _number("HOST_INODE_MIN_FREE_PERCENT", DEFAULT_INODE_MIN_FREE_PERCENT)
    results: list[InfraResult] = []
    for _device, mount in mounts:
        try:
            stat = statvfs(mount)
        except OSError as error:
            results.append(_row(f"disk:{mount}", "skip", f"cannot read {mount}: {error.strerror or error}"))
            continue
        total = stat.f_blocks * stat.f_frsize
        free = stat.f_bavail * stat.f_frsize
        if total <= 0:
            continue
        percent = 100.0 * free / total
        ok = percent >= min_percent and free >= min_bytes
        detail = f"{_size(free)} free of {_size(total)} ({percent:.1f}%)"
        if not ok:
            detail += f"; needs at least {min_percent:g}% and {_size(min_bytes)} free"
        results.append(_row(f"disk:{mount}", "ok" if ok else "fail", detail))
        if stat.f_files > 0:
            inode_percent = 100.0 * stat.f_favail / stat.f_files
            inode_ok = inode_percent >= min_inodes
            inode_detail = f"{stat.f_favail} inodes free of {stat.f_files} ({inode_percent:.1f}%)"
            if not inode_ok:
                inode_detail += f"; needs at least {min_inodes:g}% free"
            results.append(_row(f"inodes:{mount}", "ok" if inode_ok else "fail", inode_detail))
    return results


def _cpu(proc: Path, cores: int) -> InfraResult:
    try:
        fields = (proc / "loadavg").read_text(encoding="utf-8").split()
        load1, load5, load15 = float(fields[0]), float(fields[1]), float(fields[2])
    except (OSError, ValueError, IndexError):
        return _row("cpu", "skip", f"cannot read {proc / 'loadavg'}")
    limit = _number("HOST_CPU_LOAD_PER_CORE", DEFAULT_CPU_LOAD_PER_CORE)
    per_core = load15 / max(cores, 1)
    detail = f"load {load1:.2f} {load5:.2f} {load15:.2f} (1, 5, 15 minutes) on {cores} cores, {per_core:.2f} per core"
    if per_core > limit:
        return _row("cpu", "fail", f"{detail}; the 15 minute load is over {limit:g} per core")
    return _row("cpu", "ok", detail)


def _counters(proc: Path) -> dict[str, tuple[int, int]] | None:
    """Received and transmitted bytes per interface from /proc/net/dev, or None when it cannot be read."""
    try:
        lines = (proc / "net" / "dev").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    counters: dict[str, tuple[int, int]] = {}
    for line in lines[2:]:
        name, _, rest = line.partition(":")
        name = name.strip()
        fields = rest.split()
        if not name or len(fields) < 9 or name.startswith(IGNORED_INTERFACE_PREFIXES):
            continue
        try:
            counters[name] = (int(fields[0]), int(fields[8]))
        except ValueError:
            continue
    return counters


def _load_state(path: Path) -> dict[str, dict[str, float]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    interfaces = data.get("interfaces") if isinstance(data, dict) else None
    if not isinstance(interfaces, dict):
        return {}
    state: dict[str, dict[str, float]] = {}
    for name, entry in interfaces.items():
        if isinstance(entry, dict) and all(isinstance(entry.get(key), (int, float)) for key in ("at", "rx", "tx")):
            state[name] = {key: float(entry.get(key, 0)) for key in ("at", "rx", "tx", "rate_rx", "rate_tx", "over")}
    return state


def _save_state(path: Path, state: dict[str, dict[str, float]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as handle:
        json.dump({"interfaces": state}, handle)
    os.replace(handle.name, path)


def _network(proc: Path, state_path: Path, now: float | None, record: bool) -> list[InfraResult]:
    counters = _counters(proc)
    if counters is None:
        return [_row("network", "skip", f"cannot read {proc / 'net' / 'dev'}")]
    moment = time.time() if now is None else now
    limit = _number("HOST_NET_MAX_BYTES_PER_SEC", DEFAULT_NET_MAX_BYTES_PER_SEC)
    passes = max(1, int(_number("HOST_NET_SUSTAINED_PASSES", DEFAULT_NET_SUSTAINED_PASSES)))
    previous = _load_state(state_path)
    current: dict[str, dict[str, float]] = {}
    results: list[InfraResult] = []
    for name in sorted(counters):
        received, sent = counters[name]
        entry = dict(previous.get(name, {}))
        before = previous.get(name)
        if record:
            entry = _sample(before, moment, received, sent, limit)
            current[name] = entry
        elif before is None:
            results.append(_row(f"network:{name}", "skip", "no sample yet: the scheduled pass has not seen it"))
            continue
        results.append(_network_row(name, entry, limit, passes))
    if record:
        try:
            _save_state(state_path, current)
        except OSError as error:
            return [_row(f"network:{name}", "skip", f"cannot save {state_path}: {error.strerror}") for name in counters]
    return results


def _sample(before: dict[str, float] | None, moment: float, received: int, sent: int, limit: float) -> dict[str, float]:
    """The stored entry for one interface after this pass: the counters, the rate since the last pass and how many
    consecutive passes the rate was over the limit."""
    entry = {"at": moment, "rx": float(received), "tx": float(sent), "rate_rx": 0.0, "rate_tx": 0.0, "over": 0.0}
    if before is None:
        return entry
    seconds = moment - before["at"]
    if seconds < MIN_SAMPLE_SECONDS:
        # Too close to the last pass to say anything: keep the earlier sample and its verdict.
        return {**before}
    if received < before["rx"] or sent < before["tx"]:
        return entry  # a counter that went down: start over
    entry["rate_rx"] = (received - before["rx"]) / seconds
    entry["rate_tx"] = (sent - before["tx"]) / seconds
    over = max(entry["rate_rx"], entry["rate_tx"]) > limit
    entry["over"] = before.get("over", 0.0) + 1 if over else 0.0
    return entry


def _network_row(name: str, entry: dict[str, float], limit: float, passes: int) -> InfraResult:
    rx, tx = entry.get("rate_rx", 0.0), entry.get("rate_tx", 0.0)
    over = int(entry.get("over", 0.0))
    detail = f"receiving {_size(rx)}/s, sending {_size(tx)}/s over the last pass"
    if over >= passes:
        return _row(
            f"network:{name}", "fail", f"{detail}; over {_size(limit)}/s for {over} passes in a row (limit {passes})"
        )
    return _row(f"network:{name}", "ok", detail)
