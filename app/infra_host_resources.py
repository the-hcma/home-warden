"""Resource health of the machine home-warden runs on (#443): disk, inodes, CPU load and network volume.

Everything is read from the kernel (`os.statvfs`, `/proc/mounts`, `/proc/loadavg`, `/proc/net/dev`); nothing runs a
subprocess or opens a socket. Each result has the role `host-resources` and a fixed address, so every check has its own
alert state in `app.infra_health`:

- `disk:<mount>` fails when the free space is under `HOST_DISK_MIN_FREE_PERCENT` (default 10) and, when
  `HOST_DISK_MIN_FREE_BYTES` is set above its default of 0, also when it is under that many bytes. A byte floor is off
  by default because a small partition such as `/boot/efi` would sit under it for good. Only local filesystems of a
  known type count, as the mount that is on top of each mount point, once per device. A network mount is never read,
  nor is a local one below it: a dead server would hang `statvfs` on both, and a mount over a local one hides it. A
  bind mount or a second mount of a device is the same space.
- `inodes:<mount>` fails when under `HOST_INODE_MIN_FREE_PERCENT` (default 10) of the inodes are free. A filesystem
  that reports no inode count (btrfs, for one) is left out.
- `cpu` fails when the 15 minute load average per core is over `HOST_CPU_LOAD_PER_CORE` (default 1.5). The kernel
  already averages it over 15 minutes, so a short burst never fails.
- `network:<interface>` fails when the larger of the receive and transmit rate stays over
  `HOST_NET_MAX_BYTES_PER_SEC` (default 25 MB/s) for `HOST_NET_SUSTAINED_PASSES` (default 3) consecutive scheduled
  passes. Rates come from the counters of two passes, kept in `HOST_RESOURCES_STATE_FILE` (default
  `$SCRATCH_DIR/host-resources.json`). Only the scheduled pass (`record=True`) writes it; a read-only look shows what
  the last scheduled pass saw and is a skip when there is none. Loopback and container or VM bridges are left out.
  A counter that went down (reboot, driver reload), an interface that appeared and a changed limit start over, and a
  pass with no usable interval before it, or one over the limit that has not lasted long enough to fail, is a skip, so
  an alert that is raised is never taken for a recovery while the traffic is still over the limit.

A check that cannot run (no `/proc`, an unreadable file) is a `skip`, which keeps its alert state and is never
mistaken for a recovery; `held_key_prefixes` keeps the state of every row an unreadable table would have produced.
"""

from __future__ import annotations

import json
import math
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from app.catalog_health_settings import scratch_dir
from app.infra_probes import InfraResult

ROLE_HOST_RESOURCES = "host-resources"

BYTES_PER_UNIT = 1000
DEFAULT_CPU_LOAD_PER_CORE = 1.5
DEFAULT_DISK_MIN_FREE_BYTES = 0.0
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
# Filesystems served by another machine (a name that starts with one of these), which a dead server can hang.
NETWORK_FILESYSTEM_PREFIXES = (
    "9p", "afs", "autofs", "beegfs", "ceph", "cifs", "davfs", "fuse.rclone", "fuse.s3fs", "fuse.sshfs", "gluster",
    "lustre", "ncpfs", "nfs", "orangefs", "smb",
)  # fmt: skip
IGNORED_INTERFACE_PREFIXES = ("br-", "cni", "docker", "lo", "podman", "veth", "virbr", "vnet")
# Which alert-state key prefixes an unreadable table stands for.
_HELD_BY_ADDRESS = {"disk": ("disk:", "inodes:"), "network": ("network:",)}

Entry = dict[str, float]


class VfsStat(Protocol):
    """What `os.statvfs` returns, as far as this module reads it."""

    @property
    def f_blocks(self) -> int: ...
    @property
    def f_bavail(self) -> int: ...
    @property
    def f_frsize(self) -> int: ...
    @property
    def f_files(self) -> int: ...
    @property
    def f_favail(self) -> int: ...


StatVfs = Callable[[str], VfsStat]


def host_resources_state_path() -> Path:
    return Path(os.environ.get("HOST_RESOURCES_STATE_FILE", str(scratch_dir() / "host-resources.json")))


def held_key_prefixes(results: list[InfraResult]) -> tuple[str, ...]:
    """Alert-state key prefixes to keep when a table could not be read: the rows it would have produced are missing
    from the run, and a missing row would drop the state of a failing disk or interface."""
    prefixes: list[str] = []
    for result in results:
        if result.role == ROLE_HOST_RESOURCES and result.status == "skip":
            prefixes.extend(f"{ROLE_HOST_RESOURCES}:{prefix}" for prefix in _HELD_BY_ADDRESS.get(result.address, ()))
    return tuple(prefixes)


def probe_host_resources(
    *, now: float | None = None, record: bool = False, proc: Path = Path("/proc"), statvfs: StatVfs = os.statvfs
) -> list[InfraResult]:
    """The rows for this host. `record` stores the network counters; the other checks need no state. `now` is for
    tests: a real run stamps the counters when it reads them."""
    results = _disk(proc, statvfs)
    results.append(_cpu(proc, os.cpu_count() or 1))
    results.extend(_network(proc, host_resources_state_path(), now, record))
    return results


def _reason(error: OSError) -> str:
    """Why a read failed, in words: the system's message, else the error's own text, else its type."""
    return error.strerror or str(error) or type(error).__name__


def _row(address: str, status: str, detail: str) -> InfraResult:
    return InfraResult(address, detail, ROLE_HOST_RESOURCES, status)


def _size(count: float) -> str:
    value = float(count)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(value) < BYTES_PER_UNIT:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= BYTES_PER_UNIT
    return f"{value:.1f} TB"


def _number(name: str, default: float, *, allow_zero: bool = False) -> float:
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    if not math.isfinite(value):
        return default
    return value if value > 0 or (allow_zero and value == 0) else default


def _mounts(proc: Path) -> list[tuple[str, str]] | None:
    """(device, mount point) of each local filesystem that is on top of its mount point, once per device, or None
    when the table cannot be read."""
    try:
        text = (proc / "mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    # Each line is mounted over what came before it: a filesystem mounted at a path hides everything earlier at that
    # path or below it (an NFS mount over /srv hides a local /srv and a local /srv/data).
    stack: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        mount = _unescape(fields[1])
        stack = [entry for entry in stack if not _is_under(entry[1], mount)]
        stack.append((fields[0], mount, fields[2]))
    # A path below a network mount is reached through it, so a dead server would hang a local mount inside it too.
    remote = [mount for _device, mount, fstype in stack if fstype.startswith(NETWORK_FILESYSTEM_PREFIXES)]
    seen: set[str] = set()
    mounts: list[tuple[str, str]] = []
    for device, mount, fstype in sorted(stack, key=lambda entry: (len(entry[1]), entry[1])):
        if any(_is_under(mount, parent) for parent in remote):
            continue
        if fstype in LOCAL_FILESYSTEMS and device not in seen:
            seen.add(device)
            mounts.append((device, mount))
    return mounts


def _is_under(path: str, parent: str) -> bool:
    """Whether `path` is `parent` or inside it."""
    return path == parent or parent == "/" or path.startswith(parent.rstrip("/") + "/")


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
    min_bytes = _number("HOST_DISK_MIN_FREE_BYTES", DEFAULT_DISK_MIN_FREE_BYTES, allow_zero=True)
    min_inodes = _number("HOST_INODE_MIN_FREE_PERCENT", DEFAULT_INODE_MIN_FREE_PERCENT)
    results: list[InfraResult] = []
    for _device, mount in mounts:
        try:
            stat = statvfs(mount)
        except OSError as error:
            reason = f"cannot read {mount}: {_reason(error)}"
            results.extend(_row(f"{kind}:{mount}", "skip", reason) for kind in ("disk", "inodes"))
            continue
        total = stat.f_blocks * stat.f_frsize
        free = stat.f_bavail * stat.f_frsize
        if total <= 0:
            continue
        percent = 100.0 * free / total
        ok = percent >= min_percent and free >= min_bytes
        detail = f"{_size(free)} free of {_size(total)} ({percent:.1f}%)"
        if not ok:
            floor = f" and {_size(min_bytes)}" if min_bytes > 0 else ""
            detail += f"; needs at least {min_percent:g}%{floor} free"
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


def _entry(
    at: float, received: float, sent: float, *, rate_rx: float, rate_tx: float, over: float, limit: float
) -> Entry:
    """One interface as stored: the counters at `at`, the rates since the pass before (both zero with `valid` 0 when
    there was no usable interval), the passes in a row over `limit`, and the limit that count was made under."""
    valid = 1.0 if rate_rx >= 0 and rate_tx >= 0 else 0.0
    return {
        "at": at,
        "rx": received,
        "tx": sent,
        "rate_rx": max(rate_rx, 0.0),
        "rate_tx": max(rate_tx, 0.0),
        "over": over,
        "limit": limit,
        "valid": valid,
    }


def _load_state(path: Path) -> dict[str, Entry]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    interfaces = data.get("interfaces") if isinstance(data, dict) else None
    if not isinstance(interfaces, dict):
        return {}
    state: dict[str, Entry] = {}
    for name, entry in interfaces.items():
        if isinstance(entry, dict) and all(isinstance(entry.get(key), (int, float)) for key in ("at", "rx", "tx")):
            state[name] = {
                key: float(entry[key]) if isinstance(entry.get(key), (int, float)) else 0.0
                for key in ("at", "rx", "tx", "rate_rx", "rate_tx", "over", "limit", "valid")
            }
    return state


def _save_state(path: Path, state: dict[str, Entry]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as handle:
        temporary = handle.name
        try:
            json.dump({"interfaces": state}, handle)
        except (OSError, ValueError):
            handle.close()
            Path(temporary).unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    except OSError:
        Path(temporary).unlink(missing_ok=True)
        raise


def _network(proc: Path, state_path: Path, now: float | None, record: bool) -> list[InfraResult]:
    counters = _counters(proc)
    if counters is None:
        return [_row("network", "skip", f"cannot read {proc / 'net' / 'dev'}")]
    moment = time.time() if now is None else now  # taken as the counters were read
    limit = _number("HOST_NET_MAX_BYTES_PER_SEC", DEFAULT_NET_MAX_BYTES_PER_SEC)
    passes = max(1, int(_number("HOST_NET_SUSTAINED_PASSES", DEFAULT_NET_SUSTAINED_PASSES)))
    previous = _load_state(state_path)
    current: dict[str, Entry] = {}
    results: list[InfraResult] = []
    for name in sorted(counters):
        received, sent = counters[name]
        if record:
            entry = _sample(previous.get(name), moment, received, sent, limit)
            current[name] = entry
        elif name in previous:
            entry = previous[name]
        else:
            results.append(_row(f"network:{name}", "skip", "no sample yet: the scheduled pass has not seen it"))
            continue
        results.append(_network_row(name, entry, limit, passes))
    if record:
        try:
            _save_state(state_path, current)
        except OSError as error:
            reason = _reason(error)
            return [_row(f"network:{name}", "skip", f"cannot save {state_path}: {reason}") for name in sorted(counters)]
    return results


def _sample(before: Entry | None, moment: float, received: int, sent: int, limit: float) -> Entry:
    """The entry stored for one interface after this pass."""
    start = _entry(moment, received, sent, rate_rx=-1.0, rate_tx=-1.0, over=0.0, limit=limit)
    if before is None:
        return start
    seconds = moment - before["at"]
    if seconds < MIN_SAMPLE_SECONDS:
        return dict(before)  # too close to the last pass to say anything about a rate: keep it and its verdict
    if received < before["rx"] or sent < before["tx"]:
        return start  # a counter that went down: start over
    rate_rx = (received - before["rx"]) / seconds
    rate_tx = (sent - before["tx"]) / seconds
    # A count made under another limit says nothing about this one.
    earlier = before["over"] if before["limit"] == limit else 0.0
    over = earlier + 1 if max(rate_rx, rate_tx) > limit else 0.0
    return _entry(moment, received, sent, rate_rx=rate_rx, rate_tx=rate_tx, over=over, limit=limit)


def _network_row(name: str, entry: Entry, limit: float, passes: int) -> InfraResult:
    address = f"network:{name}"
    if entry["valid"] < 1:
        return _row(address, "skip", "waiting for a second scheduled pass to measure a rate")
    detail = f"receiving {_size(entry['rate_rx'])}/s, sending {_size(entry['rate_tx'])}/s over the last pass"
    if entry["limit"] != limit:
        # The count was made under another limit (a pass too close to the last kept the old entry): nothing is judged
        # until a scheduled pass measures under this one, and an alert that is raised stays as it is.
        return _row(address, "skip", f"{detail}; the limit changed, waiting for the next scheduled pass")
    over = int(entry["over"])
    if 0 < over < passes:
        # Building up to a failure, or just after a restart of the count: not a recovery for an alert that is raised,
        # and not yet a failure, so the row is held.
        return _row(address, "skip", f"{detail}; over {_size(limit)}/s for {over} of {passes} passes")
    if over >= passes:
        return _row(address, "fail", f"{detail}; over {_size(limit)}/s for {over} passes in a row (limit {passes})")
    return _row(address, "ok", detail)
