"""Resource health of the machine home-warden runs on (#443, #445): disk, inodes, CPU load and network volume.

Everything is read from the kernel (`os.statvfs`, `/proc/mounts`, `/proc/loadavg`, `/proc/net/dev`); nothing runs a
subprocess or opens a socket. Each result has the role `host-resources` and a fixed address, so every check has its own
alert state in `app.infra_health`. A check over a limit fails at one of three levels, `warning`, `high` or `critical`
(`app.host_health_config` has the defaults, the resend interval of each level and where they are saved), and its row
carries the level and the interval at which the alarm repeats:

- `disk:<mount>` and `inodes:<mount>` by the percent used (90, 95, 99 by default). Only local filesystems of a known
  type count, as the mount that is on top of each mount point, once per device. A network mount is never read, nor is
  a local one below it: a dead server would hang `statvfs` on both, and a mount over a local one hides it. A bind
  mount or a second mount of a device is the same space. A filesystem that reports no inode count (btrfs, for one)
  has no inode row.
- `cpu` by the 15 minute load average per core (1.5, 3, 6). The kernel already averages it over 15 minutes, so a short
  burst never alarms.
- `network:<interface>` by the larger of the receive and transmit rate (25, 60, 100 MB/s), once it has held for
  `network_passes` scheduled passes in a row. Rates come from the counters of two passes, kept in
  `HOST_RESOURCES_STATE_FILE` (default `$SCRATCH_DIR/host-resources.json`). Only the scheduled pass (`record=True`)
  writes it; a read-only look shows what the last scheduled pass saw and is a skip when there is none. Loopback and
  container or VM bridges are left out. A counter that went down (reboot, driver reload), an interface that appeared
  and a changed limit start over, and a pass with no usable interval before it, or one over the limit that has not
  lasted long enough, is a skip, so an alert that is raised is never taken for a recovery while the traffic is still
  over the limit.
- `configuration` fails when the saved settings do not make sense; the defaults stay in force until they are fixed.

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
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from app.catalog_health_settings import scratch_dir
from app.host_health_config import LEVELS, HostHealthSettings, load_host_health_settings
from app.infra_probes import InfraResult

ROLE_HOST_RESOURCES = "host-resources"

BYTES_PER_UNIT = 1000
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


@dataclass(frozen=True)
class HostResult(InfraResult):
    """A row of this probe: the level it fails at and how often its alarm repeats (zero when it does not fail)."""

    level: str = ""
    resend_seconds: float = 0.0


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
    return _probe(load_host_health_settings(), now, record, proc, statvfs)


def probe_host_resources_with(settings: HostHealthSettings, *, record: bool) -> list[InfraResult]:
    """The same rows under settings the caller already loaded, so one pass judges and mails by one set of them."""
    return _probe(settings, None, record, Path("/proc"), os.statvfs)


def _probe(
    settings: HostHealthSettings, now: float | None, record: bool, proc: Path, statvfs: StatVfs
) -> list[InfraResult]:
    results: list[InfraResult] = []
    if settings.problem:
        results.append(_row("configuration", "fail", settings.problem))
    else:
        results.append(_row("configuration", "ok", "the host resource settings are valid"))
    results.extend(_disk(proc, statvfs, settings))
    results.append(_cpu(proc, os.cpu_count() or 1, settings))
    results.extend(_network(proc, host_resources_state_path(), now, record, settings))
    return results


def _reason(error: OSError) -> str:
    """Why a read failed, in words: the system's message, else the error's own text, else its type."""
    return error.strerror or str(error) or type(error).__name__


def _row(
    address: str, status: str, detail: str, *, level: str = "", settings: HostHealthSettings | None = None
) -> InfraResult:
    """One result. A failing row names its level and how often its alarm repeats."""
    resend = settings.resend_seconds(level) if level and settings else 0.0
    return HostResult(address, detail, ROLE_HOST_RESOURCES, status, level=level, resend_seconds=resend)


def _level(value: float, limits: tuple[float, float, float]) -> str:
    """The highest level whose limit `value` has reached, or an empty string."""
    reached = [name for name, limit in zip(LEVELS, limits, strict=True) if value >= limit]
    return reached[-1] if reached else ""


def _size(count: float) -> str:
    value = float(count)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(value) < BYTES_PER_UNIT:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= BYTES_PER_UNIT
    return f"{value:.1f} TB"


def _mounts(proc: Path) -> list[tuple[str, str]] | None:
    """(device, mount point) of each local filesystem that is on top of its mount point, once per device, or None
    when the table cannot be read."""
    try:
        text = (proc / "mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    # Each line is mounted over what came before it: a filesystem mounted at a path hides everything earlier at that
    # path or below it (an NFS mount over /srv hides a local /srv and a local /srv/data).
    stack: list[tuple[str, str, str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        mount = _unescape(fields[1])
        stack = [entry for entry in stack if not _is_under(entry[1], mount)]
        stack.append((fields[0], mount, fields[2], fields[3] if len(fields) > 3 else ""))
    # A path below a network mount is reached through it, so a dead server would hang a local mount inside it too.
    remote = [mount for _device, mount, fstype, _options in stack if fstype.startswith(NETWORK_FILESYSTEM_PREFIXES)]
    seen: set[str] = set()
    mounts: list[tuple[str, str]] = []
    for device, mount, fstype, options in sorted(stack, key=lambda entry: (len(entry[1]), entry[1])):
        if any(_is_under(mount, parent) for parent in remote):
            continue
        if device.startswith("/dev/loop") and "ro" in options.split(","):
            continue  # a read-only image (snap, ISO) has no capacity to free; a real disk remounted ro counts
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


def _disk(proc: Path, statvfs: StatVfs, settings: HostHealthSettings) -> list[InfraResult]:
    mounts = _mounts(proc)
    if mounts is None:
        return [_row("disk", "skip", f"cannot read {proc / 'mounts'}")]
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
        used = 100.0 - 100.0 * free / total
        results.append(
            _leveled(f"disk:{mount}", used, settings.disk, f"{_size(free)} free of {_size(total)}", settings)
        )
        if stat.f_files > 0:
            inodes_used = 100.0 - 100.0 * stat.f_favail / stat.f_files
            detail = f"{stat.f_favail} inodes free of {stat.f_files}"
            results.append(_leveled(f"inodes:{mount}", inodes_used, settings.disk, detail, settings))
    return results


def _leveled(address: str, used: float, limits: tuple[float, float, float], what: str, settings: HostHealthSettings):
    """A percent-used row: ok under the first limit, else failing at the level reached."""
    level = _level(used, limits)
    if not level:
        return _row(address, "ok", f"{used:.1f}% used, {what}")
    return _row(
        address,
        "fail",
        f"{level}: {used:.1f}% used, {what}; {level} at {limits[LEVELS.index(level)]:g}%",
        level=level,
        settings=settings,
    )


def _cpu(proc: Path, cores: int, settings: HostHealthSettings) -> InfraResult:
    try:
        fields = (proc / "loadavg").read_text(encoding="utf-8").split()
        load1, load5, load15 = float(fields[0]), float(fields[1]), float(fields[2])
    except (OSError, ValueError, IndexError):
        return _row("cpu", "skip", f"cannot read {proc / 'loadavg'}")
    per_core = load15 / max(cores, 1)
    detail = f"load {load1:.2f} {load5:.2f} {load15:.2f} (1, 5, 15 minutes) on {cores} cores, {per_core:.2f} per core"
    level = _level(per_core, settings.cpu)
    if not level:
        return _row("cpu", "ok", detail)
    limit = settings.cpu[LEVELS.index(level)]
    return _row("cpu", "fail", f"{level}: {detail}; {level} at {limit:g} per core", level=level, settings=settings)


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


NetLimits = tuple[float, float, float]
STATE_KEYS = (
    "at",
    "rx",
    "tx",
    "rate_rx",
    "rate_tx",
    "over",
    "over_high",
    "over_critical",
    "limit",
    "limit_high",
    "limit_critical",
    "valid",
)


def _entry(
    at: float, received: float, sent: float, *, rates: tuple[float, float], overs: NetLimits, limits: NetLimits
) -> Entry:
    """One interface as stored: the counters at `at`, the rates since the pass before (both negative when there was no
    usable interval, stored as zero with `valid` 0), the passes in a row at or over each of the three limits, and the
    limits those counts were made under."""
    rate_rx, rate_tx = rates
    valid = 1.0 if rate_rx >= 0 and rate_tx >= 0 else 0.0
    return {
        "at": at,
        "rx": received,
        "tx": sent,
        "rate_rx": max(rate_rx, 0.0),
        "rate_tx": max(rate_tx, 0.0),
        "over": overs[0],
        "over_high": overs[1],
        "over_critical": overs[2],
        "limit": limits[0],
        "limit_high": limits[1],
        "limit_critical": limits[2],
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
        numbers = (
            all(
                isinstance(entry.get(key), (int, float)) and math.isfinite(entry[key])
                for key in STATE_KEYS
                if key in entry
            )
            if isinstance(entry, dict)
            else False
        )
        if numbers and all(key in entry for key in ("at", "rx", "tx")):
            state[name] = {
                key: float(entry[key]) if isinstance(entry.get(key), (int, float)) else 0.0 for key in STATE_KEYS
            }
    return state


def _save_state(path: Path, state: dict[str, Entry]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as handle:
        temporary = handle.name
    # The file exists from here on, so writing, flushing (a full filesystem fails here, on close) and replacing all
    # clean it up on any failure.
    try:
        with open(temporary, "w", encoding="utf-8") as out:
            json.dump({"interfaces": state}, out)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _network(
    proc: Path, state_path: Path, now: float | None, record: bool, settings: HostHealthSettings
) -> list[InfraResult]:
    counters = _counters(proc)
    if counters is None:
        return [_row("network", "skip", f"cannot read {proc / 'net' / 'dev'}")]
    moment = time.time() if now is None else now  # taken as the counters were read
    previous = _load_state(state_path)
    current: dict[str, Entry] = {}
    results: list[InfraResult] = []
    for name in sorted(counters):
        received, sent = counters[name]
        if record:
            entry = _sample(previous.get(name), moment, received, sent, settings.network)
            current[name] = entry
        elif name in previous:
            entry = previous[name]
        else:
            results.append(_row(f"network:{name}", "skip", "no sample yet: the scheduled pass has not seen it"))
            continue
        results.append(_network_row(name, entry, settings))
    if record:
        try:
            _save_state(state_path, current)
        except OSError as error:
            reason = _reason(error)
            return [_row(f"network:{name}", "skip", f"cannot save {state_path}: {reason}") for name in sorted(counters)]
    return results


def _sample(before: Entry | None, moment: float, received: int, sent: int, limits: NetLimits) -> Entry:
    """The entry stored for one interface after this pass."""
    start = _entry(moment, received, sent, rates=(-1.0, -1.0), overs=(0.0, 0.0, 0.0), limits=limits)
    if before is None:
        return start
    seconds = moment - before["at"]
    if seconds < MIN_SAMPLE_SECONDS:
        return dict(before)  # too close to the last pass to say anything about a rate: keep it and its verdict
    if received < before["rx"] or sent < before["tx"]:
        return start  # a counter that went down: start over
    rate_rx = (received - before["rx"]) / seconds
    rate_tx = (sent - before["tx"]) / seconds
    rate = max(rate_rx, rate_tx)
    # Each limit has its own streak, and a count made under another value of that limit says nothing about this one.
    overs = tuple(
        (before.get(count, 0.0) if before.get(key, 0.0) == limit else 0.0) + 1 if rate >= limit else 0.0
        for count, key, limit in zip(
            ("over", "over_high", "over_critical"), ("limit", "limit_high", "limit_critical"), limits
        )
    )
    return _entry(moment, received, sent, rates=(rate_rx, rate_tx), overs=overs, limits=limits)  # type: ignore[arg-type]


def _network_row(name: str, entry: Entry, settings: HostHealthSettings) -> InfraResult:
    address = f"network:{name}"
    limit, passes = settings.network[0], settings.network_passes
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
        # The highest level whose own streak has held for the required passes, so one spike never escalates.
        # A streak counted under another value of its limit says nothing about the current one.
        streaks = (
            entry["over"],
            entry.get("over_high", 0.0) if entry.get("limit_high") == settings.network[1] else 0.0,
            entry.get("over_critical", 0.0) if entry.get("limit_critical") == settings.network[2] else 0.0,
        )
        held = [name for name, count in zip(LEVELS, streaks) if count >= passes]
        level = held[-1]
        reached = settings.network[LEVELS.index(level)]
        return _row(
            address,
            "fail",
            f"{level}: {detail}; at or over {_size(reached)}/s ({level}) for {int(streaks[LEVELS.index(level)])} "
            f"passes in a row",
            level=level,
            settings=settings,
        )
    return _row(address, "ok", detail)
