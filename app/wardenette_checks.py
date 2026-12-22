"""Local checks a host's home-wardenette runs and reports (#382, #383).

The list is `hosts/<host>/home-wardenette/checks.yml` in the served-config repository. Each check has an `id`, a
`kind` and the settings of that kind. Thresholds are explicit: a missing one is an error, not a default. Jobs may be
declared beside the checks; this module validates them and does not run them (`install-timers` is a later step).

Kinds: `cert-file`, `disk`, `file-fresh`, `raid-scrub`, `unit`, `units-failed`, `ups`.
"""

from __future__ import annotations

import calendar
import math
import os
import re
import shutil
import subprocess  # nosec B404 -- fixed argv lists for openssl, systemctl and upsc; never a shell
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import yaml
else:
    try:
        import yaml
    except ImportError:  # reading a check list fails closed when PyYAML is absent; importing this module still works
        yaml = None

from app.infra_agreement import AgreementResult
from app.wardenette_report import MAX_CHECKS, MAX_DETAIL_CHARS, ReportedCheck, valid_check_id, valid_host

CHECK_KINDS = frozenset({"cert-file", "disk", "file-fresh", "raid-scrub", "unit", "units-failed", "ups"})
CHECK_LISTS = "checks-valid"
COMMAND_TIMEOUT = 15.0
SCOPES = frozenset({"system", "user"})

_CHECK_KEYS = {
    "cert-file": frozenset({"days", "id", "kind", "path"}),
    "disk": frozenset({"id", "kind", "min_free_bytes", "min_free_percent", "path"}),
    "file-fresh": frozenset({"glob", "id", "kind", "max_age_sec", "min_size_bytes", "path"}),
    "raid-scrub": frozenset({"id", "kind", "path"}),
    "unit": frozenset({"id", "kind", "max_age_sec", "scope", "unit"}),
    "units-failed": frozenset({"id", "ignore", "kind", "scope"}),
    "ups": frozenset({"id", "kind", "min_charge", "name"}),
}
_JOB_KEYS = frozenset({"command", "id", "on_calendar", "timeout", "user"})
_MD_ARRAY = re.compile(r"^(md\d+)\s*:")

_KIB = 1024
_SECONDS_PER_DAY = 86400
_UNIT = re.compile(r"[A-Za-z0-9:_.@\\-]+")


@dataclass(frozen=True)
class CheckSpec:
    check_id: str
    kind: str
    settings: dict[str, object]


def check_lists(home_dir: Path) -> list[AgreementResult]:
    """Offline shape check of every `hosts/*/home-wardenette/checks.yml`. Nothing is run."""
    files = sorted((home_dir / "hosts").glob("*/home-wardenette/checks.yml"))
    if not files:
        return [AgreementResult(CHECK_LISTS, "no hosts/*/home-wardenette/checks.yml file exists", "skip")]
    problems: list[str] = []
    for path in files:
        host = path.parent.parent.name
        label = f"{host}/{path.name}"
        if not valid_host(host):
            problems.append(f"{label} is not under a valid host name")
            continue
        try:
            load_checks(path)
        except (OSError, ValueError) as exc:
            problems.append(f"{label}: {exc}")
    if problems:
        return [AgreementResult(CHECK_LISTS, "; ".join(problems), "fail")]
    return [AgreementResult(CHECK_LISTS, f"{len(files)} check list(s) are well formed", "ok")]


def clip_detail(text: str) -> str:
    cleaned = "".join(c if c == " " or c.isprintable() else " " for c in text)
    return cleaned[:MAX_DETAIL_CHARS]


def load_checks(path: Path) -> tuple[CheckSpec, ...]:
    """The checks declared in `path`. Raises ValueError when the file is not a well-formed list."""
    data = _load_yaml(path.read_text(encoding="utf-8"))
    if data is None:
        return ()
    if not isinstance(data, dict):
        raise ValueError("the file must be a mapping")
    unknown = set(data) - {"checks", "jobs"}
    if unknown:
        raise ValueError(f"unknown keys: {', '.join(sorted(str(k) for k in unknown))}")
    if "jobs" in data:
        _validate_jobs(data["jobs"])
    entries = data.get("checks")
    if entries is None:
        return ()
    if not isinstance(entries, list):
        raise ValueError("checks must be a list")
    if len(entries) > MAX_CHECKS:
        raise ValueError(f"more than {MAX_CHECKS} checks")
    specs: list[CheckSpec] = []
    seen: set[str] = set()
    for entry in entries:
        spec = _parse_check(entry)
        if spec.check_id in seen:
            raise ValueError(f"check id {spec.check_id!r} appears twice")
        seen.add(spec.check_id)
        specs.append(spec)
    return tuple(specs)


def run_checks(
    specs: tuple[CheckSpec, ...],
    *,
    now: float | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[ReportedCheck, ...]:
    """Run each declared check once. A check that cannot run is a skip, never an ok."""
    moment = time.time() if now is None else now
    execute = runner or _run
    return tuple(_run_one(spec, moment, execute) for spec in specs)


def _bytes(entry: dict[str, object], key: str) -> int:
    value = entry.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{key} must be a non-negative integer")
    return value


def _cert_file(spec: CheckSpec, now: float, runner: Callable[..., subprocess.CompletedProcess[str]]) -> ReportedCheck:
    path = Path(_text(spec.settings, "path"))
    days = _positive(spec.settings, "days")
    if not path.is_file():
        return ReportedCheck(spec.check_id, f"{path} is missing", "fail")
    proc = runner(["openssl", "x509", "-in", str(path), "-noout", "-enddate"], timeout=COMMAND_TIMEOUT)
    if proc.returncode != 0:
        return ReportedCheck(spec.check_id, f"cannot read the certificate at {path}", "fail")
    line = proc.stdout.strip()
    if not line.startswith("notAfter="):
        return ReportedCheck(spec.check_id, f"openssl did not print notAfter for {path}", "fail")
    stamp = line[len("notAfter=") :].strip()
    if stamp.endswith(" GMT"):
        stamp = stamp[: -len(" GMT")]
    try:
        # openssl prints the expiry in GMT. timegm keeps that, where mktime would read it as local time.
        expires = calendar.timegm(time.strptime(stamp, "%b %d %H:%M:%S %Y"))
    except ValueError:
        return ReportedCheck(spec.check_id, f"unreadable expiry for {path}", "fail")
    left = (expires - now) / _SECONDS_PER_DAY
    detail = f"{path} expires in {left:.1f} days"
    return ReportedCheck(spec.check_id, detail, "fail" if left < days else "ok")


def _disk(spec: CheckSpec) -> ReportedCheck:
    path = Path(_text(spec.settings, "path"))
    try:
        usage = os.statvfs(path)
    except OSError as exc:
        return ReportedCheck(spec.check_id, f"cannot read {path}: {exc.strerror or type(exc).__name__}", "fail")
    free = usage.f_bavail * usage.f_frsize
    total = usage.f_blocks * usage.f_frsize
    percent = (100.0 * free / total) if total else 0.0
    detail = f"{_size(free)} free of {_size(total)} ({percent:.1f}%) on {path}"
    min_bytes = spec.settings.get("min_free_bytes")
    min_percent = spec.settings.get("min_free_percent")
    if isinstance(min_bytes, int) and not isinstance(min_bytes, bool) and free < min_bytes:
        return ReportedCheck(spec.check_id, detail, "fail")
    if isinstance(min_percent, (int, float)) and not isinstance(min_percent, bool) and percent < float(min_percent):
        return ReportedCheck(spec.check_id, detail, "fail")
    return ReportedCheck(spec.check_id, detail, "ok")


def _file_fresh(spec: CheckSpec, now: float) -> ReportedCheck:
    path = Path(_text(spec.settings, "path"))
    max_age = _positive(spec.settings, "max_age_sec")
    min_size = _bytes(spec.settings, "min_size_bytes")
    pattern = spec.settings.get("glob")
    try:
        target = _newest(path, pattern if isinstance(pattern, str) else "")
    except OSError as exc:
        return ReportedCheck(spec.check_id, f"cannot read {path}: {exc.strerror or type(exc).__name__}", "fail")
    if target is None:
        return ReportedCheck(spec.check_id, f"no file at {path}", "fail")
    try:
        stat = target.stat()
    except OSError as exc:
        return ReportedCheck(spec.check_id, f"cannot read {target}: {exc.strerror or type(exc).__name__}", "fail")
    age = now - stat.st_mtime
    detail = f"{target.name} is {int(age)}s old and {stat.st_size} bytes"
    if age > max_age:
        return ReportedCheck(spec.check_id, detail, "fail")
    if stat.st_size < min_size:
        return ReportedCheck(spec.check_id, detail, "fail")
    return ReportedCheck(spec.check_id, detail, "ok")


def _load_yaml(text: str) -> object:
    """Parse checks.yml and reject a repeated mapping key, which PyYAML would otherwise keep only the last of."""
    if yaml is None:
        raise ValueError("PyYAML is required to read a check list")
    parser = yaml

    class _UniqueLoader(parser.SafeLoader):
        pass

    def construct_mapping(
        loader: yaml.SafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
    ) -> dict[object, object]:
        mapping: dict[object, object] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ValueError(f"duplicate key {key!r}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    _UniqueLoader.add_constructor(parser.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)
    try:
        return parser.load(text, Loader=_UniqueLoader)
    except parser.YAMLError as exc:
        raise ValueError(str(exc)) from exc


def _mdstat_arrays(text: str) -> tuple[str, ...]:
    names: list[str] = []
    for line in text.splitlines():
        match = _MD_ARRAY.match(line)
        if match and match.group(1) not in names:
            names.append(match.group(1))
    return tuple(names)


def _newest(path: Path, pattern: str) -> Path | None:
    if path.is_file():
        return path
    if not path.is_dir():
        return None
    matches = [item for item in path.glob(pattern or "*") if item.is_file()]
    if not matches:
        return None
    return max(matches, key=lambda item: item.stat().st_mtime)


def _parse_check(entry: object) -> CheckSpec:
    if not isinstance(entry, dict):
        raise ValueError("each check must be a mapping")
    check_id = entry.get("id")
    if not valid_check_id(check_id) or not isinstance(check_id, str):
        raise ValueError(f"invalid check id {check_id!r}")
    kind = entry.get("kind")
    if not isinstance(kind, str) or kind not in CHECK_KINDS:
        raise ValueError(f"check {check_id!r}: kind must be one of {', '.join(sorted(CHECK_KINDS))}")
    unknown = set(entry) - _CHECK_KEYS[kind]
    if unknown:
        raise ValueError(f"check {check_id!r}: unknown keys: {', '.join(sorted(str(k) for k in unknown))}")
    settings = {str(k): v for k, v in entry.items() if k not in ("id", "kind")}
    _validate_settings(check_id, str(kind), settings)
    return CheckSpec(check_id=check_id, kind=str(kind), settings=settings)


def _positive(entry: dict[str, object], key: str) -> float:
    value = entry.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{key} must be a positive number")
    try:
        number = float(value)
    except OverflowError:
        raise ValueError(f"{key} must be a positive number") from None
    if not math.isfinite(number) or number <= 0:
        raise ValueError(f"{key} must be a positive number")
    return number


def _raid_scrub(spec: CheckSpec, runner: Callable[..., subprocess.CompletedProcess[str]]) -> ReportedCheck:
    mdstat = Path(_text(spec.settings, "path"))
    try:
        text = mdstat.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ReportedCheck(spec.check_id, f"cannot read {mdstat}: {exc.strerror or type(exc).__name__}", "fail")
    named = _mdstat_arrays(text)
    if not named:
        return ReportedCheck(spec.check_id, f"{mdstat} names no array", "fail")
    mismatch = Path("/sys/block")
    bad: list[str] = []
    unread = 0
    try:
        present = {p.name for p in mismatch.iterdir() if p.name.startswith("md")}
    except OSError as exc:
        return ReportedCheck(spec.check_id, f"cannot list RAID arrays: {exc.strerror or type(exc).__name__}", "skip")
    arrays = [mismatch / name for name in named if name in present]
    if not arrays:
        return ReportedCheck(spec.check_id, f"{mdstat} names an array but sysfs lists none", "skip")
    for array in arrays:
        counter = array / "md" / "mismatch_cnt"
        try:
            count = int(counter.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            unread += 1
            continue
        if count:
            bad.append(f"{array.name} mismatch_cnt={count}")
    del runner
    if bad:
        return ReportedCheck(spec.check_id, "; ".join(bad), "fail")
    if unread:
        return ReportedCheck(spec.check_id, f"{unread} array counter(s) could not be read", "skip")
    if _scrub_running(text):
        return ReportedCheck(spec.check_id, "a scrub is running", "ok")
    return ReportedCheck(spec.check_id, "no array reports a mismatch", "ok")


def _run(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
    # argv is built by this module from validated settings, never from a shell string.
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603


def _run_one(spec: CheckSpec, now: float, runner: Callable[..., subprocess.CompletedProcess[str]]) -> ReportedCheck:
    try:
        if spec.kind == "disk":
            return _disk(spec)
        if spec.kind == "file-fresh":
            return _file_fresh(spec, now)
        if spec.kind == "units-failed":
            return _units_failed(spec, runner)
        if spec.kind == "unit":
            return _unit(spec, now, runner)
        if spec.kind == "ups":
            return _ups(spec, runner)
        if spec.kind == "raid-scrub":
            return _raid_scrub(spec, runner)
        if spec.kind == "cert-file":
            return _cert_file(spec, now, runner)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return ReportedCheck(spec.check_id, f"the check could not run: {exc}", "skip")
    return ReportedCheck(spec.check_id, f"unknown kind {spec.kind}", "skip")


def _scope_args(scope: str) -> list[str]:
    return ["systemctl", "--user"] if scope == "user" else ["systemctl"]


def _scrub_running(text: str) -> bool:
    """True only for a check (scrub). recovery and resync rebuild an array and are not a scrub."""
    return any("check =" in line for line in text.splitlines())


def _size(value: int) -> str:
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if amount < _KIB or unit == "TB":
            return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
        amount /= _KIB
    return f"{value} B"


def _systemctl_show(unit: str, scope: str, runner: Callable[..., subprocess.CompletedProcess[str]]) -> dict[str, str]:
    proc = runner(
        [
            *_scope_args(scope),
            "show",
            "--property=ActiveState,LastTriggerUSec,LoadState,Result,UnitFileState",
            "--",
            unit,
        ],
        timeout=COMMAND_TIMEOUT,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        # A missing unit is a failed check. An unavailable manager is a skip, so the alert state is kept.
        if "not found" in detail.lower() or "could not be found" in detail.lower():
            return {"LoadState": "not-found"}
        raise OSError(detail or f"systemctl show {unit} failed")
    values: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            values[key] = value
    return values


def _systemd_time(text: str) -> float | None:
    if not text or text in ("n/a", "0"):
        return None
    for zone in (" UTC", " GMT"):
        if text.endswith(zone):
            try:
                return float(calendar.timegm(time.strptime(text[: -len(zone)], "%a %Y-%m-%d %H:%M:%S")))
            except ValueError:
                return None
    for fmt in ("%a %Y-%m-%d %H:%M:%S %Z", "%a %Y-%m-%d %H:%M:%S"):
        try:
            return time.mktime(time.strptime(text, fmt))
        except ValueError:
            continue
    return None


def _text(entry: dict[str, object], key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return value


def _unit(spec: CheckSpec, now: float, runner: Callable[..., subprocess.CompletedProcess[str]]) -> ReportedCheck:
    unit = _text(spec.settings, "unit")
    scope = _text(spec.settings, "scope")
    values = _systemctl_show(unit, scope, runner)
    if values.get("LoadState") == "not-found":
        return ReportedCheck(spec.check_id, f"{unit} was not found", "fail")
    active = values.get("ActiveState", "")
    if unit.endswith(".timer"):
        if active not in ("active", "reloading"):
            return ReportedCheck(spec.check_id, f"{unit} is {active or 'unknown'}", "fail")
        max_age = _positive(spec.settings, "max_age_sec")
        stamp = values.get("LastTriggerUSec", "")
        triggered = _systemd_time(stamp)
        if triggered is None:
            return ReportedCheck(spec.check_id, f"{unit} has never triggered", "fail")
        age = now - triggered
        detail = f"{unit} last triggered {int(age)}s ago"
        return ReportedCheck(spec.check_id, detail, "fail" if age > max_age else "ok")
    if active in ("active", "reloading"):
        return ReportedCheck(spec.check_id, f"{unit} is {active}", "ok")
    return ReportedCheck(spec.check_id, f"{unit} is {active or 'unknown'}", "fail")


def _units_failed(spec: CheckSpec, runner: Callable[..., subprocess.CompletedProcess[str]]) -> ReportedCheck:
    scope = _text(spec.settings, "scope")
    ignore = spec.settings.get("ignore", [])
    ignored = {str(item) for item in ignore} if isinstance(ignore, list) else set()
    proc = runner(
        [*_scope_args(scope), "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"],
        timeout=COMMAND_TIMEOUT,
    )
    if proc.returncode != 0:
        raise OSError(proc.stderr.strip() or "systemctl list-units failed")
    failed = []
    for line in proc.stdout.splitlines():
        name = line.split()[0] if line.split() else ""
        if name and name not in ignored:
            failed.append(name)
    if failed:
        shown = ", ".join(failed[:8])
        extra = "" if len(failed) <= 8 else f" and {len(failed) - 8} more"
        return ReportedCheck(spec.check_id, f"failed units: {shown}{extra}", "fail")
    return ReportedCheck(spec.check_id, "no failed units", "ok")


def _ups(spec: CheckSpec, runner: Callable[..., subprocess.CompletedProcess[str]]) -> ReportedCheck:
    name = _text(spec.settings, "name")
    min_charge = _positive(spec.settings, "min_charge")
    binary = shutil.which("upsc") or "upsc"
    proc = runner([binary, name], timeout=COMMAND_TIMEOUT)
    if proc.returncode != 0:
        return ReportedCheck(spec.check_id, f"upsc {name} failed", "fail")
    values: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            values[key.strip()] = value.strip()
    status = values.get("ups.status", "")
    if not status:
        return ReportedCheck(spec.check_id, f"{name} reported no UPS status", "fail")
    charge_text = values.get("battery.charge", "")
    try:
        charge = float(charge_text)
    except ValueError:
        return ReportedCheck(spec.check_id, f"{name} reported no battery charge", "fail")
    if not math.isfinite(charge):
        return ReportedCheck(spec.check_id, f"{name} reported no battery charge", "fail")
    detail = f"{name} {status} at {charge:.0f}%"
    if "OB" in status.split() or "LB" in status.split():
        return ReportedCheck(spec.check_id, detail, "fail")
    if charge < min_charge:
        return ReportedCheck(spec.check_id, detail, "fail")
    return ReportedCheck(spec.check_id, detail, "ok")


def _validate_jobs(jobs: object) -> None:
    if jobs is None:
        return
    if not isinstance(jobs, list):
        raise ValueError("jobs must be a list")
    seen: set[str] = set()
    for entry in jobs:
        if not isinstance(entry, dict):
            raise ValueError("each job must be a mapping")
        unknown = set(entry) - _JOB_KEYS
        if unknown:
            raise ValueError(f"unknown job keys: {', '.join(sorted(str(k) for k in unknown))}")
        job_id = entry.get("id")
        if not valid_check_id(job_id) or not isinstance(job_id, str):
            raise ValueError(f"invalid job id {job_id!r}")
        if job_id in seen:
            raise ValueError(f"job id {job_id!r} appears twice")
        seen.add(job_id)
        command = entry.get("command")
        if not isinstance(command, list) or not command or not all(isinstance(part, str) and part for part in command):
            raise ValueError(f"job {job_id!r}: command must be a non-empty list of arguments")
        if not str(command[0]).startswith("/"):
            raise ValueError(f"job {job_id!r}: command must start with an absolute path")
        _text(entry, "user")
        _positive(entry, "timeout")
        on_calendar = _text(entry, "on_calendar")
        if "\n" in on_calendar:
            raise ValueError(f"job {job_id!r}: on_calendar must be one line")


def _validate_settings(check_id: str, kind: str, settings: dict[str, object]) -> None:
    try:
        if kind == "disk":
            _text(settings, "path")
            if "min_free_bytes" not in settings and "min_free_percent" not in settings:
                raise ValueError("disk needs min_free_bytes or min_free_percent")
            if "min_free_bytes" in settings:
                _bytes(settings, "min_free_bytes")
            if "min_free_percent" in settings:
                percent = settings["min_free_percent"]
                if isinstance(percent, bool) or not isinstance(percent, (int, float)):
                    raise ValueError("min_free_percent must be between 0 and 100")
                try:
                    number = float(percent)
                except OverflowError:
                    raise ValueError("min_free_percent must be between 0 and 100") from None
                if not math.isfinite(number) or not 0 < number <= 100:
                    raise ValueError("min_free_percent must be between 0 and 100")
        elif kind == "file-fresh":
            _text(settings, "path")
            _positive(settings, "max_age_sec")
            _bytes(settings, "min_size_bytes")
            if "glob" in settings:
                pattern = _text(settings, "glob")
                if pattern.startswith("/") or ".." in Path(pattern).parts:
                    raise ValueError("glob must be a relative pattern")
        elif kind == "units-failed":
            if _text(settings, "scope") not in SCOPES:
                raise ValueError("scope must be user or system")
            ignore = settings.get("ignore", [])
            if not isinstance(ignore, list) or not all(isinstance(item, str) and item for item in ignore):
                raise ValueError("ignore must be a list of unit names")
        elif kind == "unit":
            unit = _text(settings, "unit")
            if not _UNIT.fullmatch(unit):
                raise ValueError("unit is not a unit name")
            if _text(settings, "scope") not in SCOPES:
                raise ValueError("scope must be user or system")
            if unit.endswith(".timer"):
                _positive(settings, "max_age_sec")
        elif kind == "ups":
            _text(settings, "name")
            _positive(settings, "min_charge")
        elif kind == "raid-scrub":
            _text(settings, "path")
        elif kind == "cert-file":
            _text(settings, "path")
            _positive(settings, "days")
    except ValueError as exc:
        raise ValueError(f"check {check_id!r}: {exc}") from None
