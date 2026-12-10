"""Whether a catalog entry's unit on this host is active (#342, #343).

`managed_by` names the unit. `check_runtime` asks `systemctl show` once per unit
and does not change it. `start_down_units` runs `systemctl start` for units that
are down. Only catalog-heal calls it, and only when the operator passed
`--apply-runtime`.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass

from app.catalog_checks import CheckResult
from app.home_warden_config import WEB_UI_SERVICE_NAME


@dataclass(frozen=True)
class ManagedBy:
    """Units declared on one catalog entry, or the reason the declaration is unreadable."""

    error: str | None
    host: str | None
    units: tuple[tuple[str, str | None], ...]


def check_runtime(name: str, entry: dict, *, hostname: str, timeout: float) -> CheckResult:
    """One `runtime` result for a service or a `stream:<name>` entry.

    No declared unit is a skip. A missing `host` or `scope` fails this entry
    before the host is compared, so a named unit with no scope fails even when
    that host is another machine. A fully scoped unit whose `host` is not this
    machine is a skip. A unit that is not active fails this entry and leaves
    the rest of the catalog to be checked. The injected web UI vhost is always
    a skip: it is not a catalog entry with a unit of its own.
    """
    if name == WEB_UI_SERVICE_NAME:
        return CheckResult(name, "runtime", "skip", "web UI vhost has no unit of its own")

    declared = parse_managed_by(entry.get("managed_by"))
    if declared.error is not None:
        return CheckResult(name, "runtime", "fail", declared.error)
    if not declared.units:
        return CheckResult(name, "runtime", "skip", "no unit declared")
    if declared.host is None:
        return CheckResult(name, "runtime", "fail", "declaration does not name a host")

    scoped: list[tuple[str, str]] = []
    missing_scope: list[str] = []
    for unit, scope in declared.units:
        if scope == "system" or scope == "user":
            scoped.append((unit, scope))
        else:
            missing_scope.append(unit)
    if missing_scope:
        detail = "; ".join(f"{unit} has no scope" for unit in missing_scope)
        return CheckResult(name, "runtime", "fail", detail)
    if not _host_is_this_machine(declared.host, hostname):
        return CheckResult(name, "runtime", "skip", f"units run on {declared.host}, not this machine")

    problems: list[str] = []
    passing: list[str] = []
    for unit, scope in scoped:
        problem, state = _query_unit(unit, scope, timeout)
        if state is None:
            problems.append(f"{unit}: {problem or 'systemctl show returned no state'}")
            continue
        active, load = state
        if load == "not-found":
            problems.append(f"{unit} is not installed")
        elif active in _PASSING_STATES and load == "loaded":
            passing.append(f"{unit} is {active}")
        elif load != "loaded":
            problems.append(f"{unit} is {active} ({load})")
        else:
            problems.append(f"{unit} is {active}")
    if problems:
        return CheckResult(name, "runtime", "fail", "; ".join(problems))
    return CheckResult(name, "runtime", "ok", "; ".join(passing))


def parse_managed_by(value: object) -> ManagedBy:
    """Read `managed_by` without requiring `scope`.

    A missing `scope` is left as None so a catalog that predates the field still
    loads. The write path rejects that; the health check reports it for the one
    entry. `repo` and `note` stay unread.
    """
    if value is None:
        return ManagedBy(error=None, host=None, units=())
    if not isinstance(value, dict):
        return ManagedBy(error="managed_by must be an object", host=None, units=())

    host, host_error = _optional_text(value.get("host"), "managed_by.host")
    if host_error is not None:
        return ManagedBy(error=host_error, host=None, units=())

    collected: list[tuple[str, str | None]] = []
    if "unit" in value:
        unit, scope, error = _one_unit(value.get("unit"), value.get("scope"), "managed_by")
        if error is not None:
            return ManagedBy(error=error, host=host, units=())
        if unit is not None:
            collected.append((unit, scope))

    if "units" in value:
        units = value.get("units")
        if not isinstance(units, list):
            return ManagedBy(error="managed_by.units must be a list", host=host, units=())
        for index, item in enumerate(units):
            if not isinstance(item, dict):
                return ManagedBy(error=f"managed_by.units[{index}] must be an object", host=host, units=())
            unit, scope, error = _one_unit(item.get("unit"), item.get("scope"), f"managed_by.units[{index}]")
            if error is not None:
                return ManagedBy(error=error, host=host, units=())
            if unit is None:
                return ManagedBy(
                    error=f"managed_by.units[{index}].unit must be a non-empty string",
                    host=host,
                    units=(),
                )
            collected.append((unit, scope))

    seen: set[tuple[str, str | None]] = set()
    unique: list[tuple[str, str | None]] = []
    for item in collected:
        if item in seen:
            continue
        seen.add(item)
        unique.append(item)
    return ManagedBy(error=None, host=host, units=tuple(unique))


def runtime_restart_refusal(name: str, entry: dict, *, hostname: str) -> str | None:
    """Why this entry must not be started, or None when its units may be.

    The same gates as a runtime failure or skip, except a unit that is merely
    down. A parse error, no unit, no host, a missing scope, another host, or
    the web UI vhost refuses the start and must not call systemctl.
    """
    if name == WEB_UI_SERVICE_NAME:
        return "web UI vhost has no unit of its own"
    declared = parse_managed_by(entry.get("managed_by"))
    if declared.error is not None:
        return declared.error
    if not declared.units:
        return "no unit declared"
    if declared.host is None:
        return "declaration does not name a host"
    missing_scope = [unit for unit, scope in declared.units if scope != "system" and scope != "user"]
    if missing_scope:
        return "; ".join(f"{unit} has no scope" for unit in missing_scope)
    if not _host_is_this_machine(declared.host, hostname):
        return f"units run on {declared.host}, not this machine"
    return None


def start_down_units(
    name: str,
    entry: dict,
    *,
    hostname: str,
    timeout: float,
    outcomes: dict[tuple[str, str], str] | None = None,
) -> tuple[str, str]:
    """Start each declared unit on this host that is not active. One start each.

    Returns `healed`, `failed`, `ok`, or `alert-only`, plus the detail. A refusal
    is `alert-only` and does not call systemctl. A unit that is `active` or
    `reloading` and `loaded` is left alone. When every unit is already in that
    state the result is `ok`: nothing was started, so the caller must not count
    an attempt. Every other unit gets one `systemctl start`, including when
    `systemctl show` itself failed. There is no second start in this call.

    `outcomes` is the whole pass, keyed by scope and the unit name systemd
    starts.     A name whose suffix is not a unit type is that name plus `.service`, so
    `example` and `my.app` share an outcome with `example.service` and
    `my.app.service`. A unit already recorded
    there is not started again: a later catalog entry that declares it gets the
    first outcome, including a failure. One start per unit per pass.

    A start that exits 0 is checked again. A unit that is not `active` or
    `reloading` and `loaded` afterwards is a failed start, not a heal: systemd
    exits 0 when a `Condition*=` check skips the unit and leaves it inactive.
    """
    refusal = runtime_restart_refusal(name, entry, hostname=hostname)
    if refusal is not None:
        return "alert-only", refusal

    if outcomes is None:
        outcomes = {}
    declared = parse_managed_by(entry.get("managed_by"))
    started: list[str] = []
    failed: list[str] = []
    for unit, scope in declared.units:
        if scope != "system" and scope != "user":
            return "alert-only", f"{unit} has no scope"
        key = (scope, _service_unit_name(unit))
        prior = outcomes.get(key)
        if prior == "active":
            continue
        if prior == "started":
            started.append(unit)
            continue
        if prior is not None:
            failed.append(f"{unit}: {prior}")
            continue
        state = _query_unit(unit, scope, timeout)[1]
        if state is not None:
            active, load = state
            if active in _PASSING_STATES and load == "loaded":
                outcomes[key] = "active"
                continue
        error = _start_unit(unit, scope, timeout)
        if error is None:
            error = _confirm_started(unit, scope, timeout)
        if error is None:
            outcomes[key] = "started"
            started.append(unit)
        else:
            outcomes[key] = error
            failed.append(f"{unit}: {error}")
    if failed:
        parts = [f"started {unit}" for unit in started]
        parts.extend(failed)
        return "failed", "; ".join(parts)
    if started:
        return "healed", "; ".join(f"started {unit}" for unit in started)
    return "ok", "already active"


_PASSING_STATES = frozenset({"active", "reloading"})
_SCOPES = frozenset({"system", "user"})
# Escaped systemd names use `\xHH` and may start with `-` (`-.mount` is `/`).
# A slash or whitespace is still rejected. The name is passed after `--`.
_UNIT_NAME = re.compile(r"[A-Za-z0-9:@_.\\-]{1,255}\Z")
# systemd appends .service unless the suffix is one of these.
_UNIT_TYPES = frozenset(
    {
        "automount",
        "device",
        "mount",
        "path",
        "scope",
        "service",
        "slice",
        "socket",
        "swap",
        "target",
        "timer",
    }
)


def _bus_unreachable(stderr: str) -> bool:
    folded = stderr.casefold()
    return "failed to connect to bus" in folded or "failed to connect to user scope" in folded


def _command(unit: str, scope: str) -> list[str]:
    command = ["systemctl"]
    if scope == "user":
        command.append("--user")
    command.extend(
        [
            "show",
            "--no-ask-password",
            "--no-pager",
            "--property=ActiveState",
            "--property=LoadState",
            "--",
            unit,
        ]
    )
    return command


def _confirm_started(unit: str, scope: str, timeout: float) -> str | None:
    """None when the unit is up after `systemctl start` exited 0.

    A condition that is not met still exits 0 and leaves the unit inactive.
    Reporting that as healed would send a recovery for a unit that is down.
    """
    error, state = _query_unit(unit, scope, timeout)
    if error is not None:
        return error
    if state is None:
        return "systemctl show failed: no state after start"
    active, load = state
    if active in _PASSING_STATES and load == "loaded":
        return None
    if active not in _PASSING_STATES:
        return f"still {active} after start"
    return f"still {load} after start"


def _host_is_this_machine(host: str, hostname: str) -> bool:
    declared = host.casefold()
    machine = hostname.strip().casefold()
    if not declared or not machine:
        return False
    return declared == machine or declared == machine.split(".", 1)[0]


def _one_unit(unit: object, scope: object, label: str) -> tuple[str | None, str | None, str | None]:
    if unit is None:
        return None, None, None
    if not isinstance(unit, str) or not unit.strip():
        return None, None, f"{label}.unit must be a non-empty string"
    name = unit.strip()
    if _UNIT_NAME.fullmatch(name) is None:
        return None, None, f"{label}.unit must be a systemd unit name"
    if scope is None:
        return name, None, None
    if not isinstance(scope, str) or scope not in _SCOPES:
        return None, None, f"{label}.scope must be user or system"
    return name, scope, None


def _optional_text(value: object, label: str) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    if not isinstance(value, str) or not value.strip():
        return None, f"{label} must be a non-empty string"
    return value.strip(), None


def _query_unit(unit: str, scope: str, timeout: float) -> tuple[str | None, tuple[str, str] | None]:
    try:
        completed = subprocess.run(
            _command(unit, scope),
            capture_output=True,
            check=False,
            env=_unit_env(scope),
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return f"systemctl show timed out after {timeout:g}s", None
    except OSError as error:
        return f"systemctl show failed: {error}", None

    state = _states(completed.stdout)
    if state is not None:
        return None, state
    if _bus_unreachable(completed.stderr):
        if scope == "user":
            return "user manager is not reachable", None
        return "system bus is not reachable", None
    detail = completed.stderr.strip().splitlines()
    reason = detail[0] if detail else f"exit {completed.returncode}"
    return f"systemctl show failed: {reason}", None


def _service_unit_name(unit: str) -> str:
    """The name systemd starts.

    A suffix that is a real unit type (`example.timer`, `example.service`) stays
    as written. Any other name gets `.service`, so `example` and `my.app` are
    `example.service` and `my.app.service`.
    """
    suffix = unit.rpartition(".")[2]
    if "." in unit and suffix in _UNIT_TYPES:
        return unit
    return f"{unit}.service"


def _start_command(unit: str, scope: str) -> list[str]:
    command = ["systemctl"]
    if scope == "user":
        command.append("--user")
    command.extend(["start", "--no-ask-password", "--no-pager", "--", unit])
    return command


def _start_unit(unit: str, scope: str, timeout: float) -> str | None:
    """None when `systemctl start` exits 0. Otherwise the failure detail.

    `timeout` is the heal check timeout (#343), not a separate start budget.
    `systemctl start` waits until the unit is up, so a slow start is reported
    as timed out even if systemd keeps the job. That still counts as the one
    attempt. `--no-block` is not used: the contract is this bounded wait.
    """
    try:
        completed = subprocess.run(
            _start_command(unit, scope),
            capture_output=True,
            check=False,
            env=_unit_env(scope),
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return f"systemctl start timed out after {timeout:g}s"
    except OSError as error:
        return f"systemctl start failed: {error}"
    if completed.returncode == 0:
        return None
    if _bus_unreachable(completed.stderr):
        if scope == "user":
            return "user manager is not reachable"
        return "system bus is not reachable"
    detail = completed.stderr.strip().splitlines()
    reason = detail[0] if detail else f"exit {completed.returncode}"
    return f"systemctl start failed: {reason}"


def _states(stdout: str) -> tuple[str, str] | None:
    """Read ActiveState and LoadState by name.

    systemd 259 prints LoadState before ActiveState even when ActiveState is requested first,
    so line order is not property order. `--value` would hide the names and swap the two states.
    """
    found: dict[str, str] = {}
    for line in stdout.splitlines():
        text = line.strip()
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        if key in {"ActiveState", "LoadState"} and value:
            found[key] = value
    active = found.get("ActiveState")
    load = found.get("LoadState")
    if not active or not load:
        return None
    return active, load


def _unit_env(scope: str) -> dict[str, str]:
    """The environment a systemctl call may see. Nothing from the caller but PATH.

    A user unit needs its manager's runtime dir. The session bus address is not
    passed: systemd finds the user bus from that dir, and a copied session bus
    would point at the wrong user.
    """
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if scope == "user":
        env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
    return env
