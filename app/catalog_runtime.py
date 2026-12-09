"""Read-only check that a catalog entry's unit on this host is active (#342).

`managed_by` names the unit. This module asks `systemctl show` once per unit
and does not start, restart, or otherwise change it. Restart stays with #343.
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


_PASSING_STATES = frozenset({"active", "reloading"})
_SCOPES = frozenset({"system", "user"})
# Escaped systemd names use `\xHH` and may start with `-` (`-.mount` is `/`).
# A slash or whitespace is still rejected. The name is passed after `--`.
_UNIT_NAME = re.compile(r"[A-Za-z0-9:@_.\\-]{1,255}\Z")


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
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if scope == "user":
        env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
    try:
        completed = subprocess.run(
            _command(unit, scope),
            capture_output=True,
            check=False,
            env=env,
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
