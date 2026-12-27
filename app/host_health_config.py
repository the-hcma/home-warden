"""Limits, resend intervals and recipient of the host resource alarms (#445).

Every resource has three levels, `warning`, `high` and `critical`, each with its own limit and its own resend
interval. The defaults, with the percent of a disk used, the 15 minute load per core and the bytes a second of the
larger network rate:

| resource | warning | high | critical |
| disk, inodes (% used) | 90 | 95 | 99 |
| cpu (load per core) | 1.5 | 3 | 6 |
| network (bytes/s) | 25 MB | 60 MB | 100 MB |
| resend interval | 24 h | 12 h | 1 h |

A network rate has to hold for `network_passes` (default 3) scheduled passes in a row before it alarms.

The values live in `[host_health]` of `config.toml` (saved from Settings) and `HOST_<NAME>` environment variables
override each saved one (`HOST_DISK_WARNING`, `HOST_RESEND_CRITICAL`, `HOST_NETWORK_PASSES`, `HOST_HEALTH_ALERT_TO`).
The recipient is `[host_health] alert_to`; with none the alarms go to the infrastructure recipient, so nothing is
silent. A saved value that does not make sense (a level out of order, a number that is not positive) is a problem the
scheduled pass reports in a row of its own while the defaults stay in force; Settings refuses to save it.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from pathlib import Path

from app.catalog_health_settings import infra_alert_to
from app.home_warden_config import config_path
from app.mail_identity import is_bare_from_address
from app.smtp_config import SmtpConfigStorageError, _read_toml_dict_strict, _update_config

HOST_HEALTH_TABLE = "host_health"
LEVELS = ("warning", "high", "critical")
GROUPS = ("disk", "cpu", "network", "resend")
HOUR = 3600.0
DEFAULTS: dict[str, tuple[float, float, float]] = {
    "disk": (90.0, 95.0, 99.0),
    "cpu": (1.5, 3.0, 6.0),
    "network": (25_000_000.0, 60_000_000.0, 100_000_000.0),
    # Daily at a warning, twice a day when high, every hour when critical.
    "resend": (24 * HOUR, 12 * HOUR, HOUR),
}
DEFAULT_NETWORK_PASSES = 3
MAX_PERCENT = 100.0

Levels = tuple[float, float, float]


class HostHealthStorageError(RuntimeError):
    """config.toml exists but cannot be read or written safely."""


@dataclass(frozen=True)
class HostHealthSettings:
    alert_to: str | None = None
    disk: Levels = DEFAULTS["disk"]
    cpu: Levels = DEFAULTS["cpu"]
    network: Levels = DEFAULTS["network"]
    resend: Levels = DEFAULTS["resend"]
    network_passes: int = DEFAULT_NETWORK_PASSES
    # Why the saved values were not used (the defaults are in force), or None.
    problem: str | None = field(default=None, compare=False)

    def resend_seconds(self, level: str) -> float:
        return self.resend[LEVELS.index(level)]


def flat_values(settings: HostHealthSettings) -> dict[str, float | int]:
    """The settings as the flat `[host_health]` keys (`disk_warning`, ..., `network_passes`)."""
    values: dict[str, float | int] = {}
    for group in GROUPS:
        for level, value in zip(LEVELS, getattr(settings, group), strict=True):
            values[f"{group}_{level}"] = value
    values["network_passes"] = settings.network_passes
    return values


def validate(values: dict[str, float | int]) -> str | None:
    """None when the flat values make sense, else what is wrong with them."""
    for group in GROUPS:
        row = [values[f"{group}_{level}"] for level in LEVELS]
        if not all(isinstance(v, (int, float)) and math.isfinite(v) and v > 0 for v in row):
            return f"{group}: every level needs a number above zero"
        if group == "resend":
            if not row[0] >= row[1] >= row[2]:
                return "resend: the intervals must not grow as the level rises (warning >= high >= critical)"
        elif not row[0] < row[1] < row[2]:
            return f"{group}: the limits must rise from warning to high to critical"
        if group == "disk" and row[2] > MAX_PERCENT:
            return "disk: a percent used cannot be above 100"
    passes = values["network_passes"]
    if isinstance(passes, bool) or not math.isfinite(passes) or int(passes) != passes or passes < 1:
        return "network_passes must be a whole number of at least 1"
    return None


def _merged(table: dict[str, object], *, use_env: bool = True) -> dict[str, float | int]:
    """The defaults, the saved keys and then the environment, one flat key at a time."""
    values = flat_values(HostHealthSettings())
    for key in list(values):
        saved = table.get(key)
        if isinstance(saved, (int, float)) and not isinstance(saved, bool):
            values[key] = saved
        elif key in table:
            values[key] = float("nan")  # a mistyped saved value is a problem, not a silent default
        raw = os.environ.get(f"HOST_{key.upper()}", "").strip() if use_env else ""
        if raw:
            try:
                values[key] = float(raw)
            except ValueError:
                values[key] = float("nan")
    return values


def _settings_from(values: dict[str, float | int], alert_to: str | None) -> HostHealthSettings:
    rows = {group: tuple(float(values[f"{group}_{level}"]) for level in LEVELS) for group in GROUPS}
    return HostHealthSettings(
        alert_to=alert_to,
        disk=rows["disk"],  # type: ignore[arg-type]  # a 3-tuple by construction
        cpu=rows["cpu"],  # type: ignore[arg-type]
        network=rows["network"],  # type: ignore[arg-type]
        resend=rows["resend"],  # type: ignore[arg-type]
        network_passes=int(values["network_passes"]),
    )


def _table_from(data: dict[str, object]) -> dict[str, object]:
    table = data.get(HOST_HEALTH_TABLE)
    if table is None:
        return {}
    if not isinstance(table, dict):
        raise HostHealthStorageError("[host_health] must be a table")
    return table


def _saved_alert_to(table: dict[str, object], *, use_env: bool = True) -> str | None:
    env = os.environ.get("HOST_HEALTH_ALERT_TO", "").strip() if use_env else ""
    if env:
        return env
    value = table.get("alert_to")
    if value is None:
        return None
    if not isinstance(value, str) or (value.strip() and not is_bare_from_address(value.strip())):
        raise HostHealthStorageError("[host_health] alert_to must be a bare mailbox")
    return value.strip() or None


def load_host_health_settings(
    path: Path | None = None, *, strict: bool = False, use_env: bool = True
) -> HostHealthSettings:
    """The settings in force (`use_env=False`: only what is saved, for the Settings form).

    The lenient read (the scheduled pass) takes an unreadable file or a nonsensical value as the defaults and says why
    in `problem`; the strict read (Settings) raises instead."""
    try:
        data = _read_toml_dict_strict(config_path(path), "so whether host health settings are saved is unknown")
    except SmtpConfigStorageError as exc:
        if strict:
            raise HostHealthStorageError(str(exc)) from exc
        return HostHealthSettings(
            problem=f"the saved host health settings cannot be read, the defaults are used: {exc}"
        )
    try:
        table = _table_from(data)
        alert_to = _saved_alert_to(table, use_env=use_env)
    except HostHealthStorageError as exc:
        if strict:
            raise
        # A valid environment recipient is kept, so the alarm about the broken file still reaches someone.
        env = os.environ.get("HOST_HEALTH_ALERT_TO", "").strip() if use_env else ""
        return HostHealthSettings(alert_to=env or None, problem=f"the saved host health settings are not used: {exc}")
    values = _merged(table, use_env=use_env)
    wrong = validate(values)
    if wrong is None:
        return _settings_from(values, alert_to)
    if strict:
        raise HostHealthStorageError(wrong)
    return HostHealthSettings(alert_to=alert_to, problem=f"the saved host health settings are not used: {wrong}")


def host_alert_to(settings: HostHealthSettings | None = None) -> str | None:
    """Where the host resource alarms go: their own address, else the infrastructure recipient."""
    chosen = settings if settings is not None else load_host_health_settings()
    return chosen.alert_to or infra_alert_to()


def save_host_health_settings(
    values: dict[str, float | int], alert_to: str, path: Path | None = None
) -> HostHealthSettings:
    """Validate and save `[host_health]`, keeping every other config.toml key. An empty `alert_to` clears it."""
    cleaned = alert_to.strip()
    if cleaned and not is_bare_from_address(cleaned):
        raise ValueError("Expected a bare alert recipient")
    wrong = validate(values)
    if wrong is not None:
        raise ValueError(wrong)

    def upsert(data: dict[str, object]) -> bool:
        existing = data.get(HOST_HEALTH_TABLE)
        table: dict[str, object] = dict(existing) if isinstance(existing, dict) else {}
        table.update(values)
        if cleaned:
            table["alert_to"] = cleaned
        else:
            table.pop("alert_to", None)
        data[HOST_HEALTH_TABLE] = table
        return True

    try:
        _update_config(config_path(path), upsert)
    except SmtpConfigStorageError as exc:
        raise HostHealthStorageError(str(exc)) from exc
    return load_host_health_settings(path, strict=True, use_env=False)
