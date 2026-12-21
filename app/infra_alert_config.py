"""Saved recipient for infrastructure-health alerts (#405).

The scheduled `infra-health-check --alert` pass mails through the operator-saved `[smtp]` table.
The recipient lives in `[infra_health] alert_to` of the same `config.toml`, so it can be changed
from Settings without editing the unit environment. A non-empty `INFRA_HEALTH_ALERT_TO` still
overrides the saved value, which keeps a host that already set that variable working.
"""

from __future__ import annotations

from pathlib import Path

from app.home_warden_config import config_path
from app.mail_identity import is_bare_from_address
from app.smtp_config import (
    SmtpConfigStorageError,
    _read_toml_dict,
    _read_toml_dict_strict,
    _update_config,
)

INFRA_HEALTH_TABLE = "infra_health"


class InfraAlertStorageError(RuntimeError):
    """config.toml exists but cannot be read or written safely."""


def load_infra_alert_to(path: Path | None = None) -> str | None:
    """The saved recipient, or None when none is saved or the file cannot be read.

    The scheduled pass uses this lenient read: an unreadable file is the same as no saved
    recipient, and the pass then says so instead of claiming the notice was sent.
    """
    data = _read_toml_dict(config_path(path))
    return _alert_to_from(data, strict=False)


def load_infra_alert_to_strict(path: Path | None = None) -> str | None:
    """Like `load_infra_alert_to`, but an unreadable file or a mistyped recipient raises."""
    try:
        data = _read_toml_dict_strict(config_path(path), "so whether an infra-health recipient is saved is unknown")
    except SmtpConfigStorageError as exc:
        raise InfraAlertStorageError(str(exc)) from exc
    return _alert_to_from(data, strict=True)


def save_infra_alert_to(alert_to: str, path: Path | None = None) -> str | None:
    """Save or clear `[infra_health] alert_to`, preserving every other config.toml key.

    An empty value removes the saved recipient. A non-empty value must be a bare mailbox.
    """
    cleaned = alert_to.strip()
    if cleaned and not is_bare_from_address(cleaned):
        raise ValueError("Expected a bare alert recipient")

    def upsert(data: dict[str, object]) -> bool:
        existing = data.get(INFRA_HEALTH_TABLE)
        table: dict[str, object] = dict(existing) if isinstance(existing, dict) else {}
        if cleaned:
            table["alert_to"] = cleaned
        else:
            table.pop("alert_to", None)
        if table:
            data[INFRA_HEALTH_TABLE] = table
        else:
            data.pop(INFRA_HEALTH_TABLE, None)
        return True

    try:
        _update_config(config_path(path), upsert)
    except SmtpConfigStorageError as exc:
        raise InfraAlertStorageError(str(exc)) from exc
    return cleaned or None


def _alert_to_from(data: dict[str, object], *, strict: bool) -> str | None:
    if INFRA_HEALTH_TABLE not in data:
        return None
    table = data.get(INFRA_HEALTH_TABLE)
    if not isinstance(table, dict):
        if strict:
            raise InfraAlertStorageError("[infra_health] must be a table")
        return None
    if "alert_to" not in table:
        return None
    value = table.get("alert_to")
    if not isinstance(value, str):
        if strict:
            raise InfraAlertStorageError("[infra_health] alert_to must be a string")
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if not is_bare_from_address(cleaned):
        if strict:
            raise InfraAlertStorageError("[infra_health] alert_to must be a bare mailbox")
        return None
    return cleaned
