"""Authenticated infrastructure-health alert recipient routes (#405)."""

from __future__ import annotations

import os
from http import HTTPStatus

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.catalog_health_settings import enforce_host_guard
from app.infra_alert_config import InfraAlertStorageError, load_infra_alert_to_strict, save_infra_alert_to
from app.mail_identity import is_bare_from_address

router = APIRouter(prefix="/settings", tags=["settings"])


class InfraHealthSettingsIn(BaseModel):
    alert_to: str


class InfraHealthSettingsOut(BaseModel):
    alert_to: str
    effective_alert_to: str
    environment_overrides: bool


@router.get("/infra-health", response_model=InfraHealthSettingsOut)
def get_infra_health_settings() -> InfraHealthSettingsOut:
    _require_host_guard("infra-health-settings-get-api")
    try:
        saved = load_infra_alert_to_strict()
    except InfraAlertStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    return _settings_out(saved)


@router.put("/infra-health", response_model=InfraHealthSettingsOut)
def put_infra_health_settings(body: InfraHealthSettingsIn) -> InfraHealthSettingsOut:
    _require_host_guard("infra-health-settings-put-api")
    cleaned = body.alert_to.strip()
    if cleaned and not is_bare_from_address(cleaned):
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail="Expected a bare alert recipient")
    try:
        saved = save_infra_alert_to(cleaned)
    except ValueError as exc:
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except InfraAlertStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=str(exc)) from exc
    return _settings_out(saved)


def _environment_alert_to() -> str | None:
    value = (os.environ.get("INFRA_HEALTH_ALERT_TO") or "").strip()
    return value or None


def _require_host_guard(caller: str) -> None:
    if not enforce_host_guard(caller):
        raise HTTPException(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )


def _settings_out(saved: str | None) -> InfraHealthSettingsOut:
    # One snapshot: a second read of config.toml could observe a concurrent save and
    # make the saved address disagree with the effective one.
    override = _environment_alert_to()
    return InfraHealthSettingsOut(
        alert_to=saved or "",
        effective_alert_to=override if override is not None else (saved or ""),
        environment_overrides=override is not None,
    )
