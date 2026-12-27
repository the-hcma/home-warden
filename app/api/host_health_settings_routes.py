"""Authenticated host resource alarm settings routes (#445): limits, resend intervals and the recipient."""

from __future__ import annotations

import os
from http import HTTPStatus

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.catalog_health_settings import enforce_host_guard, infra_alert_to
from app.host_health_config import (
    GROUPS,
    LEVELS,
    HostHealthSettings,
    HostHealthStorageError,
    flat_values,
    load_host_health_settings,
    save_host_health_settings,
)

router = APIRouter(prefix="/settings", tags=["settings"])


class HostHealthSettingsIn(BaseModel):
    alert_to: str = ""
    cpu_high: float
    cpu_critical: float
    cpu_warning: float
    disk_critical: float
    disk_high: float
    disk_warning: float
    network_critical: float
    network_high: float
    network_passes: int
    network_warning: float
    resend_critical: float
    resend_high: float
    resend_warning: float


class HostHealthSettingsOut(HostHealthSettingsIn):
    # Who the alarms reach now: the saved address, else the infrastructure recipient, else nobody.
    effective_alert_to: str
    # True when a HOST_* variable of the web unit overrides what is saved, so the form may not show what is in force.
    environment_overrides: bool
    # Why what is in force is not what was saved (an environment variable made the limits nonsense), or empty.
    problem: str = ""


@router.get("/host-health", response_model=HostHealthSettingsOut)
def get_host_health_settings() -> HostHealthSettingsOut:
    _require_host_guard("host-health-settings-get-api")
    try:
        return _out(load_host_health_settings(strict=True, use_env=False))
    except HostHealthStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail=str(exc)) from exc


@router.put("/host-health", response_model=HostHealthSettingsOut)
def put_host_health_settings(body: HostHealthSettingsIn) -> HostHealthSettingsOut:
    _require_host_guard("host-health-settings-put-api")
    values: dict[str, float | int] = {
        f"{group}_{level}": getattr(body, f"{group}_{level}") for group in GROUPS for level in LEVELS
    }
    values["network_passes"] = body.network_passes
    try:
        return _out(save_host_health_settings(values, body.alert_to))
    except ValueError as exc:
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except HostHealthStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=str(exc)) from exc


def _require_host_guard(caller: str) -> None:
    if not enforce_host_guard(caller):
        raise HTTPException(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )


def _out(settings: HostHealthSettings) -> HostHealthSettingsOut:
    overrides = any(
        name.startswith("HOST_") and name.split("_", 1)[1].lower() in flat_values(settings) for name in os.environ
    )
    return HostHealthSettingsOut(
        **flat_values(settings),  # type: ignore[arg-type]  # the keys are the model's fields
        alert_to=settings.alert_to or "",
        effective_alert_to=os.environ.get("HOST_HEALTH_ALERT_TO", "").strip()
        or settings.alert_to
        or infra_alert_to()
        or "",
        problem=load_host_health_settings().problem or "",
        environment_overrides=overrides or bool(os.environ.get("HOST_HEALTH_ALERT_TO", "").strip()),
    )
