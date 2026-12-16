"""Authenticated dynamic-DNS settings and last-check routes (#337)."""

from __future__ import annotations

from http import HTTPStatus

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.catalog_health_settings import enforce_host_guard
from app.dynamic_dns import (
    DynamicDnsConfig,
    DynamicDnsNameResult,
    DynamicDnsState,
    DynamicDnsStorageError,
    DynamicDnsUpdate,
    NameOptions,
    load_dynamic_dns_config_strict,
    load_dynamic_dns_state,
    save_dynamic_dns_config,
)
from app.timefmt import format_timestamp

router = APIRouter(tags=["dynamic-dns"])


class DynamicDnsConfigIn(BaseModel):
    enabled: bool
    ipv6: bool
    names: list[str]
    # Omitted keeps the per-name options already saved for the names that remain.
    records: list[DynamicDnsRecord] | None = None
    router_status_url: str = ""
    ttl: int


class DynamicDnsConfigOut(BaseModel):
    enabled: bool
    ipv6: bool
    names: list[str]
    records: list[DynamicDnsRecord]
    router_status_url: str
    ttl: int


class DynamicDnsNameOut(BaseModel):
    a: str
    aaaa: str
    detail: str
    name: str
    ipv6: str = ""
    ipv6_source: str = ""


class DynamicDnsRecord(BaseModel):
    name: str
    families: str = "both"
    ipv6_peer: str = ""
    ipv6_peer_port: int = 0


class DynamicDnsStateOut(BaseModel):
    checked_at: str
    checked_at_display: str
    enabled: bool
    error: str
    ipv4: str
    ipv6: str
    ipv6_note: str
    names: list[DynamicDnsNameOut]
    ok: bool
    ttl: int


@router.get("/settings/dynamic-dns", response_model=DynamicDnsConfigOut)
def get_dynamic_dns_settings() -> DynamicDnsConfigOut:
    _require_host_guard("dynamic-dns-settings-get-api")
    try:
        return _config_out(load_dynamic_dns_config_strict())
    except DynamicDnsStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail=str(exc)) from exc


@router.get("/settings/dynamic-dns/state", response_model=DynamicDnsStateOut | None)
def get_dynamic_dns_state() -> DynamicDnsStateOut | None:
    _require_host_guard("dynamic-dns-state-get-api")
    try:
        state = load_dynamic_dns_state()
    except DynamicDnsStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    if state is None:
        return None
    return _state_out(state)


@router.put("/settings/dynamic-dns", response_model=DynamicDnsConfigOut)
def put_dynamic_dns_settings(body: DynamicDnsConfigIn) -> DynamicDnsConfigOut:
    _require_host_guard("dynamic-dns-settings-put-api")
    try:
        saved = save_dynamic_dns_config(
            DynamicDnsUpdate(
                enabled=body.enabled,
                ipv6=body.ipv6,
                names=tuple(body.names),
                records=_records_in(body.records),
                router_status_url=body.router_status_url,
                ttl=body.ttl,
            )
        )
    except ValueError as exc:
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except DynamicDnsStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=str(exc)) from exc
    return _config_out(saved)


def _config_out(config: DynamicDnsConfig) -> DynamicDnsConfigOut:
    return DynamicDnsConfigOut(
        enabled=config.enabled,
        ipv6=config.ipv6,
        names=list(config.names),
        records=[
            DynamicDnsRecord(
                name=item.name, families=item.families, ipv6_peer=item.ipv6_peer, ipv6_peer_port=item.ipv6_peer_port
            )
            for item in config.records
        ],
        router_status_url=config.router_status_url,
        ttl=config.ttl,
    )


def _name_out(item: DynamicDnsNameResult) -> DynamicDnsNameOut:
    return DynamicDnsNameOut(
        a=item.a,
        aaaa=item.aaaa,
        detail=item.detail,
        name=item.name,
        ipv6=item.ipv6,
        ipv6_source=item.ipv6_source,
    )


def _records_in(records: list[DynamicDnsRecord] | None) -> tuple[NameOptions, ...] | None:
    if records is None:
        return None
    return tuple(
        NameOptions(
            name=item.name, families=item.families, ipv6_peer=item.ipv6_peer, ipv6_peer_port=item.ipv6_peer_port
        )
        for item in records
    )


def _require_host_guard(caller: str) -> None:
    if not enforce_host_guard(caller):
        raise HTTPException(
            status_code=503,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )


def _state_out(state: DynamicDnsState) -> DynamicDnsStateOut:
    return DynamicDnsStateOut(
        checked_at=state.checked_at,
        checked_at_display=format_timestamp(state.checked_at) if state.checked_at else "",
        enabled=state.enabled,
        error=state.error,
        ipv4=state.ipv4,
        ipv6=state.ipv6,
        ipv6_note=state.ipv6_note,
        names=[_name_out(item) for item in state.names],
        ok=state.ok,
        ttl=state.ttl,
    )
