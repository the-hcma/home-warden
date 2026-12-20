"""Authenticated SMTP settings routes for the web UI (#57)."""

from __future__ import annotations

from http import HTTPStatus

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.catalog_health_settings import enforce_host_guard
from app.home_warden_config import load_config
from app.mail_identity import has_line_break, is_bare_from_address, short_hostname, with_provenance
from app.smtp_config import (
    SmtpConfig,
    SmtpConfigStorageError,
    SmtpConfigUpdate,
    delete_smtp_config,
    load_smtp_config,
    load_smtp_config_strict,
    save_smtp_config,
    smtp_send_ready,
)
from app.smtp_service import SmtpConnectionParams, build_message, send_email, smtp_friendly_error
from app.smtp_suggestion import suggest_smtp_config

router = APIRouter(prefix="/settings", tags=["settings"])


class SmtpConfigIn(BaseModel):
    from_address: str
    # None means the client omitted the field. An older Settings page can save
    # without clearing a display name that was stored after that page loaded.
    from_display_name: str | None = None
    host: str
    mail_domain: str
    password: str | None = None
    port: int
    username: str


class SmtpConfigOut(BaseModel):
    from_address: str
    from_display_name: str
    host: str
    mail_domain: str
    password_configured: bool
    port: int
    # True when the saved settings are enough to actually send mail (smtp_send_ready).
    send_ready: bool
    username: str


class SmtpSuggestionOut(BaseModel):
    banner: str
    from_address: str
    host: str
    mail_domain: str
    port: int


class SmtpSuggestionResponse(BaseModel):
    reason: str
    suggestion: SmtpSuggestionOut | None
    tried: list[str]


class SmtpTestEmailIn(SmtpConfigIn):
    to_address: str


class SmtpTestEmailOut(BaseModel):
    message: str
    ok: bool


@router.delete("/smtp", status_code=HTTPStatus.NO_CONTENT)
def delete_smtp_settings_route() -> None:
    _require_host_guard("smtp-settings-delete-api")
    try:
        delete_smtp_config()
    except SmtpConfigStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=str(exc)) from exc


@router.get("/smtp", response_model=SmtpConfigOut | None)
def get_smtp_settings() -> SmtpConfigOut | None:
    _require_host_guard("smtp-settings-get-api")
    # A file that exists but cannot be read is an error, not "nothing saved": saved settings may still be in effect.
    try:
        config = load_smtp_config_strict()
    except SmtpConfigStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    if config is None:
        return None
    return _to_schema(config)


@router.get("/smtp/suggestion", response_model=SmtpSuggestionResponse)
def get_smtp_suggestion() -> SmtpSuggestionResponse:
    """Look for `smtp.<domain>` (domain from the configured fqdn) and offer it when it answers (#292).

    Read-only and never saves: it only connects and reads the server's greeting. Skipped, with a reason,
    when settings are already saved -- the saved settings are what is in effect."""
    _require_host_guard("smtp-settings-suggestion-api")
    try:
        saved = load_smtp_config_strict()
    except SmtpConfigStorageError:
        # Whether anything is saved is unknown, so offering a replacement would be a guess.
        return SmtpSuggestionResponse(
            reason="The saved SMTP settings could not be read, so no suggestion is offered.",
            suggestion=None,
            tried=[],
        )
    if saved is not None:
        return SmtpSuggestionResponse(reason="SMTP settings are already saved.", suggestion=None, tried=[])
    result = suggest_smtp_config(load_config().fqdn)
    suggestion = result.suggestion
    return SmtpSuggestionResponse(
        reason=result.reason,
        suggestion=None
        if suggestion is None
        else SmtpSuggestionOut(
            banner=suggestion.banner,
            from_address=suggestion.from_address,
            host=suggestion.host,
            mail_domain=suggestion.mail_domain,
            port=suggestion.port,
        ),
        tried=list(result.tried),
    )


@router.put("/smtp", response_model=SmtpConfigOut)
def put_smtp_settings(body: SmtpConfigIn) -> SmtpConfigOut:
    _require_host_guard("smtp-settings-put-api")
    _validate_smtp_body(body)
    password = _resolve_save_password(body)
    try:
        saved = save_smtp_config(
            SmtpConfigUpdate(
                from_address=body.from_address,
                from_display_name=_resolved_display_name(body),
                host=body.host,
                mail_domain=body.mail_domain,
                password=password,
                port=body.port,
                username=body.username,
            )
        )
    except SmtpConfigStorageError as exc:
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=str(exc)) from exc
    return _to_schema(saved)


@router.post("/smtp/test", response_model=SmtpTestEmailOut)
def post_smtp_test_email(body: SmtpTestEmailIn) -> SmtpTestEmailOut:
    _require_host_guard("smtp-settings-test-api")
    _validate_smtp_body(body)
    if body.to_address.strip() == "":
        raise HTTPException(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail="Expected recipient email, got empty value"
        )

    password = _resolve_test_password(body)
    params = SmtpConnectionParams(
        from_address=body.from_address.strip(),
        host=body.host.strip(),
        mail_domain=body.mail_domain.strip(),
        password=password,
        port=body.port,
        username=body.username.strip(),
    )
    try:
        message = build_message(
            from_address=params.from_address,
            from_display_name=_resolved_display_name(body),
            subject="home-warden SMTP test",
            body=with_provenance(
                f"This is a test email from home-warden ({params.mail_domain}). SMTP settings are working.",
                host=short_hostname(),
                subsystem="Settings → Mail",
                trigger="test email",
            ),
            to_address=body.to_address.strip(),
        )
        send_email(params, message)
    except Exception as exc:
        return SmtpTestEmailOut(ok=False, message=smtp_friendly_error(exc, host=params.host))
    return SmtpTestEmailOut(ok=True, message=f"Test email sent to {body.to_address.strip()}")


def _connection_target_matches(existing: SmtpConfig, *, host: str, port: int, username: str) -> bool:
    """True when (host, port, username) still describe the same relay
    `existing`'s password was saved for. Port and username are compared
    alongside host -- host alone isn't the actual connection target
    send_email/_maybe_login use, so a request that only changes port or
    username would otherwise still get handed the old relay's secret.
    """
    return (
        existing.host.strip() == host.strip()
        and existing.port == port
        and existing.username.strip() == username.strip()
    )


def _require_host_guard(caller: str) -> None:
    if not enforce_host_guard(caller):
        raise HTTPException(
            status_code=503,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )


def _resolve_save_password(body: SmtpConfigIn) -> str | None:
    """A blank password on save means "keep the stored one" -- but only
    when the draft still targets the same relay that password belongs to
    (see _connection_target_matches). Switching host/port/username with
    the field left blank must clear the old secret, not silently carry it
    over to a relay it was never issued for.
    """
    if body.password is not None:
        return body.password
    existing = load_smtp_config()
    if existing is None or not _connection_target_matches(
        existing, host=body.host, port=body.port, username=body.username
    ):
        return ""
    return None


def _resolve_test_password(body: SmtpTestEmailIn) -> str:
    """Reuse the stored password only when the draft is blank AND still
    points at the same connection target the stored password belongs to
    -- otherwise an operator testing a *different* relay (or even just a
    different port/username on the same host) would silently authenticate
    against it with credentials for the old one.
    """
    if body.password is not None and body.password != "":
        return body.password
    existing = load_smtp_config()
    if existing is None or not _connection_target_matches(
        existing, host=body.host, port=body.port, username=body.username
    ):
        return ""
    return existing.password


def _resolved_display_name(body: SmtpConfigIn) -> str:
    """Return the submitted display name, or the stored one when the field was omitted."""
    if body.from_display_name is not None:
        return body.from_display_name
    existing = load_smtp_config()
    if existing is None:
        return ""
    return existing.from_display_name


def _to_schema(config: SmtpConfig) -> SmtpConfigOut:
    return SmtpConfigOut(
        from_address=config.from_address,
        from_display_name=config.from_display_name,
        host=config.host,
        mail_domain=config.mail_domain,
        password_configured=bool(config.password.strip()),
        port=config.port,
        send_ready=smtp_send_ready(config),
        username=config.username,
    )


def _validate_smtp_body(body: SmtpConfigIn) -> None:
    if body.host.strip() == "":
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail="Expected SMTP host, got empty value")
    if body.mail_domain.strip() == "":
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail="Expected mail domain, got empty value")
    if body.from_address.strip() == "":
        raise HTTPException(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail="Expected from address, got empty value"
        )
    if not is_bare_from_address(body.from_address):
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail="Expected a bare from address")
    if body.from_display_name is not None and has_line_break(body.from_display_name):
        raise HTTPException(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
            detail="Expected from display name without line breaks",
        )
    if not 1 <= body.port <= 65535:
        raise HTTPException(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
            detail=f"Expected port between 1 and 65535, got {body.port}",
        )
