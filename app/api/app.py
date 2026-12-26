"""FastAPI ASGI app: home-warden's HTTP API and authenticated web UI.

Catalog health (the-hcma/home-warden#57) plus the first real web-ui auth
plumbing (the-hcma/home-warden#68) live in one FastAPI process. nginx stays
responsible for TLS termination; this app stays loopback-only and marks its
session cookie Secure/HttpOnly/SameSite=Strict so browser traffic still
follows the HTTPS-only deployment story.
"""

from __future__ import annotations

import hmac
import os
from collections.abc import Callable
from http import HTTPStatus
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.api.auth_routes import router as auth_router
from app.api.catalog_crud_routes import router as catalog_crud_router
from app.api.catalog_health_routes import router as catalog_health_router
from app.api.dns_view_routes import router as dns_view_router
from app.api.dynamic_dns_routes import router as dynamic_dns_router
from app.api.host_health_settings_routes import router as host_health_settings_router
from app.api.infra_health_settings_routes import router as infra_health_settings_router
from app.api.pki_view_routes import router as pki_view_router
from app.api.smtp_routes import router as smtp_router
from app.api.wardenette_routes import router as wardenette_router
from app.home_warden_auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    authenticate_with_pam,
    ensure_session_secret,
    get_session_username,
    require_session,
)
from app.home_warden_config import load_config
from app.login_rate_limit import LoginRateLimiter
from app.security_headers import add_security_headers
from app.wardenette_report import CLIENT_DN_HEADER, CLIENT_VERIFY_HEADER, identity_from_proxy

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    *,
    admin_users: Callable[[], tuple[str, ...]] | None = None,
    authenticate_user: Callable[[str, str], bool] | None = None,
    login_rate_limiter: LoginRateLimiter | None = None,
    session_secret: str | None = None,
    wardenette_identity: Callable[[Request], str | None] | None = None,
) -> FastAPI:
    # FastAPI's default /docs (Swagger UI) and /redoc pull their JS/CSS/fonts
    # from third-party CDNs (jsdelivr, fonts.googleapis.com), which the CSP
    # above blocks anyway (rendering a blank page), and this app has no
    # public API contract that needs a live schema browser. Disabling them
    # also drops an unauthenticated endpoint instead of leaving a broken one.
    app = FastAPI(title="home-warden", version="0.1.0", docs_url=None, redoc_url=None)
    app.middleware("http")(add_security_headers)
    app.add_middleware(
        SessionMiddleware,
        secret_key=session_secret or ensure_session_secret(),
        https_only=True,
        max_age=SESSION_TTL_SECONDS,
        same_site="strict",
        session_cookie=SESSION_COOKIE_NAME,
    )
    # Who may use the UI once PAM has accepted them: read from the configuration on each request unless injected.
    app.state.admin_users = admin_users or (lambda: load_config().admin_users)
    app.state.authenticate_user = authenticate_user or authenticate_with_pam
    # One limiter per app instance (mirrors authenticate_user/session_secret
    # injection above) so tests get isolated state instead of sharing a
    # module-level singleton across cases.
    app.state.login_rate_limiter = login_rate_limiter or LoginRateLimiter()
    # Who a report comes from: the verified client certificate nginx forwarded, and only from the loopback proxy.
    app.state.wardenette_identity = wardenette_identity or _wardenette_identity_from_proxy
    app.include_router(auth_router)
    app.include_router(wardenette_router)
    # #68's self-catalog vhost proxies every path on the configured FQDN to
    # this app, so a route that used to only matter on a trusted loopback
    # call (health/cert/DNS details, incl. exception text) must not be
    # reachable by an unauthenticated visitor once that vhost exists.
    app.include_router(catalog_crud_router, dependencies=[Depends(require_session)])
    app.include_router(catalog_health_router, dependencies=[Depends(require_session)])
    app.include_router(dns_view_router, dependencies=[Depends(require_session)])
    app.include_router(dynamic_dns_router, dependencies=[Depends(require_session)])
    app.include_router(host_health_settings_router, dependencies=[Depends(require_session)])
    app.include_router(infra_health_settings_router, dependencies=[Depends(require_session)])
    app.include_router(pki_view_router, dependencies=[Depends(require_session)])
    app.include_router(smtp_router, dependencies=[Depends(require_session)])
    # dist/ (esbuild output, web/build.mjs) is gitignored -- StaticFiles is
    # instantiated lazily via a mount so a missing dist/ at import time (e.g.
    # `web/` build never run) doesn't crash app startup, only 404s /static/.
    app.mount("/static", StaticFiles(directory=STATIC_DIR, check_dir=False), name="static")

    @app.get("/", response_model=None)
    def index(request: Request) -> FileResponse | RedirectResponse:
        if get_session_username(request) is None:
            return RedirectResponse(url="/login", status_code=HTTPStatus.SEE_OTHER)
        # Read index.html fresh from disk each request (not embedded in the
        # app) so local edits show up without restarting uvicorn.
        return FileResponse(STATIC_DIR / "index.html")

    return app


def _presented_token(request: Request) -> bytes | None:
    """The raw hop-token header. Starlette decodes header bytes as latin-1, which is not the bytes nginx sent."""
    presented: bytes | None = None
    headers = request.scope.get("headers")
    if not isinstance(headers, list):
        return None
    for item in headers:
        if not (isinstance(item, (list, tuple)) and len(item) == 2):
            return None
        key, value = item
        if key != b"x-warden-proxy-token":
            continue
        if presented is not None or not isinstance(value, bytes):
            return None
        presented = value
    return presented


def _token_matches(presented: bytes, expected: str) -> bool:
    # Compare the bytes on the wire with the configured token's UTF-8 bytes. A latin-1 decode re-encoded as UTF-8
    # is a different value, and compare_digest on str raises TypeError when either value is non-ASCII.
    return hmac.compare_digest(presented, expected.encode("utf-8"))


def _wardenette_identity_from_proxy(request: Request) -> str | None:
    # Fail closed until the operator has reloaded nginx so every vhost overwrites or clears the certificate headers.
    if os.environ.get("WARDENETTE_TRUST_PROXY_HEADERS") != "1":
        return None
    # A local process can connect to the loopback backend and forge the certificate headers. nginx adds this token
    # from a host snippet the renderer includes; an empty configured token refuses every report.
    expected = os.environ.get("WARDENETTE_PROXY_TOKEN", "")
    presented = _presented_token(request)
    if not expected or presented is None or not _token_matches(presented, expected):
        return None
    # uvicorn rewrites request.client from X-Forwarded-For. Only the TCP peer recorded before that rewrite counts.
    # A missing record is not loopback: the rewritten address can be the remote reporter.
    recorded = request.scope.get("warden_tcp_peer")
    if not (isinstance(recorded, (list, tuple)) and recorded and isinstance(recorded[0], str)):
        return None
    return identity_from_proxy(
        dn=request.headers.get(CLIENT_DN_HEADER),
        peer=recorded[0],
        verify=request.headers.get(CLIENT_VERIFY_HEADER),
    )
