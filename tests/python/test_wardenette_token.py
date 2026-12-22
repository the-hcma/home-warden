"""Raw hop-token bytes on POST /api/v1/wardenette/report (#382)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from app.api.app import create_app


def _body() -> dict[str, object]:
    return {
        "checks": [{"detail": "plenty", "id": "disk:/data", "status": "ok"}],
        "host": "alpha",
        "interval_s": 300,
        "schema": 1,
        "sent_at": "2026-12-16T22:40:00Z",
    }


def _stored() -> Path:
    return Path(os.environ["WARDENETTE_REPORTS_DIR"]) / "alpha.json"


def _post_token(token_header: bytes) -> int:
    app = create_app(session_secret="test-session-secret")
    body = json.dumps(_body()).encode()
    status = {"code": 0}

    async def post() -> None:
        messages: list[object] = []

        async def receive() -> dict[str, object]:
            return {"body": body, "more_body": False, "type": "http.request"}

        async def send(message: object) -> None:
            messages.append(message)

        scope = {
            "asgi": {"version": "3.0"},
            "client": ("127.0.0.1", 9),
            "headers": [
                (b"content-type", b"application/json"),
                (b"host", b"testserver"),
                (b"x-ssl-client-dn", b"CN=wardenette-alpha"),
                (b"x-ssl-client-verify", b"SUCCESS"),
                (b"x-warden-proxy-token", token_header),
            ],
            "http_version": "1.1",
            "method": "POST",
            "path": "/api/v1/wardenette/report",
            "query_string": b"",
            "raw_path": b"/api/v1/wardenette/report",
            "scheme": "https",
            "server": ("testserver", 443),
            "type": "http",
            "warden_tcp_peer": ("127.0.0.1", 9),
        }
        await app(scope, receive, send)
        start = next(
            message
            for message in messages
            if isinstance(message, dict) and message.get("type") == "http.response.start"
        )
        status["code"] = int(start["status"])

    asyncio.run(post())
    return status["code"]


def test_a_non_ascii_proxy_token_that_does_not_match_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    # HTTP clients refuse a non-ASCII header. Starlette still decodes the raw bytes as latin-1, so the route
    # must refuse that value instead of raising from the token comparison.
    monkeypatch.setenv("WARDENETTE_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("WARDENETTE_PROXY_TOKEN", "test-hop-token")
    assert _post_token("tökén".encode("latin-1")) == 403
    assert not _stored().exists()


def test_a_matching_non_ascii_proxy_token_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    # The configured token and the header nginx sends are the same UTF-8 bytes. Starlette's latin-1 decode must
    # not be re-encoded before the comparison, or a matching token is refused.
    token = "tökén"
    monkeypatch.setenv("WARDENETTE_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("WARDENETTE_PROXY_TOKEN", token)
    assert _post_token(token.encode("utf-8")) == 204
    assert _stored().exists()
