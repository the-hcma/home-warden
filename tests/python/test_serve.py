"""Tests for config.serve's pure address-resolution logic (no real bind/listen)."""

from __future__ import annotations

import argparse
import asyncio

import pytest

import config.serve as serve
from app.home_warden_config import BACKEND_LOOPBACK_HOST
from config.serve import DEFAULT_PORT, build_arg_parser, main, resolve_listen_address


def _args(**overrides) -> argparse.Namespace:
    ns = build_arg_parser().parse_args([])
    for key, value in overrides.items():
        setattr(ns, key, value)
    return ns


def test_default_bind_is_loopback_and_default_port() -> None:
    host, port = resolve_listen_address(_args(), env={})
    assert host == "127.0.0.1"
    assert port == DEFAULT_PORT


def test_cli_flag_allows_loopback_alias() -> None:
    host, port = resolve_listen_address(
        _args(listen_host="localhost", listen_port=9999),
        env={"HOME_WARDEN_LISTEN_HOST": "127.0.0.1", "HOME_WARDEN_LISTEN_PORT": "1234"},
    )
    assert (host, port) == ("localhost", 9999)


def test_env_used_when_no_cli_flag() -> None:
    env = {"HOME_WARDEN_LISTEN_HOST": "127.0.0.1", "HOME_WARDEN_LISTEN_PORT": "1234"}
    host, port = resolve_listen_address(_args(), env=env)
    assert (host, port) == ("127.0.0.1", 1234)


def test_invalid_port_raises() -> None:
    with pytest.raises(SystemExit):
        resolve_listen_address(_args(listen_port=70000), env={})


def test_non_loopback_host_raises() -> None:
    with pytest.raises(SystemExit):
        resolve_listen_address(_args(listen_host="0.0.0.0"), env={})


def test_non_numeric_env_port_raises_systemexit_not_valueerror() -> None:
    # --listen-port goes through argparse's type=int (clean SystemExit on
    # bad input); the env var path used to reach a bare int() and escape
    # as an uncaught ValueError instead of the same clean SystemExit.
    with pytest.raises(SystemExit):
        resolve_listen_address(_args(), env={"HOME_WARDEN_LISTEN_PORT": "809O"})


def test_main_trusts_forwarded_headers_only_from_the_backend_loopback_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # home-warden#82: the login rate limiter keys per-source-IP from
    # X-Forwarded-For, so this pins the trust boundary explicitly rather
    # than relying on it matching uvicorn's own default forever. Widening
    # forwarded_allow_ips beyond the one peer nginx's proxy_pass actually
    # connects from would let any other loopback process spoof the header
    # and bypass or hijack the per-IP throttle.
    captured: dict[str, object] = {}

    def _fake_run(app: object, **kwargs: object) -> None:
        captured["app"] = app
        captured.update(kwargs)

    async def recorder(scope: dict[str, object], receive: object, send: object) -> None:
        del receive, send
        captured["client"] = scope.get("client")

    monkeypatch.setattr(serve, "create_app", lambda: recorder)
    monkeypatch.setattr(serve.uvicorn, "run", _fake_run)
    monkeypatch.setattr("sys.argv", ["home-warden-server"])
    monkeypatch.delenv("HOME_WARDEN_LISTEN_HOST", raising=False)
    monkeypatch.delenv("HOME_WARDEN_LISTEN_PORT", raising=False)

    main()

    # Proxy headers are applied by the wrapper after the raw TCP peer is recorded, so uvicorn must not rewrite first.
    assert captured["proxy_headers"] is False
    assert isinstance(captured["app"], serve._RecordTcpPeer)
    assert BACKEND_LOOPBACK_HOST == "127.0.0.1"

    async def drive(peer: tuple[str, int]) -> object:
        async def receive() -> dict[str, object]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: object) -> None:
            del message

        await captured["app"](  # type: ignore[operator]
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": "/",
                "raw_path": b"/",
                "query_string": b"",
                "headers": [(b"x-forwarded-for", b"198.51.100.7")],
                "client": peer,
                "server": ("127.0.0.1", 8090),
            },
            receive,
            send,
        )
        return captured["client"]

    # A peer that is not the backend loopback cannot rewrite the client from X-Forwarded-For.
    assert asyncio.run(drive(("192.0.2.10", 443))) == ("192.0.2.10", 443)
    rewritten = asyncio.run(drive(("127.0.0.1", 443)))
    assert isinstance(rewritten, tuple) and rewritten[0] == "198.51.100.7"


def test_the_tcp_peer_is_recorded_before_forwarded_headers_rewrite_the_client() -> None:
    seen: dict[str, object] = {}

    async def rewrite(scope: dict[str, object], receive: object, send: object) -> None:
        del receive, send
        seen["recorded"] = scope.get("warden_tcp_peer")
        scope["client"] = ("192.0.2.10", 443)

    async def run() -> None:
        async def receive() -> dict[str, object]:
            return {"type": "http.request"}

        async def send(message: object) -> None:
            del message

        await serve._RecordTcpPeer(rewrite)(
            {"type": "http", "client": ("127.0.0.1", 9)},
            receive,
            send,
        )

    asyncio.run(run())
    assert seen["recorded"] == ("127.0.0.1", 9)
