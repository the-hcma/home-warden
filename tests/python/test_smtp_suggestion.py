"""Tests for app.smtp_suggestion and GET /settings/smtp/suggestion: offer smtp.<domain> when none is set (#292).

No test touches the network: the resolver and the sockets are stubbed.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.smtp_config import SmtpConfigUpdate, save_smtp_config
from app.smtp_suggestion import PROBE_PORTS, candidate_domains, suggest_smtp_config


class _FakeSocket:
    """Stands in for a socket (and the TLS wrapper around it) that greets with `greeting`."""

    def __init__(self, greeting: bytes) -> None:
        self._greeting = greeting
        self.timeouts: list[float] = []

    def __enter__(self) -> _FakeSocket:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def recv(self, size: int) -> bytes:
        return self._greeting

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


def _connector(greetings: dict[tuple[str, int], bytes]):
    """A create_connection stand-in: only the (host, port) pairs in `greetings` accept a connection."""
    calls: list[tuple[tuple[str, int], float]] = []

    def connect(address: tuple[str, int], timeout: float) -> _FakeSocket:
        calls.append((address, timeout))
        if address not in greetings:
            raise ConnectionRefusedError(address)
        return _FakeSocket(greetings[address])

    connect.calls = calls  # type: ignore[attr-defined]
    return connect


def test_candidate_domains_use_the_parent_of_the_fqdn() -> None:
    assert candidate_domains("warden.example.com") == ["example.com"]
    assert candidate_domains("Warden.Example.COM.") == ["example.com"]


def test_candidate_domains_walk_up_to_two_labels() -> None:
    assert candidate_domains("a.b.example.com") == ["b.example.com", "example.com"]
    assert candidate_domains("a.b.c.d.example.com") == ["b.c.d.example.com", "c.d.example.com", "d.example.com"]


def test_candidate_domains_for_a_bare_domain_and_for_nothing() -> None:
    assert candidate_domains("example.com") == ["example.com"]
    assert candidate_domains("localhost") == []
    assert candidate_domains("") == []
    assert candidate_domains("   ") == []
    assert candidate_domains("bad host.example.com") == []


def test_suggestion_when_smtp_domain_answers_on_port_25() -> None:
    connect = _connector({("smtp.example.com", 25): b"220 mail.example.com ESMTP ready\r\n"})
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=True),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None
    assert (result.suggestion.host, result.suggestion.port) == ("smtp.example.com", 25)
    assert result.suggestion.mail_domain == "example.com"
    assert result.suggestion.from_address == "home-warden@example.com"
    assert result.suggestion.banner == "220 mail.example.com ESMTP ready"
    assert result.tried == ("smtp.example.com",)
    assert "smtp.example.com answered on port 25" in result.reason


def test_ports_are_tried_in_order_and_the_first_greeting_wins() -> None:
    connect = _connector({("smtp.example.com", 587): b"220 submission\r\n", ("smtp.example.com", 465): b"220 tls\r\n"})
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=True),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None and result.suggestion.port == 587
    assert [address[1] for address, _ in connect.calls] == [25, 587]  # type: ignore[attr-defined]
    assert PROBE_PORTS == (25, 587, 465)


def test_implicit_tls_port_is_probed_through_a_tls_wrapper() -> None:
    connect = _connector({("smtp.example.com", 465): b"220 tls\r\n"})
    wrapped = _FakeSocket(b"220 tls greeting\r\n")
    context = MagicMock()
    context.wrap_socket.return_value = wrapped
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=True),
        patch("socket.create_connection", connect),
        patch("ssl.create_default_context", return_value=context),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None
    assert (result.suggestion.port, result.suggestion.banner) == (465, "220 tls greeting")
    context.wrap_socket.assert_called_once()


def test_every_lookup_and_connect_is_bounded() -> None:
    connect = _connector({("smtp.example.com", 25): b"220 hi\r\n"})
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=True) as resolves,
        patch("socket.create_connection", connect),
    ):
        suggest_smtp_config("warden.example.com", timeout=1.5)

    resolves.assert_called_once_with("smtp.example.com", 1.5)
    assert [timeout for _, timeout in connect.calls] == [1.5]  # type: ignore[attr-defined]


def test_name_that_does_not_resolve_is_skipped_without_connecting() -> None:
    connect = _connector({})
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=False),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is None
    assert result.tried == ("smtp.example.com",)
    assert result.reason == "No SMTP server answered at smtp.example.com."
    assert connect.calls == []  # type: ignore[attr-defined]


def test_connection_refused_and_timeouts_give_no_suggestion() -> None:
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=True),
        patch("socket.create_connection", side_effect=TimeoutError("timed out")),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is None


def test_a_listener_that_is_not_an_smtp_server_is_not_offered() -> None:
    connect = _connector({("smtp.example.com", 25): b"HTTP/1.1 400 Bad Request\r\n", ("smtp.example.com", 587): b""})
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=True),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is None


def test_resolver_that_cannot_run_still_lets_the_connect_decide() -> None:
    connect = _connector({("smtp.example.com", 25): b"220 hi\r\n"})
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=None),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None


def test_parent_domains_are_tried_in_turn() -> None:
    connect = _connector({("smtp.example.com", 25): b"220 hi\r\n"})
    with (
        patch("app.smtp_suggestion._host_resolves", return_value=True),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("a.b.example.com")

    assert result.tried == ("smtp.b.example.com", "smtp.example.com")
    assert result.suggestion is not None and result.suggestion.mail_domain == "example.com"


def test_no_fqdn_explains_why_there_is_no_suggestion() -> None:
    result = suggest_smtp_config("")

    assert result.suggestion is None
    assert result.tried == ()
    assert "No fqdn is set" in result.reason


# --- GET /settings/smtp/suggestion ------------------------------------------


def _client() -> TestClient:
    client = TestClient(
        create_app(authenticate_user=lambda username, password: True, session_secret="test-session-secret"),
        base_url="https://testserver",
    )
    assert client.post("/auth/login", json={"username": "tester", "password": "x"}).status_code == 200
    return client


def _xdg_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str) -> Path:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    config_file = config_dir / "config.toml"
    config_file.write_text(text)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    return config_file


def test_route_requires_a_session() -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    assert client.get("/settings/smtp/suggestion").status_code == 401


def test_route_host_guard_refused() -> None:
    with patch("app.api.smtp_routes.enforce_host_guard", return_value=False):
        assert _client().get("/settings/smtp/suggestion").status_code == 503


def test_route_offers_smtp_domain_when_nothing_is_saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _xdg_config(tmp_path, monkeypatch, 'fqdn = "warden.example.com"\n')
    connect = _connector({("smtp.example.com", 25): b"220 mail ESMTP\r\n"})
    with (
        patch("app.api.smtp_routes.enforce_host_guard", return_value=True),
        patch("app.smtp_suggestion._host_resolves", return_value=True),
        patch("socket.create_connection", connect),
    ):
        body = _client().get("/settings/smtp/suggestion").json()

    assert body["suggestion"] == {
        "banner": "220 mail ESMTP",
        "from_address": "home-warden@example.com",
        "host": "smtp.example.com",
        "mail_domain": "example.com",
        "port": 25,
    }
    assert body["tried"] == ["smtp.example.com"]


def test_route_says_so_when_nothing_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _xdg_config(tmp_path, monkeypatch, 'fqdn = "warden.example.com"\n')
    with (
        patch("app.api.smtp_routes.enforce_host_guard", return_value=True),
        patch("app.smtp_suggestion._host_resolves", return_value=False),
    ):
        response = _client().get("/settings/smtp/suggestion")

    assert response.status_code == 200
    assert response.json() == {
        "reason": "No SMTP server answered at smtp.example.com.",
        "suggestion": None,
        "tried": ["smtp.example.com"],
    }


def test_route_makes_no_probe_when_settings_are_saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_file = _xdg_config(tmp_path, monkeypatch, 'fqdn = "warden.example.com"\n')
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="a@example.com",
            host="relay.example.com",
            mail_domain="example.com",
            password=None,
            port=25,
            username="",
        ),
        config_file,
    )
    with (
        patch("app.api.smtp_routes.enforce_host_guard", return_value=True),
        patch("app.api.smtp_routes.suggest_smtp_config") as suggest,
    ):
        body = _client().get("/settings/smtp/suggestion").json()

    suggest.assert_not_called()
    assert body["suggestion"] is None
    assert body["reason"] == "SMTP settings are already saved."


def test_get_smtp_settings_reports_whether_it_can_send(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_file = _xdg_config(tmp_path, monkeypatch, "")
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="a@example.com",
            host="relay.example.com",
            mail_domain="example.com",
            password=None,
            port=25,
            username="",
        ),
        config_file,
    )
    with patch("app.api.smtp_routes.enforce_host_guard", return_value=True):
        ready = _client().get("/settings/smtp").json()
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="a@example.com",
            host="relay.example.com",
            mail_domain="example.com",
            password=None,
            port=25,
            username="alerts",
        ),
        config_file,
    )
    with patch("app.api.smtp_routes.enforce_host_guard", return_value=True):
        needs_password = _client().get("/settings/smtp").json()

    assert ready["send_ready"] is True
    assert needs_password["send_ready"] is False
