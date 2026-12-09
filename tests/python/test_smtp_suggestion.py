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
from app.smtp_suggestion import PROBE_PORTS, _resolve_addresses, candidate_domains, suggest_smtp_config


def test_a_bare_220_with_no_text_is_a_greeting() -> None:
    connect = _connector({("192.0.2.25", 25): b"220\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None and result.suggestion.banner == "220"


def test_a_deadline_that_passes_mid_search_never_gives_a_socket_a_non_positive_timeout() -> None:
    seen: list[float] = []

    def connect(address: tuple[str, int], timeout: float) -> _FakeSocket:
        seen.append(timeout)
        raise ConnectionRefusedError(address)

    # Plenty left at the loop checks, none left by the time the timeout is computed.
    readings = iter([0.0] * 6 + [20.0] * 50)
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
        patch("time.monotonic", side_effect=lambda: next(readings)),
    ):
        suggest_smtp_config("warden.example.com", timeout=3.0, total_timeout=10.0)

    assert seen and all(value > 0 for value in seen)


def test_a_greeting_split_across_segments_is_read_whole() -> None:
    class Fragmented(_FakeSocket):
        def __init__(self) -> None:
            super().__init__(b"")
            self._parts = [b"22", b"0 mail.example.com ", b"ESMTP\r\n"]

        def recv(self, size: int) -> bytes:
            return self._parts.pop(0) if self._parts else b""

    def connect(address: tuple[str, int], timeout: float) -> _FakeSocket:
        if address == ("192.0.2.25", 25):
            return Fragmented()
        raise ConnectionRefusedError(address)

    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None
    assert result.suggestion.banner == "220 mail.example.com ESMTP"


def test_a_listener_that_is_not_an_smtp_server_is_not_offered() -> None:
    connect = _connector({("192.0.2.25", 25): b"HTTP/1.1 400 Bad Request\r\n", ("192.0.2.25", 587): b""})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is None


def test_a_long_multiline_greeting_is_accepted_when_each_line_fits_rfc_5321() -> None:
    # Two 300-byte continuation lines: more than 512 bytes in all, but each line is within RFC 5321's limit.
    first = b"220-" + b"a" * 296 + b"\r\n"
    second = b"220-" + b"b" * 296 + b"\r\n"
    connect = _connector({("192.0.2.25", 25): first + second + b"220 done\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None and result.suggestion.banner.startswith("220-aaa")


def test_a_multiline_220_greeting_is_accepted() -> None:
    connect = _connector({("192.0.2.25", 25): b"220-mail.example.com ESMTP\r\n220 more\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None and result.suggestion.banner == "220-mail.example.com ESMTP"


@pytest.mark.parametrize(
    "greeting",
    [
        b"2200 not smtp\r\n",
        b"220x\r\n",
        b"2201\r\n",
        b"HTTP/1.1 220 OK\r\n",
        b" 220 mail.example.com ESMTP\r\n",  # a stray prefix is not a greeting
        b"220-mail.example.com ESMTP\r\n",  # a continuation that never gets its final `220 ` line
        b"220-mail.example.com\r\n220 final",  # the final line is not terminated
        b"220 mail.example.com ESMTP",  # no newline at all
        b"220 mail.example.com ESMTP\n",  # a bare LF is not a CRLF line (RFC 5321)
        b"220-mail.example.com\n220 final\r\n",  # a bare LF inside a multi-line greeting
        b"220 ready\n\r\n",  # a trailing LF before the CRLF is not a CRLF line
    ],
)
def test_a_reply_that_is_not_a_220_greeting_is_not_offered(greeting: bytes) -> None:
    connect = _connector({("192.0.2.25", 25): greeting})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        assert suggest_smtp_config("warden.example.com").suggestion is None


def test_a_second_address_is_tried_when_the_first_does_not_answer() -> None:
    connect = _connector({("2001:db8::25", 25): b"220 hi\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25", "2001:db8::25"]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None and result.suggestion.port == 25


def test_a_single_reply_line_over_512_bytes_is_not_a_greeting() -> None:
    connect = _connector({("192.0.2.25", 25): b"220 " + b"x" * 600 + b"\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        assert suggest_smtp_config("warden.example.com").suggestion is None


def test_an_fqdn_with_no_usable_domain_says_so() -> None:
    result = suggest_smtp_config("co.uk")

    assert result.suggestion is None
    assert "'co.uk'" in result.reason and "No fqdn is set" not in result.reason


def test_candidate_domains_for_a_bare_domain_and_for_nothing() -> None:
    assert candidate_domains("example.com") == ["example.com"]
    assert candidate_domains("localhost") == []
    assert candidate_domains("") == []
    assert candidate_domains("   ") == []
    assert candidate_domains("bad host.example.com") == []


def test_candidate_domains_never_offer_a_public_suffix() -> None:
    assert candidate_domains("warden.example.co.uk") == ["example.co.uk"]
    assert candidate_domains("a.b.example.com.au") == ["b.example.com.au", "example.com.au"]
    assert candidate_domains("example.co.uk") == ["example.co.uk"]
    assert candidate_domains("co.uk") == []
    assert candidate_domains("com.au") == []
    assert candidate_domains("me.uk") == []
    # me.uk is on the Public Suffix List; the old label heuristic treated it as a domain and offered smtp.me.uk.
    assert candidate_domains("example.me.uk") == ["example.me.uk"]
    assert candidate_domains("warden.example.me.uk") == ["example.me.uk"]
    # Not a public suffix: a real two-letter-TLD domain whose first label just looks short.
    assert candidate_domains("warden.co.example.io") == ["co.example.io", "example.io"]


def test_candidate_domains_use_the_parent_of_the_fqdn() -> None:
    assert candidate_domains("warden.example.com") == ["example.com"]
    assert candidate_domains("Warden.Example.COM.") == ["example.com"]


def test_candidate_domains_walk_up_to_two_labels() -> None:
    assert candidate_domains("a.b.example.com") == ["b.example.com", "example.com"]
    # Past the cap the nearest parents are kept, and the registrable domain is never dropped.
    assert candidate_domains("a.b.c.d.example.com") == ["b.c.d.example.com", "c.d.example.com", "example.com"]


def test_connection_refused_and_timeouts_give_no_suggestion() -> None:
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", side_effect=TimeoutError("timed out")),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is None


def test_every_lookup_and_connect_is_bounded() -> None:
    connect = _connector({("192.0.2.25", 25): b"220 hi\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]) as resolves,
        patch("socket.create_connection", connect),
    ):
        suggest_smtp_config("warden.example.com", timeout=1.5)

    resolves.assert_called_once_with("smtp.example.com", 1.5)
    assert [timeout for _, timeout in connect.calls] == [1.5]  # type: ignore[attr-defined]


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


def test_implicit_tls_port_is_probed_through_a_tls_wrapper() -> None:
    connect = _connector({("192.0.2.25", 465): b"220 tls\r\n"})
    wrapped = _FakeSocket(b"220 tls greeting\r\n")
    context = MagicMock()
    context.wrap_socket.return_value = wrapped
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
        patch("ssl.create_default_context", return_value=context),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None
    assert (result.suggestion.port, result.suggestion.banner) == (465, "220 tls greeting")
    context.wrap_socket.assert_called_once()


def test_name_that_does_not_resolve_is_skipped_without_connecting() -> None:
    connect = _connector({})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=[]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is None
    assert result.tried == ("smtp.example.com",)
    assert result.reason == "No SMTP server answered at smtp.example.com."
    assert connect.calls == []  # type: ignore[attr-defined]


def test_no_fqdn_explains_why_there_is_no_suggestion() -> None:
    result = suggest_smtp_config("")

    assert result.suggestion is None
    assert result.tried == ()
    assert "No fqdn is set" in result.reason


def test_parent_domains_are_tried_in_turn() -> None:
    connect = _connector({("192.0.2.25", 25): b"220 hi\r\n"})
    with (
        patch(
            "app.smtp_suggestion._resolve_addresses",
            side_effect=lambda host, timeout: ["192.0.2.25"] if host == "smtp.example.com" else [],
        ),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("a.b.example.com")

    assert result.tried == ("smtp.b.example.com", "smtp.example.com")
    assert result.suggestion is not None and result.suggestion.mail_domain == "example.com"


def test_ports_are_tried_in_order_and_the_first_greeting_wins() -> None:
    connect = _connector({("192.0.2.25", 587): b"220 submission\r\n", ("192.0.2.25", 465): b"220 tls\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
    ):
        result = suggest_smtp_config("warden.example.com")

    assert result.suggestion is not None and result.suggestion.port == 587
    assert [address[1] for address, _ in connect.calls] == [25, 587]  # type: ignore[attr-defined]
    assert PROBE_PORTS == (25, 587, 465)


def test_resolve_addresses_dedupes_getent_rows_and_caps_them() -> None:
    rows = "192.0.2.25 STREAM h\n192.0.2.25 DGRAM\n192.0.2.25 RAW\n2001:db8::25 STREAM\n198.51.100.1 STREAM\n"
    with patch("subprocess.run", return_value=_getent(0, rows)) as run:
        assert _resolve_addresses("smtp.example.com", 1.5) == ["192.0.2.25", "2001:db8::25"]

    assert run.call_args.kwargs["timeout"] == 1.5


def test_resolve_addresses_is_empty_on_failure_timeout_or_missing_getent() -> None:
    import subprocess

    with patch("subprocess.run", return_value=_getent(2)):
        assert _resolve_addresses("nope.example.com", 1.0) == []
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("getent", 1.0)):
        assert _resolve_addresses("slow.example.com", 1.0) == []
    with patch("subprocess.run", side_effect=FileNotFoundError("getent")):
        assert _resolve_addresses("smtp.example.com", 1.0) == []


def test_route_host_guard_refused() -> None:
    with patch("app.api.smtp_routes.enforce_host_guard", return_value=False):
        assert _client().get("/settings/smtp/suggestion").status_code == 503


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


def test_route_offers_nothing_when_the_saved_settings_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _xdg_config(tmp_path, monkeypatch, "fqdn = warden.example.com\n")  # unquoted string -- invalid TOML
    with (
        patch("app.api.smtp_routes.enforce_host_guard", return_value=True),
        patch("app.api.smtp_routes.suggest_smtp_config") as suggest,
    ):
        body = _client().get("/settings/smtp/suggestion").json()

    assert body["suggestion"] is None and body["tried"] == []
    assert "could not be read" in body["reason"]
    suggest.assert_not_called()


def test_route_offers_smtp_domain_when_nothing_is_saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _xdg_config(tmp_path, monkeypatch, 'fqdn = "warden.example.com"\n')
    connect = _connector({("192.0.2.25", 25): b"220 mail ESMTP\r\n"})
    with (
        patch("app.api.smtp_routes.enforce_host_guard", return_value=True),
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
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


def test_route_requires_a_session() -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    assert client.get("/settings/smtp/suggestion").status_code == 401


def test_route_says_so_when_nothing_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _xdg_config(tmp_path, monkeypatch, 'fqdn = "warden.example.com"\n')
    with (
        patch("app.api.smtp_routes.enforce_host_guard", return_value=True),
        patch("app.smtp_suggestion._resolve_addresses", return_value=[]),
    ):
        response = _client().get("/settings/smtp/suggestion")

    assert response.status_code == 200
    assert response.json() == {
        "reason": "No SMTP server answered at smtp.example.com.",
        "suggestion": None,
        "tried": ["smtp.example.com"],
    }


def test_suggestion_when_smtp_domain_answers_on_port_25() -> None:
    connect = _connector({("192.0.2.25", 25): b"220 mail.example.com ESMTP ready\r\n"})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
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


def test_the_whole_search_stops_at_the_total_budget() -> None:
    clock = iter([0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 99.0, 99.0, 99.0, 99.0, 99.0, 99.0])
    connect = _connector({})
    with (
        patch("app.smtp_suggestion._resolve_addresses", return_value=["192.0.2.25"]),
        patch("socket.create_connection", connect),
        patch("time.monotonic", side_effect=lambda: next(clock)),
    ):
        result = suggest_smtp_config("a.b.example.com", timeout=3.0, total_timeout=10.0)

    assert result.suggestion is None
    assert result.tried == ("smtp.b.example.com",)
    assert "ran out of time" in result.reason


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
        chunk, self._greeting = self._greeting[:size], self._greeting[size:]
        return chunk

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


def _client() -> TestClient:
    client = TestClient(
        create_app(
            admin_users=lambda: ("tester",),
            authenticate_user=lambda username, password: True,
            session_secret="test-session-secret",
        ),
        base_url="https://testserver",
    )
    assert client.post("/auth/login", json={"username": "tester", "password": "x"}).status_code == 200
    return client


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


def _getent(returncode: int, stdout: str = "") -> MagicMock:
    return MagicMock(returncode=returncode, stdout=stdout)


def _xdg_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str) -> Path:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    config_file = config_dir / "config.toml"
    config_file.write_text(text)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    return config_file
