"""Tests for display-name From headers and provenance lines."""

from __future__ import annotations

from email.utils import parseaddr

import pytest

from app.mail_identity import (
    bare_from_address,
    default_from_display_name,
    default_sendmail_from_address,
    format_from_header,
    has_line_break,
    is_bare_from_address,
    provenance_footer,
    resolve_from_display_name,
    with_provenance,
)


def test_format_from_header_keeps_a_bare_mailbox() -> None:
    header = format_from_header(display_name="Home Warden (testhost)", from_address="alerts@example.com")
    assert header == '"Home Warden (testhost)" <alerts@example.com>'
    display_name, envelope = parseaddr(header)
    assert display_name == "Home Warden (testhost)"
    assert envelope == "alerts@example.com"


def test_format_from_header_keeps_a_unicode_mailbox() -> None:
    header = format_from_header(display_name="Home Warden (testhost)", from_address="josé@example.com")
    _display_name, envelope = parseaddr(header)
    assert envelope == "josé@example.com"
    assert header.endswith("<josé@example.com>")


def test_format_from_header_rejects_a_display_name_with_a_line_break() -> None:
    with pytest.raises(ValueError, match="without line breaks"):
        format_from_header(display_name="House\nWarden", from_address="alerts@example.com")
    with pytest.raises(ValueError, match="without line breaks"):
        format_from_header(display_name="House\x0bWarden", from_address="alerts@example.com")
    assert has_line_break("House\u2028Warden") is True
    assert has_line_break("House Warden") is False


def test_default_display_name_uses_the_short_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.mail_identity.socket.gethostname", lambda: "kitchen.example.com")
    assert default_from_display_name() == "Home Warden (kitchen)"
    assert default_sendmail_from_address() == "home-warden@kitchen.example.com"


def test_resolve_from_display_name_defaults_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.mail_identity.socket.gethostname", lambda: "kitchen.local")
    assert resolve_from_display_name("") == "Home Warden (kitchen)"
    assert resolve_from_display_name("House Warden") == "House Warden"


def test_is_bare_from_address_accepts_a_quoted_pair_and_rejects_display_names() -> None:
    assert is_bare_from_address('"a\\ b"@example.com') is True
    assert is_bare_from_address("alerts@example.com") is True
    assert is_bare_from_address('"ops team"@example.com') is True
    assert is_bare_from_address('"ops<team>"@example.com') is True
    assert is_bare_from_address("Ops <alerts@example.com>") is False
    assert is_bare_from_address("<alerts@example.com>") is False
    assert is_bare_from_address("Home Warden") is False


def test_is_bare_from_address_rejects_text_parseaddr_would_collapse() -> None:
    assert is_bare_from_address("alerts@example.com garbage") is False
    assert is_bare_from_address("alerts @example.com") is False
    assert is_bare_from_address("alerts@ example.com") is False
    assert is_bare_from_address("alerts@example.com,") is False
    assert bare_from_address("alerts@example.com garbage") == "alerts@example.comgarbage"


def test_bare_from_address_rejects_a_value_without_a_mailbox() -> None:
    with pytest.raises(ValueError, match="bare from address"):
        bare_from_address("Home Warden")


def test_provenance_footer_names_service_host_and_trigger() -> None:
    assert (
        provenance_footer(host="kitchen", subsystem="catalog-heal", trigger="needs attention")
        == "Sent by: Home Warden on kitchen · catalog-heal (needs attention)"
    )


def test_with_provenance_appends_the_footer_once() -> None:
    body = with_provenance("disk full", host="kitchen", subsystem="healthcheck", trigger="UNHEALTHY")
    assert body.endswith("Sent by: Home Warden on kitchen · healthcheck (UNHEALTHY)\n")
    again = with_provenance(body, host="kitchen", subsystem="healthcheck", trigger="UNHEALTHY")
    assert again == body


def test_with_provenance_keeps_a_trailing_carriage_return() -> None:
    body = with_provenance("changed\r", host="kitchen", subsystem="declared DNS", trigger="change")
    assert body.startswith("changed\r\n\n")
    assert body.endswith("Sent by: Home Warden on kitchen · declared DNS (change)\n")
