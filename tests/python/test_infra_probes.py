"""app.infra_probes: one read-only probe per service address (#276)."""

from __future__ import annotations

import struct
from pathlib import Path
from unittest.mock import patch

import pytest

from app.infra_catalog import ROLE_DNS_AUTH, ROLE_NTP, InfraCatalog, InfraService, read_infra_catalog
from app.infra_probes import probe_catalog, probe_dns, probe_ntp, probe_smtp
from tests.python.infra_fixtures import make_home

_NTP_EPOCH_OFFSET = 2208988800


class _FakeSocket:
    """A UDP socket that answers one canned reply."""

    def __init__(self, reply: bytes | Exception) -> None:
        self.reply = reply

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None

    def connect(self, address) -> None:
        self.peer = address

    def recv(self, size: int) -> bytes:
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply

    def send(self, data: bytes) -> None:
        return None

    def settimeout(self, value: float) -> None:
        assert value > 0


def _ntp_reply(*, leap: int = 0, stratum: int = 2, server_time: float = 1_000_000.0) -> bytes:
    seconds = int(server_time) + _NTP_EPOCH_OFFSET
    fraction = int((server_time - int(server_time)) * 2**32)
    packet = bytearray(48)
    packet[0] = (leap << 6) | (4 << 3) | 4
    packet[1] = stratum
    packet[40:48] = struct.pack("!II", seconds, fraction)
    return bytes(packet)


def _probe_ntp(reply: bytes | Exception, *, clock_now: float = 1_000_000.0):
    with patch("app.infra_probes.socket.socket", return_value=_FakeSocket(reply)):
        return probe_ntp("192.0.2.10", 1.0, clock=lambda: clock_now)


def test_dns_ok_when_the_server_answers_the_name() -> None:
    with patch("app.infra_probes._resolve_via_authoritative_ns", return_value=["192.0.2.10"]) as dig:
        result = probe_dns("192.0.2.10", "dns1.lan.example.test", ROLE_DNS_AUTH, 2.0)
    assert result.status == "ok" and "192.0.2.10" in result.detail
    assert dig.call_args.args == ("dns1.lan.example.test", "A", "192.0.2.10", 2.0)
    assert dig.call_args.kwargs == {"tries": 1}


def test_dns_fails_when_nothing_answers() -> None:
    with patch("app.infra_probes._resolve_via_authoritative_ns", return_value=None):
        result = probe_dns("192.0.2.10", "dns1.lan.example.test", ROLE_DNS_AUTH, 2.0)
    assert result.status == "fail" and "no answer" in result.detail


def test_dns_fails_when_the_answer_is_empty() -> None:
    with patch("app.infra_probes._resolve_via_authoritative_ns", return_value=[]):
        result = probe_dns("192.0.2.10", "dns1.lan.example.test", ROLE_DNS_AUTH, 2.0)
    assert result.status == "fail" and "no A record" in result.detail


def test_ntp_asks_only_the_declared_address_on_a_connected_socket() -> None:
    fake = _FakeSocket(_ntp_reply())
    with patch("app.infra_probes.socket.socket", return_value=fake):
        probe_ntp("192.0.2.10", 1.0, clock=lambda: 1_000_000.0)
    assert fake.peer == ("192.0.2.10", 123)


def test_ntp_ok_reports_stratum_and_offset() -> None:
    result = _probe_ntp(_ntp_reply(server_time=1_000_000.25))
    assert result.status == "ok"
    assert "stratum 2" in result.detail and "+0.250s" in result.detail


def test_ntp_fails_past_the_offset_limit() -> None:
    result = _probe_ntp(_ntp_reply(server_time=1_000_005.0))
    assert result.status == "fail" and "more than" in result.detail


def test_ntp_fails_when_the_server_is_not_synchronised() -> None:
    assert _probe_ntp(_ntp_reply(leap=3)).status == "fail"
    assert _probe_ntp(_ntp_reply(stratum=0)).status == "fail"
    assert _probe_ntp(_ntp_reply(stratum=16)).status == "fail"


def test_ntp_fails_on_a_short_answer_and_on_a_timeout() -> None:
    assert "too short" in _probe_ntp(b"\x24" * 10).detail
    timed_out = _probe_ntp(TimeoutError())
    assert timed_out.status == "fail" and "TimeoutError" in timed_out.detail


def test_smtp_ok_with_the_greeting() -> None:
    with patch("app.infra_probes._probe_address", return_value="220 mail.example.test ESMTP") as probe:
        result = probe_smtp("192.0.2.10", 2.0)
    assert result.status == "ok" and result.detail == "220 mail.example.test ESMTP"
    assert probe.call_args.args == ("192.0.2.10", "192.0.2.10", 25, 2.0)


def test_smtp_fails_without_a_greeting() -> None:
    with patch("app.infra_probes._probe_address", return_value=None):
        assert probe_smtp("192.0.2.10", 2.0).status == "fail"


def test_catalog_probe_covers_every_address_and_skips_dhcp(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path))
    with (
        patch("app.infra_probes._resolve_via_authoritative_ns", return_value=["192.0.2.10"]) as dig,
        patch("app.infra_probes._probe_address", return_value="220 ok"),
        patch("app.infra_probes.probe_ntp", wraps=lambda address, timeout: _probe_ntp(_ntp_reply())),
    ):
        results = probe_catalog(catalog, timeout=1.0)
    by_role: dict[str, list[str]] = {}
    for result in results:
        by_role.setdefault(result.role, []).append(result.status)
    assert by_role["dhcp4"] == ["skip"] and by_role["dhcp6"] == ["skip"]
    assert by_role["dns-auth"] == ["ok", "ok"]
    assert by_role["dns-recursor"] == ["ok", "ok"]
    assert by_role["ntp"] == ["ok", "ok"]
    assert by_role["smtp-relay"] == ["ok", "ok"]
    assert all(call.args[0] == "dns1.lan.example.test" for call in dig.call_args_list)


def test_a_declared_service_with_no_address_fails() -> None:
    catalog = InfraCatalog(problems=(), services=(InfraService(addresses=(), hosts=(), names=(), role=ROLE_NTP),))
    [result] = probe_catalog(catalog, timeout=1.0)
    assert result.status == "fail"


def test_dns_with_no_declared_name_fails() -> None:
    catalog = InfraCatalog(
        problems=(), services=(InfraService(addresses=("192.0.2.10",), hosts=(), names=(), role="dns-recursor"),)
    )
    [result] = probe_catalog(catalog, timeout=1.0)
    assert result.status == "fail" and "no nameserver name" in result.detail


def test_a_non_positive_timeout_is_rejected() -> None:
    with pytest.raises(ValueError):
        probe_catalog(InfraCatalog(problems=(), services=()), timeout=0)
