"""Remote probes declared in the served-config repository (#383, phase 4): parsing, each kind, and the alert path."""

from __future__ import annotations

import http.server
import socket
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from app import infra_remote
from app.infra_catalog import InfraCatalog
from app.infra_health import run_infra_health
from app.infra_probes import InfraResult
from app.infra_remote import (
    PROBES_ADDRESS,
    ROLE_REMOTE,
    held_key_prefixes,
    probe_http,
    probe_ping,
    probe_remote,
    probe_tcp,
    probe_udp,
)

HOST = "tron"


def _write(home: Path, text: str) -> None:
    path = home / "hosts" / HOST / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _run(home: Path, **kwargs) -> list[InfraResult]:
    # The `probes.yml` row that says the list was read is checked on its own.
    return [r for r in probe_remote(home_dir=home, timeout=1.0, host=HOST, **kwargs) if not _is_read_row(r)]


def _is_read_row(result: InfraResult) -> bool:
    return result.address == PROBES_ADDRESS and result.status == "ok"


def _by_address(results: list[InfraResult]) -> dict[str, InfraResult]:
    return {r.address: r for r in results}


@pytest.fixture
def listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    yield sock
    sock.close()


@pytest.fixture
def web():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - the http.server API
            if self.path == "/moved":
                self.send_response(302)
                self.send_header("Location", "/ok")
                self.end_headers()
                return
            self.send_response(200 if self.path == "/ok" else 503)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_a_host_without_a_list_declares_nothing(tmp_path: Path) -> None:
    assert _run(tmp_path) == []


def test_an_empty_file_declares_nothing(tmp_path: Path) -> None:
    _write(tmp_path, "")
    assert _run(tmp_path) == []


def test_an_unparseable_file_is_one_failing_row_that_holds_the_state(tmp_path: Path) -> None:
    _write(tmp_path, "probes: [unclosed")
    results = _run(tmp_path)
    assert [(r.address, r.status, r.role) for r in results] == [(PROBES_ADDRESS, "fail", ROLE_REMOTE)]
    assert held_key_prefixes(results) == ("remote:",)


def test_a_file_without_a_probes_list_fails(tmp_path: Path) -> None:
    _write(tmp_path, "probes: {a: 1}\n")
    assert _run(tmp_path)[0].status == "fail"


def test_a_malformed_entry_fails_alone_and_the_others_still_run(tmp_path: Path, listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    _write(
        tmp_path,
        f"""probes:
  - {{id: tcp:up, kind: tcp, host: 127.0.0.1, port: {port}}}
  - {{id: bad:kind, kind: smoke, host: x}}
  - {{id: bad:port, kind: tcp, host: 127.0.0.1, port: 70000}}
  - not a mapping
  - {{id: bad:extra, kind: ping, host: x, color: red}}
  - {{id: bad:option, kind: dns, server: 127.0.0.1, name: -x}}
  - {{id: bad:timeout, kind: ping, host: x, timeout: 600}}
""",
    )
    results = _by_address(_run(tmp_path))
    assert results["tcp:up"].status == "ok"
    assert results["bad:kind"].status == "fail"
    assert "one of dns, http, ping, tcp, udp" in results["bad:kind"].detail
    assert "port" in results["bad:port"].detail
    assert "color" in results["bad:extra"].detail
    assert results["bad:option"].status == "fail"
    assert "timeout" in results["bad:timeout"].detail
    assert "probes.yml entry 4" in results
    assert held_key_prefixes(list(results.values())) == ()


def test_a_duplicate_id_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: x}\n  - {id: a, kind: ping, host: y}\n")
    details = [r.detail for r in _run(tmp_path)]
    assert any("duplicates" in d for d in details)


def test_tcp_accepts_and_refuses(listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    assert probe_tcp(id="t", host="127.0.0.1", port=port, timeout=1).status == "ok"
    listener.close()
    refused = probe_tcp(id="t", host="127.0.0.1", port=port, timeout=1)
    assert refused.status == "fail"
    assert str(port) in refused.detail


def test_tcp_reports_a_name_that_does_not_resolve() -> None:
    result = probe_tcp(id="t", host="nonexistent.invalid", port=22, timeout=1)
    assert result.status == "fail"
    assert "does not resolve" in result.detail


def test_http_checks_the_status_and_follows_redirects(web: str) -> None:
    assert probe_http(id="h", url=f"{web}/ok", expect_status=200, cert_days=None, timeout=2).status == "ok"
    assert probe_http(id="h", url=f"{web}/moved", expect_status=200, cert_days=None, timeout=2).status == "ok"
    bad = probe_http(id="h", url=f"{web}/down", expect_status=200, cert_days=None, timeout=2)
    assert (bad.status, "503" in bad.detail) == ("fail", True)
    assert probe_http(id="h", url=f"{web}/down", expect_status=503, cert_days=None, timeout=2).status == "ok"


def test_http_connection_refused_is_a_failure(listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    listener.close()
    assert (
        probe_http(id="h", url=f"http://127.0.0.1:{port}/", expect_status=200, cert_days=None, timeout=1).status
        == "fail"
    )


class _Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.mark.parametrize(
    ("days_left", "status"),
    [(40.0, "ok"), (13.0, "fail"), ("certificate not verified (SSLCertVerificationError)", "fail")],
)
def test_https_certificate_expiry(days_left: float | str, status: str) -> None:
    with (
        patch("app.infra_remote.urllib.request.urlopen", return_value=_Response()),
        patch("app.infra_remote._certificate_days_left", return_value=days_left),
    ):
        result = probe_http(id="h", url="https://stash.example.test/", expect_status=200, cert_days=14, timeout=1)
    assert result.status == status


def test_https_certificate_check_can_be_turned_off() -> None:
    with (
        patch("app.infra_remote.urllib.request.urlopen", return_value=_Response()),
        patch("app.infra_remote._certificate_days_left", side_effect=AssertionError("must not look")),
    ):
        assert probe_http(id="h", url="https://x.test/", expect_status=200, cert_days=None, timeout=1).status == "ok"


def test_an_http_url_with_credentials_is_refused(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: h, kind: http, url: 'http://user:secret@x.test/'}\n")
    result = _run(tmp_path)[0]
    assert result.status == "fail"
    assert "secret" not in result.detail


def test_dns_answers_and_failures() -> None:
    with patch("app.infra_remote._resolve_via_authoritative_ns", return_value=["142.250.1.1"]) as ask:
        ok = infra_remote.probe_dns(id="d", name="google.com", record_type="A", server="10.0.0.9", tcp=True, timeout=1)
    assert ok.status == "ok"
    assert ask.call_args.kwargs["tcp"] is True
    with patch("app.infra_remote._resolve_via_authoritative_ns", return_value=[]):
        empty = infra_remote.probe_dns(id="d", name="x.test", record_type="A", server="10.0.0.9", tcp=False, timeout=1)
    assert empty.status == "fail"
    with patch("app.infra_remote._resolve_via_authoritative_ns", return_value=None):
        silent = infra_remote.probe_dns(id="d", name="x.test", record_type="A", server="10.0.0.9", tcp=False, timeout=1)
    assert (silent.status, "UDP" in silent.detail) == ("fail", True)


def test_a_readable_list_has_a_row_that_says_so(tmp_path: Path) -> None:
    _write(tmp_path, "probes: []\n")
    assert [(r.address, r.status) for r in probe_remote(home_dir=tmp_path, timeout=1, host=HOST)] == [
        (PROBES_ADDRESS, "ok")
    ]


def test_udp_refused_silent_and_replying() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.settimeout(2)
    thread = threading.Thread(target=lambda: server.sendto(b"pong", server.recvfrom(64)[1]), daemon=True)
    thread.start()
    try:
        replied = probe_udp(id="u", host="127.0.0.1", port=port, payload=b"\x01", expect_reply=True, timeout=2)
    finally:
        thread.join(3)
        server.close()
    assert (replied.status, "4 bytes" in replied.detail) == ("ok", True)
    refused = probe_udp(id="u", host="127.0.0.1", port=port, payload=b"\x01", expect_reply=False, timeout=1)
    assert (refused.status, "refused" in refused.detail) == ("fail", True)


def test_udp_silence_depends_on_expect_reply() -> None:
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    port = silent.getsockname()[1]
    try:
        assert (
            probe_udp(id="u", host="127.0.0.1", port=port, payload=b"x", expect_reply=False, timeout=0.2).status == "ok"
        )
        assert (
            probe_udp(id="u", host="127.0.0.1", port=port, payload=b"x", expect_reply=True, timeout=0.2).status
            == "fail"
        )
    finally:
        silent.close()


def test_udp_payload_must_be_hex(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: u, kind: udp, host: x, port: 1194, payload_hex: zz}\n")
    assert "hexadecimal" in _run(tmp_path)[0].detail


def test_ping_unprivileged_loopback_or_a_clear_refusal() -> None:
    result = probe_ping(id="p", host="127.0.0.1", timeout=1)
    if "ping_group_range" in result.detail:
        pytest.skip("this host does not allow unprivileged ICMP sockets")
    assert result.status == "ok", result.detail


def test_ping_that_gets_no_reply_fails() -> None:
    class Silent:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def settimeout(self, value):
            pass

        def sendto(self, data, address):
            pass

        def recvfrom(self, size):
            raise TimeoutError

    with patch("app.infra_remote.socket.socket", return_value=Silent()):
        result = probe_ping(id="p", host="127.0.0.1", timeout=0.1)
    assert (result.status, "did not answer" in result.detail) == ("fail", True)


def test_ping_that_cannot_open_the_socket_says_why() -> None:
    with patch("app.infra_remote.socket.socket", side_effect=PermissionError):
        result = probe_ping(id="p", host="127.0.0.1", timeout=0.1)
    assert (result.status, "ping_group_range" in result.detail) == ("fail", True)


def test_ping_a_name_that_does_not_resolve_fails() -> None:
    assert "does not resolve" in probe_ping(id="p", host="nonexistent.invalid", timeout=1).detail


def test_a_probe_that_raises_fails_alone(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: x}\n  - {id: b, kind: ping, host: y}\n")
    real = infra_remote.probe_ping

    def flaky(*, id: str, host: str, timeout: float) -> InfraResult:
        if id == "a":
            raise RuntimeError("bug")
        return InfraResult(id, "fine", ROLE_REMOTE, "ok")

    with patch.object(infra_remote, "probe_ping", flaky):
        results = _by_address(_run(tmp_path))
    assert real is not flaky
    assert (results["a"].status, results["b"].status) == ("fail", "ok")


def test_results_keep_the_file_order(tmp_path: Path, listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    lines = "".join(f"  - {{id: t{i}, kind: tcp, host: 127.0.0.1, port: {port}}}\n" for i in range(12))
    _write(tmp_path, "probes:\n" + lines)
    assert [r.address for r in _run(tmp_path)] == [f"t{i}" for i in range(12)]


def test_the_short_host_name_picks_the_file(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: tcp, host: 127.0.0.1, port: 1}\n")
    assert len(probe_remote(home_dir=tmp_path, timeout=1, host="tron.house.hcma")) == 2
    assert probe_remote(home_dir=tmp_path, timeout=1, host="other") == []


class _Mail:
    def __init__(self) -> None:
        self.sent: list[str] = []

    def __call__(self, *, subject: str, **_kwargs) -> bool:
        self.sent.append(subject)
        return True


def _alert_pass(home: Path, state: Path, mail: _Mail, now: float) -> None:
    with (
        patch("app.infra_health.read_infra_catalog", return_value=InfraCatalog((), ())),
        patch("app.infra_health.probe_catalog", return_value=[]),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
        patch("app.infra_health.probe_wardenette", return_value=[]),
        patch("app.infra_health.probe_remote", side_effect=lambda **kw: probe_remote(host=HOST, **kw)),
        patch("app.infra_health._send_alert", mail),
    ):
        run_infra_health(
            home,
            alert=True,
            alert_to="ops@example.test",
            now=now,
            resend_seconds=3600,
            smtp_config=None,
            state_path=state,
            timeout=1.0,
        )


def test_a_failing_probe_is_mailed_once_and_its_recovery_too(tmp_path: Path, listener: socket.socket) -> None:
    home, state, mail = tmp_path / "home", tmp_path / "state.json", _Mail()
    port = listener.getsockname()[1]
    _write(home, f"probes:\n  - {{id: tcp:thing, kind: tcp, host: 127.0.0.1, port: {port}}}\n")
    listener.close()
    _alert_pass(home, state, mail, 1000.0)
    _alert_pass(home, state, mail, 1300.0)
    assert mail.sent == ["home-warden infrastructure: remote tcp:thing is failing"]
    server = socket.socket()
    server.bind(("127.0.0.1", port))
    server.listen(1)
    try:
        _alert_pass(home, state, mail, 1600.0)
    finally:
        server.close()
    assert mail.sent[-1] == "home-warden infrastructure: remote tcp:thing recovered"
    assert len(mail.sent) == 2


def test_an_unreadable_list_does_not_read_as_a_recovery(tmp_path: Path, listener: socket.socket) -> None:
    home, state, mail = tmp_path / "home", tmp_path / "state.json", _Mail()
    port = listener.getsockname()[1]
    listener.close()
    _write(home, f"probes:\n  - {{id: tcp:thing, kind: tcp, host: 127.0.0.1, port: {port}}}\n")
    _alert_pass(home, state, mail, 1000.0)
    _write(home, "probes: [broken")
    _alert_pass(home, state, mail, 1300.0)
    assert mail.sent == [
        "home-warden infrastructure: remote tcp:thing is failing",
        "home-warden infrastructure: remote probes.yml is failing",
    ]
    _write(home, f"probes:\n  - {{id: tcp:thing, kind: tcp, host: 127.0.0.1, port: {port}}}\n")
    _alert_pass(home, state, mail, 1600.0)
    assert mail.sent[-1] == "home-warden infrastructure: remote probes.yml recovered"
    assert "remote tcp:thing recovered" not in " ".join(mail.sent)
