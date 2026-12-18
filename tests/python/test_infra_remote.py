"""Remote probes declared in the served-config repository (#383, phase 4): parsing, each kind, and the alert path."""

from __future__ import annotations

import http.client
import http.server
import socket
import ssl
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from app import infra_remote
from app.catalog_checks import DIG_UNAVAILABLE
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

HOST = "probe-host"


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


@pytest.fixture(autouse=True)
def _threads_settled():
    """A probe thread that outlives a test (a budget test) lowers the live count when it ends: wait for that, so a
    test never sees another test's thread in the counter."""
    yield
    deadline = time.monotonic() + 5
    while infra_remote._LIVE and time.monotonic() < deadline:
        time.sleep(0.01)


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


def test_an_empty_file_declares_no_probes_and_says_it_was_read(tmp_path: Path) -> None:
    _write(tmp_path, "")
    assert [(r.address, r.status) for r in probe_remote(home_dir=tmp_path, timeout=1, host=HOST)] == [
        (PROBES_ADDRESS, "ok")
    ]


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
    with patch.object(
        infra_remote, "probe_ping", lambda *, id, host, timeout: InfraResult(id, "fine", ROLE_REMOTE, "ok")
    ):
        results = _run(tmp_path)
    assert any("duplicates" in r.detail for r in results)
    assert [r.address for r in results].count("a") == 1  # the duplicate has a row of its own, not the first one's key


def test_tcp_accepts_and_refuses(listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    assert probe_tcp(id="t", host="127.0.0.1", port=port, timeout=1).status == "ok"
    listener.close()
    refused = probe_tcp(id="t", host="127.0.0.1", port=port, timeout=1)
    assert refused.status == "fail"
    assert str(port) in refused.detail


def test_tcp_reports_a_name_that_does_not_resolve() -> None:
    with patch("socket.getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")):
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


def _cert(days: float, now: float = 1_800_000_000.0) -> dict:
    return {"notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(now + days * 86400))}


@pytest.mark.parametrize(("days_left", "status"), [(40.0, "ok"), (13.0, "fail")])
def test_https_certificate_expiry(days_left: float, status: str) -> None:
    fetched = (200, "https://stash.example.test/", _cert(days_left))
    with patch("app.infra_remote._fetch", return_value=fetched):
        result = probe_http(
            id="h", url="https://stash.example.test/", expect_status=200, cert_days=14, timeout=1, now=1_800_000_000.0
        )
    assert result.status == status


def test_https_without_a_verified_certificate_fails() -> None:
    with patch("app.infra_remote._fetch", return_value=(200, "https://stash.example.test/", None)):
        result = probe_http(id="h", url="https://stash.example.test/", expect_status=200, cert_days=14, timeout=1)
    assert (result.status, "no verified certificate" in result.detail) == ("fail", True)


def test_a_fetch_that_cannot_verify_the_certificate_fails() -> None:
    with patch("app.infra_remote._fetch", side_effect=infra_remote._FetchError("SSLCertVerificationError: expired")):
        result = probe_http(id="h", url="https://stash.example.test/", expect_status=200, cert_days=14, timeout=1)
    assert (result.status, "SSLCertVerificationError" in result.detail) == ("fail", True)


def test_https_certificate_check_can_be_turned_off() -> None:
    with patch("app.infra_remote._fetch", return_value=(200, "https://x.test/", None)):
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
    with patch("socket.getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")):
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
    assert len(probe_remote(home_dir=tmp_path, timeout=1, host="probe-host.example.test")) == 2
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


def test_a_default_timeout_above_the_entry_limit_does_not_fail_entries(tmp_path: Path, listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    _write(tmp_path, f"probes:\n  - {{id: t, kind: tcp, host: 127.0.0.1, port: {port}}}\n")
    assert _by_address(probe_remote(home_dir=tmp_path, timeout=120.0, host=HOST))["t"].status == "ok"


def test_a_payload_that_yaml_reads_as_a_number_is_refused(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: u, kind: udp, host: x.example.test, port: 1194, payload_hex: 0100}\n")
    assert "quoted string" in _run(tmp_path)[0].detail


def test_an_entry_that_makes_the_parser_raise_fails_alone(tmp_path: Path, listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    _write(
        tmp_path,
        "probes:\n  - {id: h, kind: http, url: 'http://[::1'}\n"
        f"  - {{id: t, kind: tcp, host: 127.0.0.1, port: {port}}}\n",
    )
    results = _by_address(_run(tmp_path))
    assert (results["h"].status, results["t"].status) == ("fail", "ok")


def test_a_value_yaml_rejects_is_an_unreadable_file_not_a_crash(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: x.example.test, when: 2001-13-45}\n")
    results = _run(tmp_path)
    assert [(r.address, r.status) for r in results] == [(PROBES_ADDRESS, "fail")]
    assert held_key_prefixes(results) == ("remote:",)


def test_a_missing_dig_is_said_so() -> None:
    with patch("app.infra_remote._resolve_via_authoritative_ns", return_value=DIG_UNAVAILABLE):
        result = infra_remote.probe_dns(
            id="d", name="x.test", record_type="A", server="192.0.2.9", tcp=False, timeout=1
        )
    assert (result.status, "dig is not available" in result.detail) == ("fail", True)


def test_https_certificate_is_read_from_where_the_redirects_ended() -> None:
    fetched = (200, "https://other.example.test:8443/", _cert(90))
    with patch("app.infra_remote._fetch", return_value=fetched):
        result = probe_http(
            id="h", url="http://first.example.test/", expect_status=200, cert_days=14, timeout=1, now=1_800_000_000.0
        )
    assert result.status == "ok"


def test_a_pass_budget_turns_a_slow_probe_into_a_failure(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "probes:\n  - {id: slow, kind: ping, host: a.example.test}\n  - {id: fast, kind: ping, host: b.example.test}\n",
    )
    release = threading.Event()

    def probe(*, id: str, host: str, timeout: float) -> InfraResult:
        if id == "slow":
            release.wait(5)
        return InfraResult(id, "fine", ROLE_REMOTE, "ok")

    try:
        with patch.object(infra_remote, "probe_ping", probe):
            results = _by_address(probe_remote(home_dir=tmp_path, timeout=1, host=HOST, budget=0.2))
    finally:
        release.set()
    assert (results["slow"].status, "budget" in results["slow"].detail, results["fast"].status) == ("fail", True, "ok")


def test_ping_gives_up_at_its_deadline_while_unrelated_packets_keep_arriving() -> None:
    class Noisy:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def settimeout(self, value):
            pass

        def sendto(self, data, address):
            pass

        def recvfrom(self, size):
            return b"\x08\x00\x00\x00\x00\x00\x00\x00", ("203.0.113.9", 0)

    with patch("app.infra_remote.socket.socket", return_value=Noisy()):
        result = probe_ping(id="p", host="127.0.0.1", timeout=0.2)
    assert (result.status, "did not answer" in result.detail) == ("fail", True)


def test_the_offline_check_skips_without_a_list_and_passes_a_good_one(tmp_path: Path) -> None:
    assert [r.status for r in infra_remote.check_probes(tmp_path)] == ["skip"]
    _write(
        tmp_path,
        "probes:\n  - {id: a, kind: ping, host: a.example.test}\n"
        "  - {id: b, kind: tcp, host: b.example.test, port: 22}\n",
    )
    [result] = infra_remote.check_probes(tmp_path)
    assert (result.check, result.status) == (infra_remote.CHECK_PROBES, "ok")


def test_the_offline_check_names_every_problem(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "probes:\n  - {id: a, kind: ping, host: a.example.test}\n  - {id: a, kind: ping, host: b.example.test}\n"
        "  - {id: c, kind: tcp, host: c.example.test}\n  - {id: d, kind: smoke}\n",
    )
    [result] = infra_remote.check_probes(tmp_path)
    assert result.status == "fail"
    for fragment in ("duplicates", "port", "one of dns"):
        assert fragment in result.detail


def test_the_offline_check_fails_a_list_that_does_not_parse(tmp_path: Path) -> None:
    _write(tmp_path, "probes: [broken")
    assert infra_remote.check_probes(tmp_path)[0].status == "fail"


def test_the_offline_check_accepts_what_the_host_accepts_and_refuses_what_it_refuses(tmp_path: Path) -> None:
    for text in ("", "# only a comment\n", "{}\n"):
        _write(tmp_path, text)
        assert infra_remote.check_probes(tmp_path)[0].status == "ok", text
        assert [r.status for r in probe_remote(home_dir=tmp_path, timeout=1, host=HOST)] == ["ok"]
    too_many = "probes:\n" + "".join(f"  - {{id: p{i}, kind: ping, host: h.example.test}}\n" for i in range(501))
    _write(tmp_path, too_many)
    assert infra_remote.check_probes(tmp_path)[0].status == "fail"
    assert [r.status for r in probe_remote(home_dir=tmp_path, timeout=1, host=HOST)] == ["fail"]


def test_a_probe_that_finishes_after_the_budget_is_still_a_failure(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: late, kind: ping, host: a.example.test}\n")
    started, release = threading.Event(), threading.Event()

    def probe(*, id: str, host: str, timeout: float) -> InfraResult:
        started.set()
        release.wait(5)
        return InfraResult(id, "fine", ROLE_REMOTE, "ok")

    try:
        with patch.object(infra_remote, "probe_ping", probe):
            results = probe_remote(home_dir=tmp_path, timeout=1, host=HOST, budget=0.2)
    finally:
        release.set()
    assert started.is_set()
    assert [(r.address, r.status) for r in results] == [(PROBES_ADDRESS, "ok"), ("late", "fail")]


def test_probes_are_not_started_when_too_many_earlier_ones_are_stuck(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test}\n")
    with patch.object(infra_remote, "_LIVE", infra_remote.MAX_LIVE_THREADS):
        results = _by_address(probe_remote(home_dir=tmp_path, timeout=1, host=HOST, budget=1))
    assert results["a"].status == "skip"
    assert "stuck" in results["a"].detail


def test_the_threads_are_released_after_a_pass(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test}\n")
    before = infra_remote._LIVE
    with patch.object(
        infra_remote, "probe_ping", lambda *, id, host, timeout: InfraResult(id, "ok", ROLE_REMOTE, "ok")
    ):
        _run(tmp_path)
    assert infra_remote._LIVE == before


def test_fixing_a_broken_list_by_emptying_it_is_a_recovery(tmp_path: Path) -> None:
    home, state, mail = tmp_path / "home", tmp_path / "state.json", _Mail()
    _write(home, "probes: [broken")
    _alert_pass(home, state, mail, 1000.0)
    _write(home, "")
    _alert_pass(home, state, mail, 1300.0)
    assert mail.sent == [
        "home-warden infrastructure: remote probes.yml is failing",
        "home-warden infrastructure: remote probes.yml recovered",
    ]


def test_an_http_url_that_redirects_to_https_is_checked_for_its_certificate_by_default(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: h, kind: http, url: 'http://a.example.test/'}\n")
    fetched = (200, "https://a.example.test/", _cert(1, time.time()))
    with patch("app.infra_remote._fetch", return_value=fetched):
        results = _by_address(_run(tmp_path))
    assert results["h"].status == "fail"


def test_a_url_with_a_query_is_refused_and_reports_never_show_one(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: h, kind: http, url: 'https://a.example.test/x?token=SECRET'}\n")
    results = _run(tmp_path)
    assert results[0].status == "fail"
    assert "SECRET" not in results[0].detail
    assert infra_remote.check_probes(tmp_path)[0].status == "fail"
    assert "token" not in infra_remote._shown("https://u:p@a.example.test:8443/x?token=SECRET#f")
    assert infra_remote._shown("https://u:p@a.example.test:8443/x?token=SECRET#f") == "https://a.example.test:8443/x"


def test_redirects_are_followed_to_a_limit_and_a_stop_status_is_not_followed(web: str) -> None:
    assert probe_http(id="h", url=f"{web}/moved", expect_status=302, cert_days=None, timeout=2).status == "ok"
    with patch.object(infra_remote, "MAX_REDIRECTS", 0):
        result = probe_http(id="h", url=f"{web}/moved", expect_status=200, cert_days=None, timeout=2)
    assert (result.status, "redirects" in result.detail) == ("fail", True)


def test_the_remote_pass_is_skipped_when_the_run_has_no_time_left(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test}\n  - {id: bad, kind: smoke}\n")
    results = _by_address(probe_remote(home_dir=tmp_path, timeout=1, host=HOST, budget=0))
    # the list row fails (the check must not read as healthy), the probes stay skips and keep their state
    assert (results["a"].status, results["bad"].status, results[PROBES_ADDRESS].status) == ("skip", "fail", "fail")


@pytest.mark.parametrize(
    "url", ["https://a.example.test:70000/", "https://a.example.test:oops/", "https://a.example.test:0/"]
)
def test_a_url_with_a_bad_port_is_malformed(tmp_path: Path, url: str) -> None:
    _write(tmp_path, f"probes:\n  - {{id: h, kind: http, url: '{url}'}}\n")
    assert "port" in _run(tmp_path)[0].detail
    assert infra_remote.check_probes(tmp_path)[0].status == "fail"


def test_a_host_out_of_threads_skips_the_probes_and_gives_the_count_back(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test}\n")
    before = infra_remote._LIVE
    with patch("app.infra_remote.threading.Thread.start", side_effect=RuntimeError("can't start new thread")):
        results = _by_address(probe_remote(home_dir=tmp_path, timeout=1, host=HOST, budget=1))
    assert results["a"].status == "skip"
    assert infra_remote._LIVE == before


def test_the_certificate_is_read_before_a_connection_close_response_drops_the_socket() -> None:
    class Socket(ssl.SSLSocket):
        def __init__(self) -> None:
            pass

        def getpeercert(self, binary_form: bool = False) -> dict:  # type: ignore[override]
            return _cert(90, time.time())

    class Response:
        status = 200

        def getheader(self, name: str) -> None:
            return None

    class Connection:
        def __init__(self, *args, **kwargs) -> None:
            self.sock: Socket | None = None

        def request(self, *args, **kwargs) -> None:
            self.sock = Socket()

        def getresponse(self) -> Response:
            self.sock = None  # `Connection: close`: http.client lets go of the socket here
            return Response()

        def close(self) -> None:
            pass

    with patch("app.infra_remote.http.client.HTTPSConnection", Connection):
        result = probe_http(id="h", url="https://a.example.test/", expect_status=200, cert_days=14, timeout=1)
    assert (result.status, "certificate valid" in result.detail) == ("ok", True)


def test_a_redirect_target_is_never_quoted_in_a_failure(web: str) -> None:
    class Connection:
        def __init__(self, *args, **kwargs) -> None:
            self.sock = None

        def request(self, *args, **kwargs) -> None:
            raise http.client.InvalidURL(
                "URL can't contain control characters. '/x?token=SECRET y' (found at least ' ')"
            )

        def close(self) -> None:
            pass

    with patch("app.infra_remote.http.client.HTTPConnection", Connection):
        result = probe_http(id="h", url=f"{web}/ok", expect_status=200, cert_days=None, timeout=1)
    assert result.status == "fail"
    assert "SECRET" not in result.detail
    assert "InvalidURL" in result.detail


def test_a_duplicate_key_in_the_list_is_refused_by_the_runtime_and_the_offline_check(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test}\nprobes: []\n")
    results = _run(tmp_path)
    assert [(r.address, r.status) for r in results] == [(PROBES_ADDRESS, "fail")]
    assert infra_remote.check_probes(tmp_path)[0].status == "fail"
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test, host: b.example.test}\n")
    assert _run(tmp_path)[0].status == "fail"


def test_probes_that_never_started_are_skipped_and_keep_their_state(tmp_path: Path) -> None:
    ids = [f"p{i}" for i in range(10)]
    _write(tmp_path, "probes:\n" + "".join(f"  - {{id: {i}, kind: ping, host: a.example.test}}\n" for i in ids))
    release = threading.Event()

    def probe(*, id: str, host: str, timeout: float) -> InfraResult:
        release.wait(5)
        return InfraResult(id, "fine", ROLE_REMOTE, "ok")

    try:
        with patch.object(infra_remote, "probe_ping", probe):
            results = _run(tmp_path, budget=0.3)
    finally:
        release.set()
    statuses = [r.status for r in results]
    assert statuses.count("fail") == infra_remote.WORKERS  # started, still running at the deadline
    assert statuses.count("skip") == len(ids) - infra_remote.WORKERS  # never started: nobody observed them
    assert all("not probed" in r.detail for r in results if r.status == "skip")


def test_a_redirect_to_another_host_is_not_followed() -> None:
    class Connection:
        def __init__(self, host, *args, **kwargs) -> None:
            self.sock = None

        def request(self, *args, **kwargs) -> None:
            pass

        def getresponse(self) -> object:
            class Response:
                status = 302

                def getheader(self, name: str) -> str:
                    return "http://other.example.test/x"

            return Response()

        def close(self) -> None:
            pass

    with patch("app.infra_remote.http.client.HTTPConnection", Connection):
        result = probe_http(id="h", url="http://a.example.test/", expect_status=200, cert_days=None, timeout=1)
    assert (result.status, "another host" in result.detail) == ("fail", True)


def test_a_merge_key_in_the_list_still_works_and_an_explicit_override_wins(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "probes:\n  - &base {id: a, kind: tcp, host: 127.0.0.1, port: 1}\n  - {<<: *base, id: b}\n",
    )
    assert infra_remote.check_probes(tmp_path)[0].status != "fail"
    assert sorted(r.address for r in _run(tmp_path)) == ["a", "b"]


def test_a_redirect_may_upgrade_to_https_but_not_change_to_another_service() -> None:
    parts = infra_remote.urllib.parse.urlsplit
    same = infra_remote._same_service
    assert same(parts("http://h/"), parts("https://h/"))
    assert same(parts("https://h/"), parts("https://h:443/x"))
    assert not same(parts("https://h/"), parts("https://h:8080/"))
    assert not same(parts("http://h/"), parts("http://h:443/"))
    assert not same(parts("https://h/"), parts("http://h/"))
    assert not same(parts("https://h:8443/"), parts("http://h:8443/"))
    assert infra_remote._effective_port(parts("https://[::1]/")) == 443


def test_when_no_probe_could_start_the_list_row_fails_and_the_probes_stay_skips(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test}\n")
    with patch.object(infra_remote, "_LIVE", infra_remote.MAX_LIVE_THREADS):
        results = probe_remote(home_dir=tmp_path, timeout=1, host=HOST, budget=1)
    assert [(r.address, r.status) for r in results] == [(PROBES_ADDRESS, "fail"), ("a", "skip")]


def test_a_worker_does_not_start_a_probe_after_the_deadline(tmp_path: Path) -> None:
    _write(tmp_path, "probes:\n  - {id: a, kind: ping, host: a.example.test}\n")
    ran: list[str] = []

    def probe(*, id: str, host: str, timeout: float) -> InfraResult:
        ran.append(id)
        return InfraResult(id, "fine", ROLE_REMOTE, "ok")

    with patch.object(infra_remote, "probe_ping", probe):
        results = probe_remote(home_dir=tmp_path, timeout=1, host=HOST, budget=1e-9)
    assert ran == [] and [r.status for r in results][1:] == ["skip"]


def test_a_duplicate_key_inside_a_merge_source_is_refused(tmp_path: Path) -> None:
    _write(tmp_path, "<<: {probes: [{id: a, kind: ping, host: a.example.test}], probes: []}\n")
    assert [(r.address, r.status) for r in _run(tmp_path)] == [(PROBES_ADDRESS, "fail")]
    _write(tmp_path, "<<: [{probes: []}, {x: 1, x: 2}]\n")
    assert _run(tmp_path)[0].status == "fail"
    _write(tmp_path, "<<: {probes: []}\nprobes: [{id: a, kind: ping, host: a.example.test}]\n")
    assert [r.address for r in _run(tmp_path)] == ["a"]  # an explicit key overriding a merge is not a duplicate


def test_a_chain_of_merges_is_valid(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "probes:\n  - &base {id: a, kind: tcp, host: 127.0.0.1, port: 22}\n  - &copy {<<: *base, id: b}\n"
        "  - {<<: *copy, id: c}\n",
    )
    assert infra_remote.check_probes(tmp_path)[0].status != "fail"
    assert sorted(r.address for r in _run(tmp_path)) == ["a", "b", "c"]
