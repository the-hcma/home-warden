"""An http remote probe answering a digest challenge (#423): a device that checks the hash itself, and what a result
may say."""

from __future__ import annotations

import hashlib
import http.server
import re
import threading
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

from app import infra_remote
from app.infra_remote import probe_http

SECRET = "Circle Of Life"
REALM = "testrealm@host.com"


def _credential(tmp_path: Path, text: str = f"Mufasa:{SECRET}\n") -> str:
    path = tmp_path / "login"
    path.write_text(text)
    path.chmod(0o600)
    return str(path)


class _Device(http.server.BaseHTTPRequestHandler):
    """A device that answers only a correct digest, computed here with its own code, not the probe's."""

    algorithm = "MD5"
    qop = 'qop="auth,auth-int", '
    seen: list[str | None]

    def do_GET(self) -> None:  # noqa: N802 - the http.server API
        header = self.headers.get("Authorization")
        type(self).seen.append(header)
        if header and self._valid(header):
            self.send_response(200)
        else:
            self.send_response(401)
            self.send_header(
                "WWW-Authenticate",
                f'Digest realm="{REALM}", {self.qop}algorithm={self.algorithm}, nonce="abc123nonce", opaque="op"',
            )
        self.end_headers()

    def _valid(self, header: str) -> bool:
        fields = {m[0]: m[1] or m[2] for m in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', header)}
        h = hashlib.sha256 if self.algorithm == "SHA-256" else hashlib.md5

        def digest(text: str) -> str:
            return h(text.encode()).hexdigest()

        ha1 = digest(f"{fields['username']}:{REALM}:{SECRET}")
        ha2 = digest(f"GET:{self.path}")
        expected = digest(f"{ha1}:abc123nonce:{fields['nc']}:{fields['cnonce']}:auth:{ha2}")
        return fields["username"] == "Mufasa" and fields["response"] == expected and fields["uri"] == self.path

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture(params=["MD5", "SHA-256"])
def device(request: pytest.FixtureRequest) -> Iterator[tuple[str, type[_Device]]]:
    handler = type("Handler", (_Device,), {"algorithm": request.param, "seen": []})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", handler
    server.shutdown()
    server.server_close()


def _probe(url: str, login: str) -> infra_remote.InfraResult:
    return probe_http(
        id="http:device",
        url=url + "/user",
        expect_status=200,
        cert_days=None,
        timeout=2.0,
        auth_file=login,
        auth_scheme="digest",
    )


def test_a_probe_answers_the_challenge_and_the_password_never_crosses(
    tmp_path: Path, device: tuple[str, type[_Device]]
) -> None:
    url, handler = device
    result = _probe(url, _credential(tmp_path))
    assert result.status == "ok"
    assert handler.seen[0] is None
    assert handler.seen[1] is not None and handler.seen[1].startswith("Digest ")
    assert all(SECRET not in (header or "") for header in handler.seen)
    assert SECRET not in result.detail


def test_a_wrong_password_is_a_refused_login_and_is_not_echoed(
    tmp_path: Path, device: tuple[str, type[_Device]]
) -> None:
    url, _handler = device
    result = _probe(url, _credential(tmp_path, "Mufasa:not-the-password\n"))
    assert result.status == "fail"
    assert "answered 401; the login was refused" in result.detail
    assert "not-the-password" not in result.detail


def test_a_declared_digest_probe_runs_through_probe_remote(tmp_path: Path, device: tuple[str, type[_Device]]) -> None:
    url, _handler = device
    login = _credential(tmp_path)
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    entry = f'{{id: http:phone, kind: http, url: "{url}/user", cert_days: null, auth: {{digest_file: {login}}}}}'
    path.write_text(f"probes:\n  - {entry}\n")
    results = infra_remote.probe_remote(home_dir=tmp_path, timeout=2.0, host="probe-host")
    assert [(r.address, r.status) for r in results] == [("probes.yml", "ok"), ("http:phone", "ok")]


@pytest.mark.parametrize(
    "auth",
    ["{basic_file: /a/b, digest_file: /a/c}", "{digest_file: relative}", "{digest_file: /a/../b}", "{digest: /a/b}"],
)
def test_the_offline_validator_rejects_both_schemes_at_once_or_a_bad_digest_path(tmp_path: Path, auth: str) -> None:
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    path.write_text(f'probes:\n  - {{id: http:phone, kind: http, url: "https://phone.example.com", auth: {auth}}}\n')
    assert infra_remote.check_probes(tmp_path)[0].status == "fail"


def test_the_offline_validator_accepts_digest_file(tmp_path: Path) -> None:
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    path.write_text(
        'probes:\n  - {id: http:phone, kind: http, url: "http://192.168.1.9/user", auth: {digest_file: /etc/p}}\n'
    )
    assert infra_remote.check_probes(tmp_path)[0].status == "ok"


def test_a_digest_probe_opens_no_connection_to_a_host_that_is_not_private(tmp_path: Path) -> None:
    public = [(2, 1, 6, "", ("8.8.8.8", 80))]
    with (
        patch("app.infra_remote_auth.socket.getaddrinfo", return_value=public),
        patch("app.infra_remote.PrivateConnection", side_effect=AssertionError("a connection was opened")),
    ):
        result = probe_http(
            id="http:device",
            url="http://device.example.com/user",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
            auth_scheme="digest",
        )
    assert result.status == "fail"
    assert "not a private address" in result.detail


def test_a_403_before_any_login_was_asked_for_does_not_blame_the_login(tmp_path: Path) -> None:
    class Forbidden(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the http.server API
            self.send_response(403)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Forbidden)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = _probe(f"http://127.0.0.1:{server.server_port}", _credential(tmp_path))
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "fail"
    assert "answered 403 before asking for a login, so none was sent" in result.detail
    assert "refused" not in result.detail


def test_a_401_without_a_digest_challenge_says_so(tmp_path: Path) -> None:
    class Plain(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the http.server API
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="x"')
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Plain)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = _probe(f"http://127.0.0.1:{server.server_port}", _credential(tmp_path))
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "fail"
    assert "answered 401 without a digest challenge" in result.detail


def test_a_page_that_answers_without_asking_for_a_login_does_not_prove_the_login(tmp_path: Path) -> None:
    class Open(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the http.server API
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Open)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = _probe(f"http://127.0.0.1:{server.server_port}", _credential(tmp_path))
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "fail"
    assert "answered 200 without asking for a login, so the login was not checked" in result.detail


def test_a_login_answered_on_an_earlier_hop_counts_for_a_later_page_that_does_not_ask(tmp_path: Path) -> None:
    class Hops(_Device):
        seen: list[str | None] = []

        def do_GET(self) -> None:  # noqa: N802 - the http.server API
            if self.path == "/home":
                self.send_response(200)
                self.end_headers()
            elif self.headers.get("Authorization") and self._valid(self.headers["Authorization"]):
                self.send_response(302)
                self.send_header("Location", "/home")
                self.end_headers()
            else:
                self.send_response(401)
                self.send_header("WWW-Authenticate", f'Digest realm="{REALM}", qop="auth", nonce="abc123nonce"')
                self.end_headers()

    server = http.server.HTTPServer(("127.0.0.1", 0), Hops)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = _probe(f"http://127.0.0.1:{server.server_port}", _credential(tmp_path))
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "ok"


def test_an_unexpected_status_without_a_challenge_is_reported_as_a_status_mismatch(tmp_path: Path) -> None:
    class Broken(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the http.server API
            self.send_response(500)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Broken)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = _probe(f"http://127.0.0.1:{server.server_port}", _credential(tmp_path))
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "fail"
    assert "answered 500, expected 200" in result.detail
