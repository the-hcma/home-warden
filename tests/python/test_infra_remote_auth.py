"""An http remote probe with a login kept on the probing host (#423): the file's checks, where the login may go,
what a result may say, and the offline validator."""

from __future__ import annotations

import base64
import http.server
import os
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

from app import infra_remote
from app.infra_probes import InfraResult
from app.infra_remote import probe_http

SECRET = "hunter2-not-for-logs"
GOOD = "Basic " + base64.b64encode(f"admin:{SECRET}".encode()).decode()


class _Device:
    """A device that wants a login: 200 with it, 401 without, plus a redirect to a second server."""

    def __init__(self, other_port: int | None = None) -> None:
        self.seen: list[str | None] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - the http.server API
                outer.seen.append(self.headers.get("Authorization"))
                if self.path == "/away" and other_port is not None:
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{other_port}/ok")
                    self.end_headers()
                    return
                self.send_response(200 if self.headers.get("Authorization") == GOOD else 401)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def port(self) -> int:
        return self.server.server_port

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def device() -> Iterator[_Device]:
    made = _Device()
    yield made
    made.close()


def _credential(tmp_path: Path, text: str = f"admin:{SECRET}\n", mode: int = 0o600) -> str:
    path = tmp_path / "login"
    path.write_text(text)
    path.chmod(mode)
    return str(path)


def _probe(url: str, auth_file: str, **kwargs) -> InfraResult:
    return probe_http(
        id="http:device", url=url + "/ok", expect_status=200, cert_days=None, timeout=2.0, auth_file=auth_file, **kwargs
    )


def _check(tmp_path: Path, entry: str) -> list:
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    path.write_text(f"probes:\n  - {entry}\n")
    return infra_remote.check_probes(tmp_path)


def test_a_probe_with_a_login_passes_when_the_device_accepts_it(tmp_path: Path, device: _Device) -> None:
    result = _probe(device.url, _credential(tmp_path))
    assert result.status == "ok"
    assert device.seen == [GOOD]
    assert SECRET not in result.detail


def test_a_refused_login_fails_and_says_so_without_echoing_it(tmp_path: Path, device: _Device) -> None:
    result = _probe(device.url, _credential(tmp_path, "admin:wrong-password\n"))
    assert result.status == "fail"
    assert "answered 401; the login was refused" in result.detail
    assert "wrong-password" not in result.detail
    assert SECRET not in result.detail


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660])
def test_a_credential_file_that_others_can_read_is_refused_and_never_used(
    tmp_path: Path, device: _Device, mode: int
) -> None:
    path = _credential(tmp_path, mode=mode)
    result = _probe(device.url, path)
    assert result.status == "fail"
    assert path in result.detail and "mode 0600" in result.detail
    assert SECRET not in result.detail
    assert device.seen == []


@pytest.mark.parametrize(
    ("text", "reason"),
    [("", "is empty"), ("\n", "is empty"), ("no-colon\n", "user:password"), (":pw\n", "user:password")]
    + [("a:b\nc:d\n", "one line")],
)
def test_an_empty_or_malformed_credential_file_is_refused(
    tmp_path: Path, device: _Device, text: str, reason: str
) -> None:
    result = _probe(device.url, _credential(tmp_path, text))
    assert result.status == "fail"
    assert reason in result.detail
    assert device.seen == []


def test_a_missing_credential_file_fails_naming_the_file(tmp_path: Path, device: _Device) -> None:
    missing = str(tmp_path / "absent")
    result = _probe(device.url, missing)
    assert result.status == "fail"
    assert f"credential file {missing} does not exist" in result.detail


def test_a_credential_file_that_is_a_symlink_is_refused(tmp_path: Path, device: _Device) -> None:
    real = _credential(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(real)
    result = _probe(device.url, str(link))
    assert result.status == "fail"
    assert f"credential file {link} is a symbolic link" in result.detail
    assert SECRET not in result.detail
    assert device.seen == []


def test_the_login_is_not_sent_to_another_host_a_redirect_names(tmp_path: Path) -> None:
    other = _Device()
    first = _Device(other_port=other.port)
    try:
        result = probe_http(
            id="http:device",
            url=first.url + "/away",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
        )
    finally:
        first.close()
        other.close()
    assert result.status == "fail"
    assert "redirected to another host or port" in result.detail
    assert other.seen == []
    assert first.seen == [GOOD]


def test_the_login_is_never_sent_in_clear_to_an_address_that_is_not_private(tmp_path: Path, device: _Device) -> None:
    public = [(2, 1, 6, "", ("8.8.8.8", 80))]
    with (
        patch("app.infra_remote_auth.socket.getaddrinfo", return_value=public),
        patch("app.infra_remote.PrivateConnection", side_effect=AssertionError("a connection was opened")),
    ):
        result = probe_http(
            id="http:device",
            url="http://device.example.com/ok",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
        )
    assert result.status == "fail"
    assert "not a private address" in result.detail
    assert SECRET not in result.detail
    assert device.seen == []


def test_a_name_with_one_public_address_among_private_ones_is_not_trusted(tmp_path: Path) -> None:
    mixed = [(2, 1, 6, "", ("10.0.0.5", 80)), (2, 1, 6, "", ("8.8.8.8", 80))]
    with (
        patch("app.infra_remote_auth.socket.getaddrinfo", return_value=mixed),
        patch("app.infra_remote.PrivateConnection", side_effect=AssertionError("a connection was opened")),
    ):
        result = probe_http(
            id="http:device",
            url="http://device.example.com/ok",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
        )
    assert "not a private address" in result.detail


def test_a_probe_without_auth_sends_no_authorization_header(device: _Device) -> None:
    result = probe_http(id="http:device", url=device.url + "/ok", expect_status=401, cert_days=None, timeout=2.0)
    assert result.status == "ok"
    assert device.seen == [None]


def test_the_offline_validator_accepts_the_shape(tmp_path: Path) -> None:
    entry = '{id: http:phone, kind: http, url: "http://192.168.1.9/status", auth: {basic_file: /etc/home-warden/phone}}'
    assert [r.status for r in _check(tmp_path, entry)] == ["ok"]


@pytest.mark.parametrize(
    "auth",
    [
        "{basic_file: relative/login}",
        "{basic_file: /etc/../login}",
        "{basic_file: //etc/phone}",
        "{basic_file: /etc//phone}",
        "{basic_file: /etc/phone/}",
        '{basic_file: ""}',
        "{basic_file: /etc/home-warden/phone, password: hunter2}",
        '{basic: "admin:hunter2"}',
        '"admin:hunter2"',
        "{}",
    ],
)
def test_the_offline_validator_rejects_a_secret_or_a_bad_path(tmp_path: Path, auth: str) -> None:
    entry = f'{{id: http:phone, kind: http, url: "https://phone.example.com", auth: {auth}}}'
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "hunter2" not in result.detail


def test_the_offline_validator_rejects_a_login_to_a_public_address_over_http(tmp_path: Path) -> None:
    entry = '{id: http:phone, kind: http, url: "http://8.8.8.8/status", auth: {basic_file: /etc/phone}}'
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "private address" in result.detail


def test_the_offline_validator_still_rejects_a_login_in_the_url(tmp_path: Path) -> None:
    entry = (
        '{id: http:phone, kind: http, url: "https://admin:hunter2@phone.example.com", auth: {basic_file: /etc/phone}}'
    )
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "hunter2" not in result.detail


def _endpoints(*ports: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)) for port in ports]


def test_a_name_is_resolved_once_and_the_device_gets_the_declared_host(tmp_path: Path) -> None:
    hosts: list[str | None] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - the http.server API
            hosts.append(self.headers.get("Host"))
            self.send_response(200 if self.headers.get("Authorization") == GOOD else 401)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with patch("app.infra_remote_auth.socket.getaddrinfo", return_value=_endpoints(server.server_port)) as lookup:
            result = probe_http(
                id="http:device",
                url=f"http://device.example.com:{server.server_port}/ok",
                expect_status=200,
                cert_days=None,
                timeout=2.0,
                auth_file=_credential(tmp_path),
            )
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "ok"
    assert hosts == [f"device.example.com:{server.server_port}"]
    assert lookup.call_count == 1


def test_the_next_checked_address_is_tried_when_the_first_refuses(tmp_path: Path, device: _Device) -> None:
    refused_port = 1
    real_socket = socket.socket

    class RefusingFirst(real_socket):
        def connect(self, address) -> None:
            if address[1] == refused_port:
                raise ConnectionRefusedError
            super().connect(address)

    with (
        patch("app.infra_remote_auth.socket.getaddrinfo", return_value=_endpoints(refused_port, device.port)),
        patch("app.infra_remote_auth.socket.socket", RefusingFirst),
    ):
        result = probe_http(
            id="http:device",
            url=f"http://device.example.com:{device.port}/ok",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
        )
    assert result.status == "ok"
    assert device.seen == [GOOD]


def test_the_login_is_sent_over_https_too(tmp_path: Path) -> None:
    sent: list[dict] = []

    class Connection:
        sock = None

        def __init__(self, *args, **kwargs) -> None:
            pass

        def request(self, method, path, headers) -> None:
            sent.append(headers)

        def getresponse(self):
            return type("Response", (), {"status": 200, "getheader": lambda self, name: None})()

        def close(self) -> None:
            pass

    with patch("app.infra_remote.http.client.HTTPSConnection", Connection):
        result = probe_http(
            id="http:device",
            url="https://device.example.com/ok",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
        )
    assert result.status == "ok"
    assert [headers["Authorization"] for headers in sent] == [GOOD]


@pytest.mark.parametrize("mode", [0o620, 0o601])
def test_a_file_with_any_group_or_other_access_is_refused_with_an_accurate_reason(
    tmp_path: Path, device: _Device, mode: int
) -> None:
    result = _probe(device.url, _credential(tmp_path, mode=mode))
    assert result.status == "fail"
    assert "grants access to its group or others" in result.detail
    assert device.seen == []


def test_an_oversized_credential_file_is_refused(tmp_path: Path, device: _Device) -> None:
    result = _probe(device.url, _credential(tmp_path, "admin:" + "x" * 2000))
    assert result.status == "fail"
    assert "is larger than" in result.detail


def test_a_credential_file_that_is_not_utf8_is_refused(tmp_path: Path, device: _Device) -> None:
    path = tmp_path / "login"
    path.write_bytes(b"admin:\xff\xfe\n")
    path.chmod(0o600)
    result = _probe(device.url, str(path))
    assert result.status == "fail"
    assert "is not UTF-8 text" in result.detail


def test_a_directory_or_a_fifo_is_not_a_credential_file(tmp_path: Path, device: _Device) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo, 0o600)
    for path in (str(tmp_path), str(fifo)):
        result = _probe(device.url, path)
        assert result.status == "fail"
        assert "is not a regular file" in result.detail, path
    assert device.seen == []


def test_a_file_owned_by_another_account_is_refused(tmp_path: Path, device: _Device) -> None:
    path = _credential(tmp_path)
    with patch("app.infra_remote_auth.os.geteuid", return_value=os.geteuid() + 1):
        result = _probe(device.url, path)
    assert result.status == "fail"
    assert "not owned by the account that runs the probe" in result.detail
    assert device.seen == []


@pytest.mark.parametrize("address", ["192.0.2.1", "0.0.0.1", "100.64.0.1", "2001:db8::1", "::ffff:8.8.8.8"])
def test_a_reserved_or_documentation_address_is_not_private(tmp_path: Path, address: str) -> None:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with (
        patch("app.infra_remote_auth.socket.getaddrinfo", return_value=[(family, 1, 6, "", (address, 80))]),
        patch("app.infra_remote.PrivateConnection", side_effect=AssertionError("a connection was opened")),
    ):
        result = probe_http(
            id="http:device",
            url="http://device.example.com/ok",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
        )
    assert "not a private address" in result.detail


def test_the_login_goes_on_both_hops_of_an_upgrade_to_https_on_the_same_host(tmp_path: Path) -> None:
    sent: list[tuple[str, str | None]] = []

    def connection(kind: str, status: int, location: str | None):
        class Fake:
            sock = None

            def __init__(self, *args, **kwargs) -> None:
                pass

            def request(self, method, path, headers) -> None:
                sent.append((kind, headers.get("Authorization")))

            def getresponse(self):
                return type("Response", (), {"status": status, "getheader": lambda self, name: location})()

            def close(self) -> None:
                pass

        return Fake

    with (
        patch("app.infra_remote.PrivateConnection", connection("http", 301, "https://device.example.com/ok")),
        patch("app.infra_remote.private_endpoints", return_value=[]),
        patch("app.infra_remote.http.client.HTTPSConnection", connection("https", 200, None)),
    ):
        result = probe_http(
            id="http:device",
            url="http://device.example.com/ok",
            expect_status=200,
            cert_days=None,
            timeout=2.0,
            auth_file=_credential(tmp_path),
        )
    assert result.status == "ok"
    assert sent == [("http", GOOD), ("https", GOOD)]


def test_a_declared_probe_reads_its_login_from_the_named_file(tmp_path: Path, device: _Device) -> None:
    login = _credential(tmp_path)
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    entry = f'{{id: http:device, kind: http, url: "{device.url}/ok", cert_days: null, auth: {{basic_file: {login}}}}}'
    path.write_text(f"probes:\n  - {entry}\n")
    results = infra_remote.probe_remote(home_dir=tmp_path, timeout=2.0, host="probe-host")
    assert [(r.address, r.status) for r in results] == [("probes.yml", "ok"), ("http:device", "ok")]
    assert device.seen == [GOOD]
    assert all(SECRET not in r.detail for r in results)


def test_a_refused_login_fails_even_when_the_entry_expects_401(tmp_path: Path, device: _Device) -> None:
    result = probe_http(
        id="http:device",
        url=device.url + "/ok",
        expect_status=401,
        cert_days=None,
        timeout=2.0,
        auth_file=_credential(tmp_path, "admin:wrong\n"),
    )
    assert result.status == "fail"
    assert "the login was refused" in result.detail


@pytest.mark.parametrize("status", [401, 403])
def test_the_offline_validator_refuses_an_expected_401_or_403_with_a_login(tmp_path: Path, status: int) -> None:
    url = '"https://phone.example.com"'
    entry = f"{{id: http:phone, kind: http, url: {url}, expect_status: {status}, auth: {{basic_file: /etc/phone}}}}"
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "cannot be 401 or 403" in result.detail


def test_many_unreachable_addresses_share_one_connect_deadline(tmp_path: Path) -> None:
    attempts: list[int] = []

    class Slow:
        def __init__(self, *args) -> None:
            pass

        def settimeout(self, value) -> None:
            pass

        def connect(self, sockaddr) -> None:
            attempts.append(1)
            time.sleep(0.2)
            raise ConnectionRefusedError

        def close(self) -> None:
            pass

    with (
        patch("app.infra_remote_auth.socket.getaddrinfo", return_value=_endpoints(*range(1000, 1005))),
        patch("app.infra_remote_auth.socket.socket", Slow),
    ):
        result = probe_http(
            id="http:device",
            url="http://device.example.com/ok",
            expect_status=200,
            cert_days=None,
            timeout=0.3,
            auth_file=_credential(tmp_path),
        )
    assert result.status == "fail"
    assert len(attempts) < 5
