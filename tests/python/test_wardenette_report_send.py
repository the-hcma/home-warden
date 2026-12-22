"""home-wardenette report send: client certificate, status, and deadline (#382, #383)."""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.wardenette_report_cli import _post, _resolve, _SendError, _status_code


def test_an_informational_status_is_not_the_report_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_cert, ca_key = _ca()
    server_cert, server_key = _issued(ca_cert, ca_key, "localhost", server=True)
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha")
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    server_cert_path = tmp_path / "server.pem"
    server_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert)
    cert_path.write_bytes(client_cert)
    key_path.write_bytes(client_key)
    server_cert_path.write_bytes(server_cert)
    server_key_path.write_bytes(server_key)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = int(listener.getsockname()[1])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(server_cert_path), str(server_key_path))

    def serve() -> None:
        conn, _addr = listener.accept()
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(4096)
                tls.sendall(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n")
        finally:
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", f"https://localhost:{port}/report")
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert_path))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key_path))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CA", str(ca_path))
    try:
        _post(b"{}")
    finally:
        thread.join(timeout=5)
        listener.close()


def test_an_unusable_address_family_tries_the_next_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_cert, ca_key = _ca()
    server_cert, server_key = _issued(ca_cert, ca_key, "localhost", server=True)
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha")
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    server_cert_path = tmp_path / "server.pem"
    server_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert)
    cert_path.write_bytes(client_cert)
    key_path.write_bytes(client_key)
    server_cert_path.write_bytes(server_cert)
    server_key_path.write_bytes(server_key)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(server_cert_path), str(server_key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def resolve(host: str, port: int, deadline: float) -> list[tuple]:
        found = _resolve(host, port, deadline)
        return [(99999, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port)), *found]

    monkeypatch.setattr("app.wardenette_report_cli._resolve", resolve)
    try:
        port = int(server.server_address[1])
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", f"https://localhost:{port}/report")
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert_path))
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key_path))
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_CA", str(ca_path))
        _post(b"{}")
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_a_malformed_status_line_is_rejected() -> None:
    assert _status_code(b"HTTP/1.1 204 No Content") == 204
    assert _status_code(b"HTTP/1.0 204 No Content") == 204
    for line in (b"HTTP/1.1 0204 No Content", b"HTTP/2 204 No Content", b"HTTP/1.1 99 No Content"):
        with pytest.raises(_SendError, match="unreadable status line"):
            _status_code(line)


def test_semicolon_parameters_stay_in_the_request_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_cert, ca_key = _ca()
    server_cert, server_key = _issued(ca_cert, ca_key, "localhost", server=True)
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha")
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    server_cert_path = tmp_path / "server.pem"
    server_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert)
    cert_path.write_bytes(client_cert)
    key_path.write_bytes(client_key)
    server_cert_path.write_bytes(server_cert)
    server_key_path.write_bytes(server_key)
    seen: list[str] = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = int(listener.getsockname()[1])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(server_cert_path), str(server_key_path))

    def serve() -> None:
        conn, _addr = listener.accept()
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                request = tls.recv(4096).decode("ascii", "replace")
                seen.append(request.split("\r\n", 1)[0])
                tls.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
        finally:
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", f"https://localhost:{port}/api/v1/report;rev=1?full=1")
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert_path))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key_path))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CA", str(ca_path))
    try:
        _post(b"{}")
    finally:
        thread.join(timeout=5)
        listener.close()
    assert seen == ["POST /api/v1/report;rev=1?full=1 HTTP/1.1"]


def test_a_broken_http_response_is_a_send_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_cert, ca_key = _ca()
    server_cert, server_key = _issued(ca_cert, ca_key, "localhost", server=True)
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha")
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    server_cert_path = tmp_path / "server.pem"
    server_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert)
    cert_path.write_bytes(client_cert)
    key_path.write_bytes(client_key)
    server_cert_path.write_bytes(server_cert)
    server_key_path.write_bytes(server_key)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = int(listener.getsockname()[1])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(server_cert_path), str(server_key_path))

    def serve() -> None:
        conn, _addr = listener.accept()
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(4096)
                tls.sendall(b"not http\r\n")
        finally:
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", f"https://localhost:{port}/report")
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert_path))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key_path))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CA", str(ca_path))
    try:
        with pytest.raises(_SendError, match="unreadable status line"):
            _post(b"{}")
    finally:
        thread.join(timeout=5)
        listener.close()


def test_a_slow_report_response_stops_at_the_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_cert, ca_key = _ca()
    server_cert, server_key = _issued(ca_cert, ca_key, "localhost", server=True)
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha")
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    server_cert_path = tmp_path / "server.pem"
    server_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert)
    cert_path.write_bytes(client_cert)
    key_path.write_bytes(client_key)
    server_cert_path.write_bytes(server_cert)
    server_key_path.write_bytes(server_key)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            time.sleep(2)
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(server_cert_path), str(server_key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr("app.wardenette_report_cli.READ_TIMEOUT", 0.4)
    try:
        port = int(server.server_address[1])
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", f"https://localhost:{port}/report")
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert_path))
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key_path))
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_CA", str(ca_path))
        started = time.monotonic()
        with pytest.raises(_SendError):
            _post(b"{}")
        assert time.monotonic() - started < 1.5
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_the_sender_posts_with_its_client_certificate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_cert, ca_key = _ca()
    server_cert, server_key = _issued(ca_cert, ca_key, "localhost", server=True)
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha")
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    server_cert_path = tmp_path / "server.pem"
    server_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert)
    cert_path.write_bytes(client_cert)
    key_path.write_bytes(client_key)
    server_cert_path.write_bytes(server_cert)
    server_key_path.write_bytes(server_key)
    status = {"code": 204}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            self.send_response(status["code"])
            if status["code"] in (301, 302, 303, 307, 308):
                self.send_header("Location", "https://localhost/elsewhere")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(server_cert_path), str(server_key_path))
    context.load_verify_locations(str(ca_path))
    context.verify_mode = ssl.CERT_REQUIRED
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", f"https://localhost:{port}/report")
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert_path))
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key_path))
        monkeypatch.setenv("HOME_WARDENETTE_REPORT_CA", str(ca_path))
        _post(b"{}")
        status["code"] = 302
        with pytest.raises(_SendError, match="302"):
            _post(b"{}")
        status["code"] = 200
        with pytest.raises(_SendError, match="200"):
            _post(b"{}")
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def _ca() -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wardenette report CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA384())
    )
    return cert.public_bytes(serialization.Encoding.PEM), key


def _issued(
    ca_cert: bytes, ca_key: ec.EllipticCurvePrivateKey, common_name: str, *, server: bool = False
) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP384R1())
    issuer = x509.load_pem_x509_certificate(ca_cert)
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
    )
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    cert = builder.sign(ca_key, hashes.SHA384())
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert.public_bytes(serialization.Encoding.PEM), private
