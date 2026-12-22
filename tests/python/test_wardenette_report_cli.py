"""home-wardenette --report: run local checks and send them (#382, #383)."""

from __future__ import annotations

import datetime
import http.client
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.home_wardenette_cli import main
from app.wardenette_report_cli import _post, _SendError, report


def _checks(tmp_path: Path) -> Path:
    path = tmp_path / "checks.yml"
    path.write_text(
        f"checks:\n  - id: disk-tmp\n    kind: disk\n    path: {tmp_path}\n    min_free_percent: 0.1\n",
        encoding="utf-8",
    )
    return path


def test_dry_run_prints_the_report_and_does_not_send(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    with patch("app.wardenette_report_cli._post") as post:
        assert report(dry_run=True) == 0
    post.assert_not_called()
    payload = json.loads(capsys.readouterr().out)
    assert payload["host"] == "alpha"
    assert payload["schema"] == 1
    assert payload["checks"][0]["id"] == "disk-tmp"
    assert payload["checks"][0]["status"] == "ok"


def test_a_missing_report_url_is_a_configuration_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_URL", raising=False)
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_CERT", raising=False)
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_KEY", raising=False)
    assert report() == 2
    assert "HOME_WARDENETTE_REPORT_URL" in capsys.readouterr().out


def test_report_does_not_need_the_gate_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.delenv("HOME_WARDENETTE_GIT_DIR", raising=False)
    assert main(["--report", "--dry-run"]) == 0


def test_dry_run_without_report_is_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--dry-run"]) == 2
    assert "--dry-run is only valid with --report" in capsys.readouterr().out


def test_a_malformed_report_url_is_a_configuration_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cert = tmp_path / "client.pem"
    key = tmp_path / "client.key"
    cert.write_text("not a certificate\n", encoding="utf-8")
    key.write_text("not a key\n", encoding="utf-8")
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", "https://[bad")
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key))
    assert report() == 2
    assert "https URL" in capsys.readouterr().out


def test_a_broken_http_response_is_a_send_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_cert, ca_key = _ca()
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha")
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    cert_path.write_bytes(client_cert)
    key_path.write_bytes(client_key)
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", "https://localhost/report")
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert_path))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key_path))

    class _Broken:
        def open(self, request: object, timeout: float) -> object:
            del request, timeout
            raise http.client.BadStatusLine("not http")

    with patch("app.wardenette_report_cli.urllib.request.build_opener", return_value=_Broken()):
        with pytest.raises(_SendError, match="not http"):
            _post(b"{}")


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
