"""nginx-to-uvicorn identity for host reports (#382).

The route tests fabricate the recorded TCP peer and the forwarded headers. This test runs the real path: a throwaway
nginx with the rendered `home-warden` report vhost in front of the same middleware stack `config.serve` starts, so a
verified client is accepted and a client-supplied identity header is rejected.

The renderer includes `/etc/home-warden/wardenette-proxy-token*.conf`. The test rewrites that include to a temporary
snippet, because the production path is root-owned.

Skips when nginx is not installed, unless HOME_WARDEN_REQUIRE_NGINX=1.
"""

from __future__ import annotations

import datetime
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.catalog_render import WARDENETTE_PROXY_TOKEN_INCLUDE, RenderContext, render_catalog

NGINX = shutil.which("nginx") or ("/usr/sbin/nginx" if Path("/usr/sbin/nginx").is_file() else None)
REQUIRE_NGINX = os.environ.get("HOME_WARDEN_REQUIRE_NGINX") == "1"
TOKEN = "test-hop-token"

requires_nginx = pytest.mark.skipif(
    NGINX is None and not REQUIRE_NGINX,
    reason="nginx not on PATH -- install nginx to run the report identity end-to-end test",
)


@requires_nginx
def test_nginx_accepts_a_verified_reporter_and_rejects_forged_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WARDENETTE_REPORTS_DIR", str(tmp_path / "reports"))
    ca_cert, ca_key = _ca()
    server_cert, server_key = _issued(ca_cert, ca_key, "localhost", server=True)
    other_cert, other_key = _issued(ca_cert, ca_key, "other.example.com", server=True, dns_name="other.example.com")
    client_cert, client_key = _issued(ca_cert, ca_key, "wardenette-alpha", server=False)
    crl = _crl(ca_cert, ca_key)
    live = tmp_path / "certs" / "localhost"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_bytes(server_cert)
    (live / "privkey.pem").write_bytes(server_key)
    other_live = tmp_path / "certs" / "other.example.com"
    other_live.mkdir(parents=True)
    (other_live / "fullchain.pem").write_bytes(other_cert)
    (other_live / "privkey.pem").write_bytes(other_key)
    ca_path = tmp_path / "ca.pem"
    crl_path = tmp_path / "ca.crl"
    client_cert_path = tmp_path / "client.pem"
    client_key_path = tmp_path / "client.key"
    ca_path.write_bytes(ca_cert)
    crl_path.write_bytes(crl)
    client_cert_path.write_bytes(client_cert)
    client_key_path.write_bytes(client_key)
    snippet = tmp_path / "wardenette-proxy-token.conf"
    snippet.write_text(f'proxy_set_header X-Warden-Proxy-Token "{TOKEN}";\n')

    with _backend(tmp_path) as backend_port:
        catalog = {
            "services": [
                {
                    "client_cert": {"ca_bundle": str(ca_path), "crl": str(crl_path), "mode": "optional"},
                    "forward_client_cert": True,
                    "forward_client_ip": True,
                    "forward_host_header": True,
                    "kind": "proxy",
                    "name": "home-warden",
                    "report_vhost": True,
                    "server_name": "localhost",
                    "upstream": {"host": "127.0.0.1", "path": "/", "port": backend_port, "scheme": "http"},
                },
                {
                    "kind": "proxy",
                    "name": "other",
                    "server_name": "other.example.com",
                    "upstream": {"host": "127.0.0.1", "path": "/", "port": backend_port, "scheme": "http"},
                },
            ]
        }
        rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path / "certs", listen_ipv6=False))
        assert f"include {WARDENETTE_PROXY_TOKEN_INCLUDE};" in rendered
        rendered = rendered.replace(WARDENETTE_PROXY_TOKEN_INCLUDE, str(snippet))
        with _nginx(tmp_path, rendered) as nginx_port:
            accepted = _post(nginx_port, ca_path, client_cert_path, client_key_path, forged=False)
            assert accepted == 204
            stored = tmp_path / "reports" / "alpha.json"
            assert stored.is_file()
            stored.unlink()
            forged = _post(nginx_port, ca_path, None, None, forged=True)
            assert forged == 403
            assert not stored.exists()
            # SNI selected the other vhost, so this handshake's certificate result is not the report vhost's.
            mismatched = _post_with_sni(nginx_port, ca_path, client_cert_path, client_key_path, sni="other.example.com")
            assert mismatched == 421
            assert not stored.exists()
            # DNS names ignore case. The handshake SNI may differ in case from server_name and still be this vhost.
            cased = _post_with_sni(nginx_port, ca_path, client_cert_path, client_key_path, sni="LOCALHOST")
            assert cased == 204
            assert stored.is_file()
            stored.unlink()
            # No SNI leaves $ssl_server_name empty, so the rendered guard returns 421.
            unnamed = _post_without_sni(nginx_port, ca_path, client_cert_path, client_key_path)
            assert unnamed == 421
            assert not stored.exists()
        # A local process can reach the loopback backend. Without the hop token nginx adds, forged headers name nobody.
        direct = _post_http(backend_port, forged=True, token="")
        assert direct == 403
        assert not stored.exists()


_BACKEND_SCRIPT = """
import os
from typing import Any, cast

import uvicorn
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.api.app import create_app
from app.home_warden_config import BACKEND_LOOPBACK_HOST
from config.serve import _RecordTcpPeer

uvicorn.run(
    _RecordTcpPeer(
        ProxyHeadersMiddleware(
            cast(Any, create_app(session_secret="test-session-secret")),
            trusted_hosts=BACKEND_LOOPBACK_HOST,
        )
    ),
    host="127.0.0.1",
    port=int(os.environ["HW_TEST_BACKEND_PORT"]),
    proxy_headers=False,
)
"""


@contextmanager
def _backend(tmp_path: Path) -> Iterator[int]:
    port = _report_backend_port()
    process = subprocess.Popen(
        [sys.executable, "-c", _BACKEND_SCRIPT],
        env=_backend_env(tmp_path, port),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_for_port(port, process, "backend")
        yield port
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def _backend_env(tmp_path: Path, port: int) -> dict[str, str]:
    env = dict(os.environ)
    env["WARDENETTE_PROXY_TOKEN"] = TOKEN
    env["WARDENETTE_REPORTS_DIR"] = str(tmp_path / "reports")
    env["WARDENETTE_TRUST_PROXY_HEADERS"] = "1"
    env["HW_TEST_BACKEND_PORT"] = str(port)
    return env


def _ca() -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wardenette test CA")])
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


def _crl(ca_cert: bytes, ca_key: ec.EllipticCurvePrivateKey) -> bytes:
    issuer = x509.load_pem_x509_certificate(ca_cert).subject
    now = datetime.datetime.now(datetime.timezone.utc)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=1))
        .sign(ca_key, hashes.SHA384())
    )
    return crl.public_bytes(serialization.Encoding.PEM)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _report_backend_port() -> int:
    # The renderer includes the hop token only for the generated backend port.
    port = 8090
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            pytest.fail(f"report backend port {port} is not free: {exc}")
    return port


def _issued(
    ca_cert: bytes,
    ca_key: ec.EllipticCurvePrivateKey,
    common_name: str,
    *,
    server: bool,
    dns_name: str = "localhost",
) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP384R1())
    issuer = x509.load_pem_x509_certificate(ca_cert).subject
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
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


@contextmanager
def _nginx(tmp_path: Path, rendered: str) -> Iterator[int]:
    assert NGINX is not None, "HOME_WARDEN_REQUIRE_NGINX=1 but nginx is not installed"
    port = _free_port()
    prefix = tmp_path / "nginx"
    prefix.mkdir()
    # The CI runner cannot write nginx's default access log, the same reason the client-PKI test turns it off.
    body = rendered.replace("listen 443 ssl", f"listen 127.0.0.1:{port} ssl").replace(
        "http {", "http {\n    access_log off;", 1
    )
    (prefix / "nginx.conf").write_text(
        f"worker_processes 1;\npid {prefix}/nginx.pid;\nerror_log {prefix}/error.log info;\nevents {{}}\n{body}\n"
    )
    process = subprocess.Popen(
        [
            NGINX,
            "-p",
            f"{prefix}/",
            "-e",
            str(prefix / "error.log"),
            "-c",
            str(prefix / "nginx.conf"),
            "-g",
            "daemon off;",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_for_port(port, process, "nginx")
        yield port
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def _post(
    port: int,
    ca_path: Path,
    client_cert: Path | None,
    client_key: Path | None,
    *,
    forged: bool,
) -> int:
    context = ssl.create_default_context(cafile=str(ca_path))
    if client_cert is not None and client_key is not None:
        context.load_cert_chain(str(client_cert), str(client_key))
    conn = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
    headers = {"Content-Type": "application/json"}
    if forged:
        headers["X-SSL-Client-DN"] = "CN=wardenette-alpha"
        headers["X-SSL-Client-Verify"] = "SUCCESS"
        headers["X-Warden-Proxy-Token"] = TOKEN
    try:
        conn.request("POST", "/api/v1/wardenette/report", body=json.dumps(_report()), headers=headers)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def _post_without_sni(port: int, ca_path: Path, client_cert: Path, client_key: Path) -> int:
    context = ssl.create_default_context(cafile=str(ca_path))
    context.load_cert_chain(str(client_cert), str(client_key))
    context.check_hostname = False
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        wrapped = context.wrap_socket(raw)
    except Exception:
        raw.close()
        raise
    conn = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
    conn.sock = wrapped
    try:
        conn.request(
            "POST",
            "/api/v1/wardenette/report",
            body=json.dumps(_report()),
            headers={"Content-Type": "application/json", "Host": "localhost"},
        )
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def _post_with_sni(
    port: int,
    ca_path: Path,
    client_cert: Path,
    client_key: Path,
    *,
    sni: str,
) -> int:
    context = ssl.create_default_context(cafile=str(ca_path))
    context.load_cert_chain(str(client_cert), str(client_key))
    # The certificate of the SNI vhost is not the name in the Host header, so hostname checks follow the SNI.
    context.check_hostname = False
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        wrapped = context.wrap_socket(raw, server_hostname=sni)
    except Exception:
        raw.close()
        raise
    conn = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
    conn.sock = wrapped
    try:
        conn.request(
            "POST",
            "/api/v1/wardenette/report",
            body=json.dumps(_report()),
            headers={"Content-Type": "application/json", "Host": "localhost"},
        )
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def _post_http(port: int, *, forged: bool, token: str) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Content-Type": "application/json"}
    if forged:
        headers["X-SSL-Client-DN"] = "CN=wardenette-alpha"
        headers["X-SSL-Client-Verify"] = "SUCCESS"
        if token:
            headers["X-Warden-Proxy-Token"] = token
    try:
        conn.request("POST", "/api/v1/wardenette/report", body=json.dumps(_report()), headers=headers)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def _report() -> dict[str, object]:
    return {
        "checks": [{"detail": "plenty", "id": "disk:/data", "status": "ok"}],
        "host": "alpha",
        "interval_s": 300,
        "schema": 1,
        "sent_at": "2026-12-16T22:40:00Z",
    }


def _wait_for_port(port: int, process: subprocess.Popen[bytes], label: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stderr = process.stderr.read().decode() if process.stderr else ""
            pytest.fail(f"{label} exited with {process.returncode}:\n{stderr}")
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    pytest.fail(f"{label} did not listen on 127.0.0.1:{port}")
