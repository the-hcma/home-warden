"""End to end for `public_paths` (#432): a real unprivileged nginx in front of a stub backend.

Skips without nginx unless HOME_WARDEN_REQUIRE_NGINX=1 (the `catalog-render-validate` CI job), where a missing
nginx fails.
"""

from __future__ import annotations

import datetime
import http.client
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.catalog_render import RenderContext, render_catalog

NGINX = shutil.which("nginx") or ("/usr/sbin/nginx" if Path("/usr/sbin/nginx").is_file() else None)
REQUIRE_NGINX = os.environ.get("HOME_WARDEN_REQUIRE_NGINX") == "1"

pytestmark = pytest.mark.skipif(NGINX is None and not REQUIRE_NGINX, reason="nginx not on PATH")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def _backend() -> Iterator[tuple[int, list[str]]]:
    seen: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the http.server API
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "7")
            self.end_headers()
            self.wfile.write(b"backend")

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, seen
    finally:
        server.shutdown()
        server.server_close()


def _certificate(directory: Path, name: str) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    live = directory / name
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (live / "privkey.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


@contextmanager
def _nginx(tmp_path: Path, upstream_port: int) -> Iterator[int]:
    assert NGINX is not None, "HOME_WARDEN_REQUIRE_NGINX=1 but nginx is not installed"
    certs = tmp_path / "certs"
    _certificate(certs, "mesh.example.com")
    service = {
        "name": "mesh",
        "server_name": "mesh.example.com",
        "kind": "proxy",
        "upstream": {"scheme": "http", "host": "127.0.0.1", "port": upstream_port, "path": "/"},
        "websocket": True,
        "public_paths": ["/ts2021", "/key", "/derp/"],
    }
    rendered = render_catalog({"services": [service]}, RenderContext(certs_live_dir=certs, listen_ipv6=False))
    port = _free_port()
    prefix = tmp_path / "nginx"
    prefix.mkdir()
    body = rendered.replace("listen 443 ssl default_server", f"listen 127.0.0.1:{port} ssl", 1).replace(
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
        deadline = time.monotonic() + 10
        while True:
            if process.poll() is not None:
                stderr = process.stderr.read().decode() if process.stderr else ""
                pytest.fail(f"nginx exited with {process.returncode}:\n{stderr}")
            with socket.socket() as sock:
                sock.settimeout(0.5)
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    break
            if time.monotonic() > deadline:
                pytest.fail("nginx did not start listening")
            time.sleep(0.1)
        yield port
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def _get(port: int, path: str) -> int:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
    try:
        connection.request("GET", path, headers={"Host": "mesh.example.com"})
        return connection.getresponse().status
    finally:
        connection.close()


def test_only_the_listed_paths_reach_the_backend(tmp_path: Path) -> None:
    with _backend() as (upstream_port, seen), _nginx(tmp_path, upstream_port) as port:
        assert _get(port, "/key") == 200
        assert _get(port, "/ts2021") == 200
        assert _get(port, "/derp/probe") == 200
        assert seen == ["/key", "/ts2021", "/derp/probe"]

        seen.clear()
        for refused in (
            "/",
            "/api/v1/node",
            "/key/extra",
            "/ts2021/x",
            "/derp",
            "/admin",
            "/metrics",
            "/key/../api/v1/node",
        ):
            assert _get(port, refused) == 404, refused
        assert seen == [], "an unlisted path reached the backend"

        # nginx matches on the normalised path but forwards the raw one, so a dot or empty segment is refused up front,
        # even when it normalises onto a listed path.
        for tricky in (
            "/admin/../key",
            "//key",
            "/key/./",
            "/%2e%2e/key",
            "/derp/../key",
            "/ts2021/.",
            "/./key",
            "/admin%2f..%2fkey",
            "/derp/..%5cadmin",
            "/key#extra",
            "/derp/x#y",
            "/%6bey",
            "/ts%32%30%32%31",
            "/derp/%252e%252e%252fadmin",
            "/admin/..%2fkey",
            "/admin%2F%2E%2E%2Fkey",
            "/%2fkey",
            "/key%2f%2f",
        ):
            assert _get(port, tricky) in (400, 404), tricky  # nginx itself answers 400 to some escapes of the root
        assert seen == [], seen
        # A name that merely starts with dots is an ordinary path and must not be caught by the refusal.
        assert _get(port, "/key?a=..") == 200
        assert _get(port, "/derp/.hidden") == 200
