"""Tests for app.cert_inventory and GET /health/certificates: every managed certificate is listed (#291)."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.cert_inventory import list_managed_certificates, read_certbot_domains


def make_lineage(
    live_dir: Path,
    name: str,
    *,
    days: int = 365,
    sans: list[str] | None = None,
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | None = None,
) -> None:
    # P-384 by default: it is what cert-renewer asks certbot for, so a plain fixture has no key drift (#324).
    key = key or ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans or [name]]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (live_dir / name).mkdir(parents=True)
    (live_dir / name / "fullchain.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def test_each_row_names_its_certificates_key_type(tmp_path: Path) -> None:
    make_lineage(tmp_path, "p384.example.com")
    make_lineage(tmp_path, "rsa.example.com", key=rsa.generate_private_key(public_exponent=65537, key_size=3072))
    rows = _rows(tmp_path, catalog={"services": []}, domains=None)

    assert rows["p384.example.com"].key_type == "ec-p384"
    assert rows["rsa.example.com"].key_type == "rsa-3072"
    assert rows["p384.example.com"].findings == [] and rows["rsa.example.com"].findings == []


def test_a_p256_certificate_is_flagged_as_key_drift(tmp_path: Path) -> None:
    make_lineage(tmp_path, "old.example.com", key=ec.generate_private_key(ec.SECP256R1()))
    row = _rows(tmp_path, catalog={"services": []}, domains=None)["old.example.com"]

    assert row.key_type == "ec-p256"
    assert row.status == "ok"  # drift is a finding, not a health failure: the certificate still serves
    assert any("P-256" in finding and "re-issue" in finding for finding in row.findings)


def test_an_rsa_certificate_below_3072_bits_is_flagged_as_key_drift(tmp_path: Path) -> None:
    make_lineage(tmp_path, "small.example.com", key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    row = _rows(tmp_path, catalog={"services": []}, domains=None)["small.example.com"]

    assert row.key_type == "rsa-2048"
    assert any("rsa-2048" in finding and "below rsa-3072" in finding for finding in row.findings)


class _CertWithUnloadableKey:
    """The real certificate, except that its key is one this cryptography build cannot load.

    A proxy rather than a patch of `x509.Certificate`, which is an abstract class in some cryptography versions
    and the concrete one in others.
    """

    def __init__(self, cert: x509.Certificate) -> None:
        self._cert = cert

    def __getattr__(self, name: str) -> object:
        return getattr(self._cert, name)

    def public_key(self) -> object:
        raise UnsupportedAlgorithm("no such key")


def test_a_key_the_library_cannot_load_gives_no_key_type_instead_of_an_error(tmp_path: Path) -> None:
    make_lineage(tmp_path, "odd.example.com")
    real_load = x509.load_pem_x509_certificate
    with patch.object(x509, "load_pem_x509_certificate", lambda data: _CertWithUnloadableKey(real_load(data))):
        row = _rows(tmp_path, catalog={"services": []}, domains=None)["odd.example.com"]

    assert row.key_type is None
    assert row.status == "ok"


def test_another_lineage_covering_the_name_does_not_make_it_servable(tmp_path: Path) -> None:
    # nginx loads live/<server_name>/fullchain.pem, and cert-renewer issues one lineage per domain.
    make_lineage(tmp_path, "example.com", sans=["example.com", "*.example.com"])
    rows = _rows(tmp_path, catalog=_catalog("app.example.com"), domains={"example.com"})

    row = rows["app.example.com"]
    assert row.status == "fail"
    assert row.detail == f"no certificate at {tmp_path / 'app.example.com' / 'fullchain.pem'} (never issued?)"


def test_catalog_name_missing_from_certbot_domains_is_flagged(tmp_path: Path) -> None:
    make_lineage(tmp_path, "a.example.com")
    rows = _rows(tmp_path, catalog=_catalog("a.example.com"), domains=set())

    assert rows["a.example.com"].status == "ok"
    assert rows["a.example.com"].findings == [
        "served by the catalog but not in certbot-domains: cert-renewer will not issue or renew it"
    ]


def test_certbot_domain_never_issued_fails(tmp_path: Path) -> None:
    rows = _rows(tmp_path, catalog=_catalog(), domains={"new.example.com"})

    assert rows["new.example.com"].status == "fail"
    assert "never issued" in rows["new.example.com"].detail
    assert rows["new.example.com"].sources == ["certbot-domains"]


def test_certbot_domain_no_catalog_service_uses_is_listed(tmp_path: Path) -> None:
    make_lineage(tmp_path, "extra.example.com")
    rows = _rows(tmp_path, catalog=_catalog(), domains={"extra.example.com"})

    row = rows["extra.example.com"]
    assert row.status == "ok"
    assert row.sources == ["certbot-domains", "live"]
    assert row.findings == ["in certbot-domains but no catalog service serves it"]


def test_lineage_directory_without_a_readable_certificate_fails(tmp_path: Path) -> None:
    (tmp_path / "broken.example.com").mkdir()
    rows = _rows(tmp_path, catalog=_catalog(), domains=set())

    assert rows["broken.example.com"].status == "fail"
    assert "missing or unreadable" in rows["broken.example.com"].detail


def test_lineage_named_unlike_a_domain_is_not_required_to_cover_its_own_name(tmp_path: Path) -> None:
    make_lineage(tmp_path, "shared", sans=["a.example.com", "b.example.com"])
    rows = _rows(tmp_path, catalog=_catalog(), domains=set())

    assert rows["shared"].status == "ok"
    assert rows["shared"].sans == ["a.example.com", "b.example.com"]


def test_lineage_on_disk_that_nothing_names_is_listed_with_a_finding(tmp_path: Path) -> None:
    make_lineage(tmp_path, "old.example.com")
    rows = _rows(tmp_path, catalog=_catalog(), domains=set())

    row = rows["old.example.com"]
    assert (row.status, row.sources) == ("ok", ["live"])
    assert row.findings == ["on disk but not in certbot-domains: renewal is not managed here"]


def test_matching_sources_give_one_clean_row_per_certificate(tmp_path: Path) -> None:
    make_lineage(tmp_path, "a.example.com")
    rows = _rows(tmp_path, catalog=_catalog("a.example.com"), domains={"a.example.com"})

    row = rows["a.example.com"]
    assert (row.status, row.findings) == ("ok", [])
    assert row.sources == ["catalog", "certbot-domains", "live"]
    assert row.services == ["svc-0"]
    assert row.sans == ["a.example.com"]
    assert row.not_after is not None and row.not_after.endswith("Z")
    assert row.days_left is not None and 360 <= row.days_left <= 365


def test_missing_domains_file_leaves_membership_findings_out(tmp_path: Path) -> None:
    make_lineage(tmp_path, "a.example.com")
    rows = _rows(tmp_path, catalog=_catalog("a.example.com"), domains=None)

    assert (rows["a.example.com"].status, rows["a.example.com"].findings) == ("ok", [])
    assert rows["a.example.com"].sources == ["catalog", "live"]


def test_negative_alert_days_is_rejected(tmp_path: Path) -> None:
    make_lineage(tmp_path, "a.example.com", days=1)
    with pytest.raises(ValueError, match="alert_days must not be negative"):
        _rows(tmp_path, catalog=_catalog("a.example.com"), domains=None, alert_days=-1)


def test_own_lineage_with_a_wildcard_san_covers_its_name(tmp_path: Path) -> None:
    make_lineage(tmp_path, "app.example.com", sans=["*.example.com"])
    rows = _rows(tmp_path, catalog=_catalog("app.example.com"), domains={"app.example.com"})

    assert rows["app.example.com"].status == "ok"


def test_read_certbot_domains_skips_comments_and_blanks(tmp_path: Path) -> None:
    path = tmp_path / "certbot-domains"
    path.write_text("# managed\n\na.example.com\n  b.example.com  \n")

    assert read_certbot_domains(path) == {"a.example.com", "b.example.com"}
    assert read_certbot_domains(tmp_path / "missing") is None


def test_route_host_guard_refused() -> None:
    with patch("app.api.catalog_health_routes.enforce_host_guard", return_value=False):
        assert _client().get("/health/certificates").status_code == 503


def test_route_lists_certificates_from_all_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    live = tmp_path / "live"
    live.mkdir()
    make_lineage(live, "a.example.com")
    make_lineage(live, "stray.example.com")
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps(_catalog("a.example.com")))
    domains_path = tmp_path / "certbot-domains"
    domains_path.write_text("a.example.com\nnew.example.com\n")
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    (config_dir / "config.toml").write_text('fqdn = "warden.example.com"\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.certbot_domains_path", return_value=domains_path),
        patch("app.api.catalog_health_routes.certs_live_dir", return_value=live),
    ):
        resp = _client().get("/health/certificates")

    assert resp.status_code == 200
    body = resp.json()
    by_name = {c["name"]: c for c in body["certificates"]}
    # catalog, certbot-domains, live, plus the home-warden web UI's own name and the stray lineage
    assert sorted(by_name) == ["a.example.com", "new.example.com", "stray.example.com", "warden.example.com"]
    assert by_name["warden.example.com"]["services"] == ["home-warden"]
    assert by_name["new.example.com"]["status"] == "fail"
    assert body["healthy"] is False
    assert body["certbot_domains_configured"] is True


def test_route_missing_catalog_is_a_404(tmp_path: Path) -> None:
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=tmp_path / "missing.json"),
    ):
        assert _client().get("/health/certificates").status_code == 404


def test_route_reports_when_certbot_domains_file_is_absent(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.certbot_domains_path", return_value=tmp_path / "none"),
        patch("app.api.catalog_health_routes.certs_live_dir", return_value=tmp_path / "live"),
    ):
        body = _client().get("/health/certificates").json()

    assert body == {"certbot_domains_configured": False, "certificates": [], "healthy": True}


def test_route_requires_a_session() -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    assert client.get("/health/certificates").status_code == 401


def test_route_unreadable_live_directory_is_a_500(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.certbot_domains_path", return_value=tmp_path / "none"),
        patch("app.api.catalog_health_routes.certs_live_dir", return_value=tmp_path / "live"),
        patch("app.cert_inventory.Path.iterdir", side_effect=PermissionError("denied")),
    ):
        response = _client().get("/health/certificates")

    assert response.status_code == 500


def test_rows_are_sorted_and_missing_live_dir_is_tolerated(tmp_path: Path) -> None:
    rows = list_managed_certificates(
        catalog=_catalog("b.example.com", "a.example.com"),
        certbot_domains=None,
        certs_live_dir=tmp_path / "nope",
        alert_days=10,
    )

    assert [row.name for row in rows] == ["a.example.com", "b.example.com"]
    assert all(row.status == "fail" for row in rows)


def test_san_mismatch_and_expiry_fail(tmp_path: Path) -> None:
    make_lineage(tmp_path, "wrong.example.com", sans=["other.example.com"])
    make_lineage(tmp_path, "soon.example.com", days=3)
    rows = _rows(tmp_path, catalog=_catalog("wrong.example.com", "soon.example.com"), domains=None)

    assert rows["wrong.example.com"].status == "fail"
    assert "not covered by cert SANs" in rows["wrong.example.com"].detail
    assert rows["soon.example.com"].status == "fail"
    assert rows["soon.example.com"].detail.startswith("expires within 10d, notAfter=")


def test_service_without_server_name_is_not_a_certificate(tmp_path: Path) -> None:
    rows = _rows(tmp_path, catalog={"services": [{"name": "s", "kind": "static"}], "streams": []}, domains=None)

    assert rows == {}


def test_unreadable_live_directory_is_an_error_not_an_empty_inventory(tmp_path: Path) -> None:
    with patch("pathlib.Path.iterdir", side_effect=PermissionError("denied")):
        with pytest.raises(PermissionError):
            _rows(tmp_path, catalog=_catalog("a.example.com"), domains=None)


def test_wildcard_covers_one_label_only(tmp_path: Path) -> None:
    # The lineage exists under the served name, so only the SAN match decides.
    make_lineage(tmp_path, "a.b.example.com", sans=["*.example.com"])
    make_lineage(tmp_path, "c.example.com", sans=["*.example.com"])
    rows = _rows(
        tmp_path,
        catalog=_catalog("a.b.example.com", "c.example.com"),
        domains={"a.b.example.com", "c.example.com"},
    )

    assert rows["a.b.example.com"].status == "fail"
    assert "not covered by cert SANs" in rows["a.b.example.com"].detail
    assert rows["c.example.com"].status == "ok"


def _catalog(*server_names: str) -> dict:
    return {"services": [{"name": f"svc-{i}", "kind": "static", "server_name": n} for i, n in enumerate(server_names)]}


def _client() -> TestClient:
    client = TestClient(
        create_app(
            admin_users=lambda: ("tester",),
            authenticate_user=lambda username, password: True,
            session_secret="test-session-secret",
        ),
        base_url="https://testserver",
    )
    assert client.post("/auth/login", json={"username": "tester", "password": "x"}).status_code == 200
    return client


def _rows(live_dir: Path, *, catalog: dict, domains: set[str] | None, alert_days: int = 10) -> dict:
    rows = list_managed_certificates(
        catalog=catalog, certbot_domains=domains, certs_live_dir=live_dir, alert_days=alert_days
    )
    return {row.name: row for row in rows}
