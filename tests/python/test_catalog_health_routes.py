"""Tests for GET /health/catalog (app.api.catalog_health_routes)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.catalog_checks import CheckResult


@pytest.fixture(autouse=True)
def _no_live_nginx_conf(monkeypatch: pytest.MonkeyPatch) -> None:
    # The route always compares the served nginx config, before the mocked run_all is called.
    # A shell that points HOME_NGINX_CONF at a missing file would turn these tests into 404s.
    monkeypatch.setattr("app.api.catalog_health_routes.served_nginx_conf", lambda: None)


def make_client() -> TestClient:
    def _allow_all(username: str, password: str) -> bool:
        return True

    client = TestClient(
        create_app(authenticate_user=_allow_all, session_secret="test-session-secret"),
        base_url="https://testserver",
    )
    # /health/catalog is proxied on #68's self-catalog vhost like any other
    # route, so it now requires a session the same as / -- log in once here
    # so every test below stays focused on the health-check logic itself.
    login = client.post("/auth/login", json={"username": "tester", "password": "irrelevant"})
    assert login.status_code == 200
    return client


def test_health_catalog_requires_session() -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    resp = client.get("/health/catalog")
    assert resp.status_code == 401


def test_health_catalog_host_guard_refused() -> None:
    client = make_client()
    with patch("app.api.catalog_health_routes.enforce_host_guard", return_value=False):
        resp = client.get("/health/catalog")
    assert resp.status_code == 503


def test_health_catalog_missing_catalog_file(tmp_path: Path) -> None:
    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=tmp_path / "missing.json"),
    ):
        resp = client.get("/health/catalog")
    assert resp.status_code == 404


def test_health_catalog_ok(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": [{"name": "svc", "kind": "static"}]}))

    fake_results = [CheckResult("svc", "upstream", "skip", "kind='static', no upstream to probe")]

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.run_all", return_value=fake_results),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 200
    body = resp.json()
    assert body["healthy"] is True
    assert body["checks"][0]["service"] == "svc"


def test_health_catalog_wires_skip_local_dns_and_port_into_run_all(tmp_path: Path) -> None:
    # A deleted/dropped kwarg here would silently disable the query flag
    # and stop passing local_dns_port -- every other test mocks run_all's
    # return value only, never its call args, so this is the only test
    # that would catch that regression.
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))

    mock_run_all = MagicMock(return_value=[])
    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.run_all", mock_run_all),
        patch("app.api.catalog_health_routes.local_pdns_port", return_value=853),
        patch("app.api.catalog_health_routes.client_ca_alert_days", return_value=45),
        patch("app.api.catalog_health_routes.client_crl_alert_days", return_value=5),
        patch("app.api.catalog_health_routes.served_nginx_conf", return_value=tmp_path / "nginx.conf"),
    ):
        resp = client.get("/health/catalog?skip_local_dns=true&skip_client_cert=true")

    assert resp.status_code == 200
    assert mock_run_all.call_args.kwargs["nginx_conf"] == tmp_path / "nginx.conf"
    assert mock_run_all.call_args.kwargs["skip_local_dns"] is True
    assert mock_run_all.call_args.kwargs["local_dns_port"] == 853
    assert mock_run_all.call_args.kwargs["skip_client_cert"] is True
    assert mock_run_all.call_args.kwargs["client_ca_alert_days"] == 45
    assert mock_run_all.call_args.kwargs["client_crl_alert_days"] == 5


def test_health_catalog_unparseable_nginx_config_returns_500(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": [{"name": "svc", "kind": "static"}]}))
    conf = tmp_path / "nginx.conf"
    conf.write_text("http { server { server_name app.example.com } }\n")

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.served_nginx_conf", return_value=conf),
    ):
        resp = client.get(
            "/health/catalog?skip_cert=true&skip_client_cert=true&skip_dns=true&skip_local_dns=true&skip_upstream=true"
        )

    assert resp.status_code == 500
    assert "cannot parse" in resp.json()["detail"]


def test_health_catalog_invalid_json_returns_500(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text("{not valid json")

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 500
    assert "invalid JSON" in resp.json()["detail"]


def test_health_catalog_malformed_catalog_shape_returns_500(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"service": []}))  # typo'd key

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 500
    assert "services" in resp.json()["detail"]


def test_health_catalog_unusable_cloudflare_credentials_returns_500(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch(
            "app.api.catalog_health_routes.parse_cloudflare_credentials",
            side_effect=ValueError("no usable Cloudflare credentials"),
        ),
    ):
        resp = client.get("/health/catalog?skip_dns=false")

    assert resp.status_code == 500
    assert "credentials" in resp.json()["detail"]


def test_health_catalog_invalid_settings_returns_500(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.timeout_seconds", return_value=0),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 500
    assert "timeout" in resp.json()["detail"]


def test_health_catalog_malformed_env_knob_returns_500(tmp_path: Path, monkeypatch) -> None:
    # A malformed ALERT_DAYS env var (int() raises inside the real
    # alert_days() getter, not a mocked return value) must be a clean
    # 500, not an unhandled exception -- the route's actual env-parsing
    # path, not a stand-in for it.
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))
    monkeypatch.setenv("ALERT_DAYS", "ten")

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 500
    assert "ten" in resp.json()["detail"]


def test_health_catalog_unhealthy_when_any_check_fails(tmp_path: Path) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))

    fake_results = [CheckResult("svc", "cert", "fail", "missing")]

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.run_all", return_value=fake_results),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 200
    assert resp.json()["healthy"] is False


def test_health_catalog_includes_web_ui_service_when_fqdn_set(tmp_path: Path, monkeypatch) -> None:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    (config_dir / "config.toml").write_text('admin_users = ["tester"]\nfqdn = "warden.example.com"\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))

    mock_run_all = MagicMock(return_value=[])
    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
        patch("app.api.catalog_health_routes.run_all", mock_run_all),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 200
    checked = mock_run_all.call_args.args[0]
    assert [s["name"] for s in checked["services"]] == ["home-warden"]


def test_health_catalog_reserved_name_collision_is_a_500(tmp_path: Path, monkeypatch) -> None:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    (config_dir / "config.toml").write_text('admin_users = ["tester"]\nfqdn = "warden.example.com"\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": [{"name": "home-warden", "kind": "static"}]}))

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.services_json_path", return_value=catalog_path),
    ):
        resp = client.get("/health/catalog")

    assert resp.status_code == 500
    assert "reserved" in resp.json()["detail"]


def test_health_infrastructure_requires_session() -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    assert client.get("/health/infrastructure").status_code == 401


def test_health_infrastructure_host_guard_refused() -> None:
    client = make_client()
    with patch("app.api.catalog_health_routes.enforce_host_guard", return_value=False):
        assert client.get("/health/infrastructure").status_code == 503


def test_health_infrastructure_reports_checks_and_problems(tmp_path: Path) -> None:
    from app.infra_probes import InfraResult
    from tests.python.infra_fixtures import make_home

    client = make_client()
    results = [InfraResult("192.0.2.10", "stratum 2, offset +0.001s", "ntp", "ok")]
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path, zones=None)),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=results),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
    ):
        resp = client.get("/health/infrastructure")
    assert resp.status_code == 200
    body = resp.json()
    assert body["healthy"] is False
    assert any("zones.yml" in problem for problem in body["problems"])
    assert body["checks"] == [
        {"address": "192.0.2.10", "detail": "stratum 2, offset +0.001s", "role": "ntp", "status": "ok"}
    ]


def test_health_infrastructure_healthy_when_every_probe_is_ok(tmp_path: Path) -> None:
    from app.infra_probes import InfraResult
    from tests.python.infra_fixtures import make_home

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch(
            "app.api.catalog_health_routes.probe_catalog",
            return_value=[InfraResult("192.0.2.10", "x", "ntp", "ok"), InfraResult("", "n", "dhcp4", "skip")],
        ),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
    ):
        body = client.get("/health/infrastructure").json()
    assert body["healthy"] is True and body["problems"] == []


def test_infrastructure_health_probes_the_services_concurrently(tmp_path) -> None:
    from app.api.catalog_health_routes import INFRA_PROBE_WORKERS
    from tests.python.infra_fixtures import make_home

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=[]) as probe,
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
    ):
        resp = client.get("/health/infrastructure")
    assert resp.status_code == 200
    assert probe.call_args.kwargs["workers"] == INFRA_PROBE_WORKERS > 1


def test_health_infrastructure_appends_rpz_feed_checks(tmp_path: Path) -> None:
    from app.infra_probes import InfraResult
    from tests.python.infra_fixtures import make_home

    client = make_client()
    rpz = [
        InfraResult("/var/lib/pdns-recursor/rpz/ads.rpz", "fresh", "rpz-ads", "ok"),
        InfraResult("/var/lib/pdns-recursor/rpz/tif.rpz", "fresh", "rpz-tif", "ok"),
    ]
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=[]),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=rpz),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
    ):
        body = client.get("/health/infrastructure").json()
    roles = [c["role"] for c in body["checks"]]
    assert roles == ["rpz-ads", "rpz-tif"]
    assert body["healthy"] is True


def test_infrastructure_agreement_reports_the_checks_and_whether_any_failed(tmp_path) -> None:
    from tests.python.infra_fixtures import make_home

    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path, dhcp4=None)),
    ):
        resp = client.get("/health/infrastructure/agreement")
    assert resp.status_code == 200
    body = resp.json()
    assert body["healthy"] is False
    assert {c["check"]: c["status"] for c in body["checks"]}["catalog-readable"] == "fail"


def test_infrastructure_agreement_is_refused_on_a_host_that_is_not_the_designated_one() -> None:
    client = make_client()
    with patch("app.api.catalog_health_routes.enforce_host_guard", return_value=False):
        resp = client.get("/health/infrastructure/agreement")
    assert resp.status_code == 503


def test_health_infrastructure_includes_dynamic_dns_rows_read_only(tmp_path: Path) -> None:
    from app.infra_probes import InfraResult
    from tests.python.infra_fixtures import make_home

    client = make_client()
    row = InfraResult("freshness", "stale: the last check ran 3 h ago", "dynamic-dns", "fail")
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=[]),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[row]) as probe,
    ):
        body = client.get("/health/infrastructure").json()
    assert [c["role"] for c in body["checks"]] == ["dynamic-dns"]
    assert body["healthy"] is False
    assert probe.call_args.kwargs.get("record", False) is False


def test_health_infrastructure_runs_the_dynamic_dns_lookups_beside_the_catalog_probes(tmp_path: Path) -> None:
    import threading

    from tests.python.infra_fixtures import make_home

    client = make_client()
    started = threading.Event()
    seen_during_catalog: list[bool] = []

    def catalog_probe(*args, **kwargs):
        seen_during_catalog.append(started.wait(timeout=5))
        return []

    def dynamic_probe(*args, **kwargs):
        started.set()
        return []

    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch("app.api.catalog_health_routes.probe_catalog", side_effect=catalog_probe),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", side_effect=dynamic_probe),
    ):
        assert client.get("/health/infrastructure").status_code == 200
    assert seen_during_catalog == [True]


def test_health_infrastructure_includes_the_remote_probes(tmp_path: Path) -> None:
    from app.infra_probes import InfraResult
    from tests.python.infra_fixtures import make_home

    client = make_client()
    remote = [InfraResult("tcp:gateway", "accepted", "remote", "ok")]
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=[]),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
        patch("app.api.catalog_health_routes.probe_remote", return_value=remote) as probe,
    ):
        body = client.get("/health/infrastructure").json()
    assert [c["address"] for c in body["checks"]] == ["tcp:gateway"]
    assert probe.call_args.kwargs["budget"] == 40.0


def test_the_infrastructure_page_includes_the_rpz_provision_results(tmp_path) -> None:
    from app.infra_probes import InfraResult
    from tests.python.infra_fixtures import make_home

    client = make_client()
    finding = InfraResult("rpz-directory", "mode is 0700, want 2755", "rpz-provision", "fail")
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=[]),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_rpz_provision", return_value=[finding]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
    ):
        body = client.get("/health/infrastructure").json()
    assert body["healthy"] is False
    assert {"address": "rpz-directory", "detail": finding.detail, "role": "rpz-provision", "status": "fail"} in body[
        "checks"
    ]


def test_the_infrastructure_page_includes_the_host_resource_rows_and_does_not_record(tmp_path) -> None:
    from app.infra_probes import InfraResult
    from tests.python.infra_fixtures import make_home

    client = make_client()
    row = InfraResult("disk:/", "201.0 MB free of 30.0 GB (0.7%)", "host-resources", "fail")
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path)),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=[]),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
        patch("app.api.catalog_health_routes.probe_host_resources", return_value=[row]) as probe,
    ):
        body = client.get("/health/infrastructure").json()
    assert body["healthy"] is False
    assert {"address": "disk:/", "detail": row.detail, "role": "host-resources", "status": "fail"} in body["checks"]
    # The page only looks: the counters are written by the scheduled pass alone.
    assert not probe.call_args.kwargs.get("record")
