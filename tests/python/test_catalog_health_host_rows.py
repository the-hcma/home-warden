"""The infrastructure page's host resource rows (#443, #445): inclusion, no recording, and the next alarm time."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from tests.python.test_catalog_health_routes import make_client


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


def test_infrastructure_route_adds_the_next_alarm_time_of_a_mailed_host_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from app.infra_host_resources import HostResult
    from tests.python.infra_fixtures import make_home

    state = tmp_path / "state.json"
    state.write_text(json.dumps({"host-resources:disk:/": {"last_status": "bad", "last_alert_epoch": 5000.0}}))
    monkeypatch.setenv("INFRA_HEALTH_STATE_FILE", str(state))
    row = HostResult("disk:/", "critical", "host-resources", "fail", level="critical", resend_seconds=3600.0)
    client = make_client()
    with (
        patch("app.api.catalog_health_routes.enforce_host_guard", return_value=True),
        patch("app.api.catalog_health_routes.home_repo_dir", return_value=make_home(tmp_path / "home")),
        patch("app.api.catalog_health_routes.probe_catalog", return_value=[]),
        patch("app.api.catalog_health_routes.probe_rpz_feeds", return_value=[]),
        patch("app.api.catalog_health_routes.probe_dynamic_dns", return_value=[]),
        patch("app.api.catalog_health_routes.probe_host_resources", return_value=[row]),
    ):
        body = client.get("/health/infrastructure").json()
    check = next(c for c in body["checks"] if c["address"] == "disk:/")
    assert check["next_alarm_epoch"] == 8600.0 and check["level"] == "critical"
