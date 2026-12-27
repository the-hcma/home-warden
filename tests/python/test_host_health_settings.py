"""Host resource alarm settings (#445): defaults, saved values, environment overrides, validation and the routes."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.host_health_config import (
    DEFAULTS,
    HostHealthSettings,
    HostHealthStorageError,
    flat_values,
    host_alert_to,
    load_host_health_settings,
    save_host_health_settings,
    validate,
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith(("HOST_DISK_", "HOST_CPU_", "HOST_NETWORK_", "HOST_RESEND_", "HOST_HEALTH_")):
            monkeypatch.delenv(name)
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)


def test_the_defaults_are_the_ones_asked_for(tmp_path: Path) -> None:
    settings = load_host_health_settings(tmp_path / "config.toml")
    assert settings.disk == (90.0, 95.0, 99.0)
    assert settings.resend == (86400.0, 43200.0, 3600.0)  # daily, twice a day, hourly
    assert settings.cpu == DEFAULTS["cpu"] and settings.network == DEFAULTS["network"]
    assert settings.alert_to is None and settings.problem is None


def test_saved_values_and_the_recipient_round_trip_and_keep_other_keys(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('admin_users = ["alice"]\n\n[infra_health]\nalert_to = "ops@example.test"\n')
    values = flat_values(HostHealthSettings())
    values.update(disk_warning=80, disk_high=90, disk_critical=98, resend_critical=1800)
    saved = save_host_health_settings(values, "host@example.test", path)
    assert saved.disk == (80.0, 90.0, 98.0) and saved.resend[2] == 1800.0
    assert saved.alert_to == "host@example.test"
    text = path.read_text()
    assert 'admin_users = ["alice"]' in text and 'alert_to = "ops@example.test"' in text
    assert load_host_health_settings(path).disk == (80.0, 90.0, 98.0)
    cleared = save_host_health_settings(values, "", path)
    assert cleared.alert_to is None


def test_an_environment_variable_overrides_a_saved_value(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.toml"
    save_host_health_settings(flat_values(HostHealthSettings()), "", path)
    monkeypatch.setenv("HOST_DISK_WARNING", "85")
    monkeypatch.setenv("HOST_HEALTH_ALERT_TO", "env@example.test")
    settings = load_host_health_settings(path)
    assert settings.disk[0] == 85.0 and settings.alert_to == "env@example.test"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"disk_warning": 96}, "must rise"),
        ({"disk_critical": 101}, "above 100"),
        ({"cpu_high": 1.0}, "must rise"),
        ({"network_warning": 0}, "above zero"),
        ({"resend_critical": 90000}, "must not grow"),
        ({"network_passes": 0}, "at least 1"),
        ({"network_passes": 1.5}, "whole number"),
        ({"disk_high": float("nan")}, "above zero"),
    ],
)
def test_nonsense_settings_are_refused(change: dict[str, float], message: str) -> None:
    values = flat_values(HostHealthSettings())
    values.update(change)
    assert message in (validate(values) or "")


def test_a_saved_nonsense_value_is_a_problem_and_the_defaults_stay(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("[host_health]\ndisk_warning = 99.5\n")
    lenient = load_host_health_settings(path)
    assert lenient.disk == DEFAULTS["disk"] and "not used" in (lenient.problem or "")
    with pytest.raises(HostHealthStorageError):
        load_host_health_settings(path, strict=True)


def test_a_mistyped_saved_value_is_a_problem_not_a_silent_default(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('[host_health]\ndisk_warning = "ninety"\n')
    assert "above zero" in (load_host_health_settings(path).problem or "")


def test_saving_refuses_nonsense_and_a_bad_recipient(tmp_path: Path) -> None:
    values = flat_values(HostHealthSettings())
    with pytest.raises(ValueError, match="bare alert recipient"):
        save_host_health_settings(values, "Ops <ops@example.test>", tmp_path / "c.toml")
    values["disk_warning"] = 99.9
    with pytest.raises(ValueError, match="must rise"):
        save_host_health_settings(values, "", tmp_path / "c.toml")
    assert not (tmp_path / "c.toml").exists()


def test_the_recipient_falls_back_to_the_infrastructure_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.host_health_config.infra_alert_to", lambda: "infra@example.test")
    assert host_alert_to(HostHealthSettings()) == "infra@example.test"
    assert host_alert_to(HostHealthSettings(alert_to="host@example.test")) == "host@example.test"


def _client() -> TestClient:
    client = TestClient(
        create_app(authenticate_user=lambda u, p: True, session_secret="test-session-secret"),
        base_url="https://testserver",
    )
    assert client.post("/auth/login", json={"username": "tester", "password": "x"}).status_code == 200
    return client


def test_the_routes_require_a_session() -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    assert client.get("/settings/host-health").status_code == 401
    assert client.put("/settings/host-health", json={}).status_code == 401


def test_get_and_put_round_trip_and_refuse_nonsense(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    client = _client()
    with (
        patch("app.api.host_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.host_health_config.config_path", return_value=config),
        patch("app.api.host_health_settings_routes.infra_alert_to", return_value="infra@example.test"),
    ):
        first = client.get("/settings/host-health").json()
        assert first["disk_warning"] == 90 and first["resend_critical"] == 3600
        assert first["alert_to"] == "" and first["effective_alert_to"] == "infra@example.test"
        body = {**{k: v for k, v in first.items() if k not in ("effective_alert_to", "environment_overrides")}}
        body.update(alert_to="host@example.test", disk_warning=80)
        saved = client.put("/settings/host-health", json=body)
        assert saved.status_code == 200
        assert saved.json()["disk_warning"] == 80 and saved.json()["effective_alert_to"] == "host@example.test"
        body["disk_warning"] = 99.5
        refused = client.put("/settings/host-health", json=body)
        assert refused.status_code == 422 and "must rise" in refused.json()["detail"]
        assert client.get("/settings/host-health").json()["disk_warning"] == 80


def test_the_routes_refuse_a_host_that_is_not_the_designated_one() -> None:
    client = _client()
    with patch("app.api.host_health_settings_routes.enforce_host_guard", return_value=False):
        assert client.get("/settings/host-health").status_code == 503


def test_nan_or_infinite_passes_is_a_problem_not_a_crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOST_NETWORK_PASSES", "nan")
    settings = load_host_health_settings(tmp_path / "missing.toml")
    assert "network_passes" in (settings.problem or "") and settings.network_passes == 3
    monkeypatch.setenv("HOST_NETWORK_PASSES", "inf")
    assert "network_passes" in (load_host_health_settings(tmp_path / "missing.toml").problem or "")


def test_an_unreadable_saved_file_is_a_problem_in_the_lenient_read(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("this is = = not toml")
    lenient = load_host_health_settings(path)
    assert lenient.disk == DEFAULTS["disk"] and "cannot be read" in (lenient.problem or "")
    with pytest.raises(HostHealthStorageError):
        load_host_health_settings(path, strict=True)


def test_the_form_shows_saved_values_not_the_environment_ones(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.toml"
    save_host_health_settings(flat_values(HostHealthSettings()), "saved@example.test", path)
    monkeypatch.setenv("HOST_DISK_WARNING", "85")
    monkeypatch.setenv("HOST_HEALTH_ALERT_TO", "env@example.test")
    saved = load_host_health_settings(path, strict=True, use_env=False)
    assert saved.disk[0] == 90.0 and saved.alert_to == "saved@example.test"
    assert load_host_health_settings(path).disk[0] == 85.0


def test_a_malformed_table_or_recipient_is_a_problem_in_the_lenient_read(tmp_path: Path) -> None:
    table = tmp_path / "a.toml"
    table.write_text('host_health = "bad"\n')
    assert "must be a table" in (load_host_health_settings(table).problem or "")
    mailbox = tmp_path / "b.toml"
    mailbox.write_text('[host_health]\nalert_to = "Not A <Mailbox>"\n')
    assert "bare mailbox" in (load_host_health_settings(mailbox).problem or "")
    with pytest.raises(HostHealthStorageError):
        load_host_health_settings(mailbox, strict=True)


def test_a_valid_environment_recipient_survives_a_malformed_saved_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "config.toml"
    path.write_text('host_health = "bad"\n')
    monkeypatch.setenv("HOST_HEALTH_ALERT_TO", "env@example.test")
    settings = load_host_health_settings(path)
    assert settings.alert_to == "env@example.test" and "must be a table" in (settings.problem or "")
