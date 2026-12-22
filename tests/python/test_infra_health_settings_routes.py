"""Tests for app.api.infra_health_settings_routes."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.infra_alert_config import load_infra_alert_to, save_infra_alert_to


def _allow_all(username: str, password: str) -> bool:
    return True


def make_client() -> TestClient:
    client = TestClient(
        create_app(authenticate_user=_allow_all, session_secret="test-session-secret"),
        base_url="https://testserver",
    )
    login = client.post("/auth/login", json={"username": "tester", "password": "irrelevant"})
    assert login.status_code == 200
    return client


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("get", "/settings/infra-health", None),
        ("put", "/settings/infra-health", {"alert_to": "ops@example.com"}),
    ],
)
def test_infra_health_settings_routes_require_session(method: str, path: str, payload: dict[str, str] | None) -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    request = getattr(client, method)
    response = request(path, json=payload) if payload is not None else request(path)
    assert response.status_code == 401


def test_get_effective_recipient_uses_the_loaded_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / "config.toml"
    save_infra_alert_to("ops@example.com", config)
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=config),
        patch("app.catalog_health_settings.load_infra_alert_to", return_value="later@example.com"),
    ):
        response = client.get("/settings/infra-health")
    assert response.status_code == 200
    assert response.json() == {
        "alert_to": "ops@example.com",
        "effective_alert_to": "ops@example.com",
        "environment_overrides": False,
    }


def test_get_reports_no_recipient_when_nothing_is_saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=tmp_path / "config.toml"),
    ):
        response = client.get("/settings/infra-health")
    assert response.status_code == 200
    assert response.json() == {"alert_to": "", "effective_alert_to": "", "environment_overrides": False}


def test_put_saves_the_recipient_and_get_returns_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / "config.toml"
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=config),
    ):
        saved = client.put("/settings/infra-health", json={"alert_to": "ops@example.com"})
        loaded = client.get("/settings/infra-health")
    assert saved.status_code == 200
    assert saved.json()["alert_to"] == "ops@example.com"
    assert saved.json()["effective_alert_to"] == "ops@example.com"
    assert loaded.json() == saved.json()
    assert load_infra_alert_to(config) == "ops@example.com"


def test_put_clears_the_saved_recipient(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / "config.toml"
    save_infra_alert_to("ops@example.com", config)
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=config),
    ):
        cleared = client.put("/settings/infra-health", json={"alert_to": ""})
        loaded = client.get("/settings/infra-health")
    assert cleared.status_code == 200
    assert cleared.json() == {"alert_to": "", "effective_alert_to": "", "environment_overrides": False}
    assert loaded.json() == cleared.json()
    assert load_infra_alert_to(config) is None


def test_put_rejects_a_display_name_recipient(tmp_path: Path) -> None:
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=tmp_path / "config.toml"),
    ):
        response = client.put("/settings/infra-health", json={"alert_to": "Ops <ops@example.com>"})
    assert response.status_code == 422
    assert response.json()["detail"] == "Expected a bare alert recipient"
    assert "Ops" not in response.text
    assert "ops@example.com" not in response.text


def test_put_reports_an_unreadable_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text("fqdn = warden.example.com\n")
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=config),
    ):
        response = client.put("/settings/infra-health", json={"alert_to": "ops@example.com"})
    assert response.status_code == 409
    assert config.read_text() == "fqdn = warden.example.com\n"


def test_get_reports_an_unreadable_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text("fqdn = warden.example.com\n")
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=config),
    ):
        response = client.get("/settings/infra-health")
    assert response.status_code == 500
    assert "unknown" in response.json()["detail"]


def test_get_reports_the_timer_env_file_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / "config.toml"
    save_infra_alert_to("saved@example.com", config)
    env_dir = tmp_path / ".config"
    env_dir.mkdir()
    (env_dir / "home-warden-infra-health.env").write_text(
        "CATALOG_HEALTH_TIMEOUT_SEC=60\nINFRA_HEALTH_ALERT_TO=env@example.com\n"
    )
    timeout_before = os.environ.get("CATALOG_HEALTH_TIMEOUT_SEC")
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=config),
    ):
        response = client.get("/settings/infra-health")
    assert response.status_code == 200
    assert response.json() == {
        "alert_to": "saved@example.com",
        "effective_alert_to": "env@example.com",
        "environment_overrides": True,
    }
    assert os.environ.get("CATALOG_HEALTH_TIMEOUT_SEC") == timeout_before


def test_get_shows_when_the_environment_overrides_the_saved_recipient(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.toml"
    save_infra_alert_to("saved@example.com", config)
    monkeypatch.setenv("INFRA_HEALTH_ALERT_TO", "env@example.com")
    client = make_client()
    with (
        patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=True),
        patch("app.infra_alert_config.config_path", return_value=config),
    ):
        response = client.get("/settings/infra-health")
    assert response.status_code == 200
    assert response.json() == {
        "alert_to": "saved@example.com",
        "effective_alert_to": "env@example.com",
        "environment_overrides": True,
    }


def test_infra_health_settings_host_guard_refused() -> None:
    client = make_client()
    with patch("app.api.infra_health_settings_routes.enforce_host_guard", return_value=False):
        response = client.get("/settings/infra-health")
    assert response.status_code == 503
