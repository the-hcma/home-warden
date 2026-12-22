"""Saved infra-health alert recipient and how the scheduled pass resolves it (#405)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.catalog_health_settings import infra_alert_to
from app.infra_alert_config import (
    InfraAlertStorageError,
    load_infra_alert_to,
    load_infra_alert_to_strict,
    save_infra_alert_to,
)
from app.smtp_config import SmtpConfigUpdate, load_smtp_config, save_smtp_config


def test_a_saved_recipient_is_used_when_the_environment_is_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "home-warden"
    config_dir.mkdir()
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    save_infra_alert_to("ops@example.com", config_dir / "config.toml")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert load_infra_alert_to(config_dir / "config.toml") == "ops@example.com"
    assert infra_alert_to() == "ops@example.com"


def test_a_blank_environment_value_falls_through_to_the_saved_recipient(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "home-warden"
    config_dir.mkdir()
    save_infra_alert_to("ops@example.com", config_dir / "config.toml")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("INFRA_HEALTH_ALERT_TO", "   ")
    assert infra_alert_to() == "ops@example.com"


def test_a_non_empty_environment_value_overrides_the_saved_recipient(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "home-warden"
    config_dir.mkdir()
    save_infra_alert_to("saved@example.com", config_dir / "config.toml")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("INFRA_HEALTH_ALERT_TO", "env@example.com")
    assert infra_alert_to() == "env@example.com"


def test_the_timer_env_file_supplies_the_override_without_loading_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    save_infra_alert_to("saved@example.com", config_dir / "config.toml")
    env_dir = tmp_path / ".config"
    env_dir.mkdir()
    env_file = env_dir / "home-warden-infra-health.env"
    env_file.write_text("CATALOG_HEALTH_TIMEOUT_SEC=60\nINFRA_HEALTH_ALERT_TO=env@example.com\n")
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    timeout_before = os.environ.get("CATALOG_HEALTH_TIMEOUT_SEC")
    assert infra_alert_to() == "env@example.com"
    assert os.environ.get("CATALOG_HEALTH_TIMEOUT_SEC") == timeout_before
    monkeypatch.setenv("INFRA_HEALTH_ALERT_TO", "process@example.com")
    assert infra_alert_to() == "process@example.com"
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    env_file.write_text("INFRA_HEALTH_ALERT_TO=\n")
    assert infra_alert_to() == "saved@example.com"


def test_the_timer_env_file_decodes_systemd_quotes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    save_infra_alert_to("saved@example.com", config_dir / "config.toml")
    env_file = tmp_path / ".config" / "home-warden-infra-health.env"
    env_file.parent.mkdir()
    env_file.write_text('INFRA_HEALTH_ALERT_TO="\\"ops team\\"@example.com"\n')
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert infra_alert_to() == '"ops team"@example.com'
    env_file.write_text('INFRA_HEALTH_ALERT_TO="ops\\n@example.com"\n')
    assert infra_alert_to() == "ops\\n@example.com"
    env_file.write_text("INFRA_HEALTH_ALERT_TO='\"ops team\"@example.com'\n")
    assert infra_alert_to() == '"ops team"@example.com'


def test_saving_the_recipient_keeps_smtp_and_other_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('fqdn = "warden.example.com"\nadmin_users = ["example-operator"]\n')
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="alerts@example.com",
            host="smtp.example.com",
            mail_domain="example.com",
            password="s3cret",
            port=587,
            username="alerts",
        ),
        config,
    )
    save_infra_alert_to("ops@example.com", config)
    text = config.read_text()
    assert 'fqdn = "warden.example.com"' in text
    assert "example-operator" in text
    assert load_smtp_config(config) is not None
    assert load_infra_alert_to(config) == "ops@example.com"
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="alerts@example.com",
            host="smtp.example.com",
            mail_domain="example.com",
            password=None,
            port=587,
            username="alerts",
        ),
        config,
    )
    assert load_infra_alert_to(config) == "ops@example.com"


def test_an_empty_save_clears_the_recipient(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    save_infra_alert_to("ops@example.com", config)
    assert save_infra_alert_to("", config) is None
    assert load_infra_alert_to(config) is None
    assert "[infra_health]" not in config.read_text()


def test_save_rejects_a_display_name_recipient(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="bare alert recipient"):
        save_infra_alert_to("Ops <ops@example.com>", tmp_path / "config.toml")


def test_strict_load_fails_when_the_config_cannot_be_read(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text("fqdn = warden.example.com\n")
    with pytest.raises(InfraAlertStorageError, match="unknown"):
        load_infra_alert_to_strict(config)
    assert load_infra_alert_to(config) is None


def test_strict_load_rejects_a_mistyped_recipient(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[infra_health]\nalert_to = "Ops <ops@example.com>"\n')
    with pytest.raises(InfraAlertStorageError, match="bare mailbox"):
        load_infra_alert_to_strict(config)
    assert load_infra_alert_to(config) is None
