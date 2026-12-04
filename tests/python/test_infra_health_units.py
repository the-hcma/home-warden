"""The infrastructure-check units and the setup-service wiring that enables them with a `home` checkout (#276)."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SERVICE = (REPO / "etc" / "systemd" / "home-warden-infra-health.service").read_text()
TIMER = (REPO / "etc" / "systemd" / "home-warden-infra-health.timer").read_text()
SETUP = (REPO / "scripts" / "setup-service").read_text()


def _placeholders(text: str) -> set[str]:
    return set(re.findall(r"@@([A-Z_]+)@@", text))


def test_every_placeholder_of_the_units_is_one_setup_service_expands() -> None:
    expanded = set(re.findall(r"s\|@@([A-Z_]+)@@\|", SETUP))
    assert _placeholders(SERVICE) | _placeholders(TIMER) <= expanded


def test_the_service_runs_the_alert_pass_and_treats_a_failed_probe_as_success() -> None:
    assert re.search(r"^ExecStart=@@REPO_DIR@@/scripts/infra-health-check --alert$", SERVICE, re.M)
    assert re.search(r"^SuccessExitStatus=1$", SERVICE, re.M)
    assert "Type=oneshot" in SERVICE and not re.search(r"^\[Install\]$", SERVICE, re.M)


def test_the_service_gets_the_home_checkout_and_the_smtp_settings_home() -> None:
    assert 'Environment="HOME_REPO_DIR=@@HOME_REPO_DIR@@"' in SERVICE
    assert 'Environment="XDG_CONFIG_HOME=@@XDG_CONFIG_HOME@@"' in SERVICE
    assert "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-infra-health.env" in SERVICE


def test_the_timer_starts_the_service_and_is_installed_by_the_timers_target() -> None:
    assert "Unit=home-warden-infra-health.service" in TIMER
    assert "WantedBy=timers.target" in TIMER and "Persistent=true" in TIMER


def test_setup_service_installs_the_units_only_when_home_has_zones_or_dhcp() -> None:
    assert re.search(r'resolve_home_repo_dir\(\) \{\n  if \[\[ -f "\$\{home_repo_dir\}/dns/zones.yml" \|\|', SETUP)
    assert "infra_health_enabled=1" in SETUP
    assert "systemctl enable --now home-warden-infra-health.timer" in SETUP
    for name in ("service", "timer"):
        assert f'expand_unit "${{unit_template_dir}}/home-warden-infra-health.{name}"' in SETUP


def test_the_unit_environment_names_are_the_ones_the_app_reads() -> None:
    settings = (REPO / "app" / "catalog_health_settings.py").read_text()
    for name in ("HOME_REPO_DIR", "INFRA_HEALTH_ALERT_TO", "INFRA_HEALTH_RESEND_SEC", "INFRA_HEALTH_STATE_FILE"):
        assert name in settings
    example = (REPO / "etc" / "home-warden-infra-health.env.example").read_text()
    assert "INFRA_HEALTH_ALERT_TO" in example
