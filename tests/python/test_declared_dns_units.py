"""The declared public DNS units and the setup-service wiring that enables them with dns/external.yml (#331)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SERVICE = (REPO / "etc" / "systemd" / "home-warden-declared-dns.service").read_text()
PATH = (REPO / "etc" / "systemd" / "home-warden-declared-dns.path").read_text()
TIMER = (REPO / "etc" / "systemd" / "home-warden-declared-dns.timer").read_text()
SETUP = (REPO / "scripts" / "setup-service").read_text()


def _placeholders(text: str) -> set[str]:
    return set(re.findall(r"@@([A-Z_]+)@@", text))


def test_every_placeholder_of_the_units_is_one_setup_service_expands() -> None:
    expanded = set(re.findall(r"s\|@@([A-Z_]+)@@\|", SETUP))
    # Comments may mention @@PLACEHOLDER@@ as the convention name; ignore that.
    used = (_placeholders(SERVICE) | _placeholders(PATH) | _placeholders(TIMER)) - {"PLACEHOLDER"}
    assert used <= expanded


def test_the_service_runs_declared_dns_sync_wrapper() -> None:
    exec_start = next(line for line in SERVICE.splitlines() if line.startswith("ExecStart="))
    assert exec_start == 'ExecStart="@@REPO_DIR@@/scripts/declared-dns-sync" "@@DECLARED_DNS_FILE@@"'
    assert "--apply-dns" not in exec_start
    assert "Type=oneshot" in SERVICE and not re.search(r"^\[Install\]$", SERVICE, re.M)
    wrapper = (REPO / "scripts" / "declared-dns-sync").read_text()
    assert "--require-committed" in wrapper and "status --porcelain" in wrapper


def test_the_service_loads_certbot_credentials_then_its_own_env() -> None:
    env_files = [line for line in SERVICE.splitlines() if line.startswith("EnvironmentFile=")]
    assert env_files == [
        "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-certbot.env",
        "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-declared-dns.env",
    ]


def test_the_path_watches_the_file_and_its_directory() -> None:
    assert "PathModified=@@DECLARED_DNS_FILE@@" in PATH
    assert "PathModified=@@DECLARED_DNS_FILE_DIR@@" in PATH
    assert "Unit=home-warden-declared-dns.service" in PATH
    assert "WantedBy=paths.target" in PATH


def test_the_timer_matches_catalog_heal_cadence() -> None:
    assert "OnCalendar=*-*-* *:0/15:00" in TIMER
    assert "Persistent=true" in TIMER
    assert "Unit=home-warden-declared-dns.service" in TIMER
    assert "WantedBy=timers.target" in TIMER


def test_setup_service_installs_path_and_timer_when_external_yml_exists() -> None:
    assert "resolve_declared_dns_file()" in SETUP
    assert "declared_dns_enabled=1" in SETUP
    assert "systemctl enable --now home-warden-declared-dns.path" in SETUP
    assert "systemctl enable --now home-warden-declared-dns.timer" in SETUP
    for name in ("service", "path", "timer"):
        assert f'expand_unit "${{unit_template_dir}}/home-warden-declared-dns.{name}"' in SETUP


def test_the_env_example_names_mail_and_path_override() -> None:
    example = (REPO / "etc" / "home-warden-declared-dns.env.example").read_text()
    assert "DNS_SYNC_MAIL_TO" in example
    assert "DECLARED_DNS_FILE" in example
    assert "setup-service" in example


def _bash(script: str) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash
    return subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=20, check=False)


def _setup_function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", SETUP, re.S | re.M)
    assert match, f"{name} not found in setup-service"
    return match.group(0)


@pytest.mark.parametrize(
    ("files", "declared_env", "wired"),
    [
        (["dns/external.yml"], "", True),
        (["dns/zones.yml"], "", False),
        ([], "", False),
        ([], "/override/external.yml", True),
    ],
)
def test_the_wiring_is_opt_in_on_external_yml_or_override(
    tmp_path: Path, files: list[str], declared_env: str, wired: bool
) -> None:
    for name in files:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x\n")
    override = declared_env or ""
    script = (
        f'home_repo_dir="{tmp_path}"\n'
        f'declared_dns_file="{override}"\n'
        f"{_setup_function('resolve_declared_dns_file')}\n"
        "resolve_declared_dns_file\n"
    )
    assert (_bash(script).returncode == 0) is wired


def test_an_unused_declared_file_never_reaches_the_sed_that_renders_every_unit() -> None:
    assert "s|@@DECLARED_DNS_FILE@@|${declared_unit_dns_file}|g" in SETUP
    assert 'declared_unit_dns_file="${declared_dns_file}"' in SETUP
    assert re.search(r'^declared_unit_dns_file=""$', SETUP, re.M)


def test_catalog_heal_timer_still_never_passes_apply_dns() -> None:
    heal = (REPO / "etc" / "systemd" / "home-warden-catalog-heal.service").read_text()
    exec_start = next(line for line in heal.splitlines() if line.startswith("ExecStart="))
    assert "--apply-cert" in exec_start and "--apply-dns" not in exec_start
