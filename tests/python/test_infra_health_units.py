"""The infrastructure-check units and the setup-service wiring that enables them with a `home` checkout (#276)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SERVICE = (REPO / "etc" / "systemd" / "home-warden-infra-health.service").read_text()
TIMER = (REPO / "etc" / "systemd" / "home-warden-infra-health.timer").read_text()
SETUP = (REPO / "scripts" / "setup-service").read_text()
HELPER = (REPO / "scripts" / "setup-service-apply").read_text()


def _placeholders(text: str) -> set[str]:
    return set(re.findall(r"@@([A-Z_]+)@@", text))


def test_every_placeholder_of_the_units_is_one_setup_service_expands() -> None:
    expanded = set(re.findall(r"s\|@@([A-Z_]+)@@\|", SETUP))
    assert _placeholders(SERVICE) | _placeholders(TIMER) <= expanded


def test_the_service_runs_the_alert_pass_and_a_failed_probe_fails_the_unit() -> None:
    assert re.search(r"^ExecStart=@@REPO_DIR@@/scripts/infra-health-check --alert$", SERVICE, re.M)
    assert not re.search(r"^SuccessExitStatus=", SERVICE, re.M)
    assert "Type=oneshot" in SERVICE and not re.search(r"^\[Install\]$", SERVICE, re.M)


def test_the_service_gets_the_home_checkout_and_the_smtp_settings_home() -> None:
    assert 'Environment="HOME_REPO_DIR=@@HOME_REPO_DIR@@"' in SERVICE
    assert 'Environment="XDG_CONFIG_HOME=@@XDG_CONFIG_HOME@@"' in SERVICE
    assert "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-infra-health.env" in SERVICE
    assert "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-rpz-feeds.env" in SERVICE
    assert "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-host-resources.env" in SERVICE


def test_the_service_quotes_the_scratch_dir_and_leaves_the_probes_time_to_finish() -> None:
    assert 'Environment="SCRATCH_DIR=@@SCRATCH_DIR@@"' in SERVICE
    assert not re.search(r"^Environment=SCRATCH_DIR=", SERVICE, re.M)
    match = re.search(r"^TimeoutStartSec=(\d+)min$", SERVICE, re.M)
    assert match and int(match.group(1)) >= 30


def test_the_timer_starts_the_service_and_is_installed_by_the_timers_target() -> None:
    assert "Unit=home-warden-infra-health.service" in TIMER
    assert "WantedBy=timers.target" in TIMER and "Persistent=true" in TIMER


def test_setup_service_installs_the_units_only_when_home_has_zones_or_dhcp() -> None:
    assert re.search(r'resolve_home_repo_dir\(\) \{\n  if \[\[ -f "\$\{home_repo_dir\}/dns/zones.yml" \|\|', SETUP)
    assert "infra_health_enabled=1" in SETUP
    assert "systemctl enable --now home-warden-infra-health.timer" in HELPER
    for name in ("service", "timer"):
        assert f'expand_unit "${{unit_template_dir}}/home-warden-infra-health.{name}"' in SETUP


def test_the_unit_environment_names_are_the_ones_the_app_reads() -> None:
    settings = (REPO / "app" / "catalog_health_settings.py").read_text()
    for name in ("HOME_REPO_DIR", "INFRA_HEALTH_ALERT_TO", "INFRA_HEALTH_RESEND_SEC", "INFRA_HEALTH_STATE_FILE"):
        assert name in settings
    example = (REPO / "etc" / "home-warden-infra-health.env.example").read_text()
    assert "INFRA_HEALTH_ALERT_TO" in example
    assert "Settings page" in example
    assert "alert_to" in (REPO / "app" / "infra_alert_config.py").read_text()


def _bash(script: str, *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash
    return subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=20, env=env, check=False)


def _setup_function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", SETUP, re.S | re.M)
    assert match, f"{name} not found in setup-service"
    return match.group(0)


@pytest.mark.parametrize(
    ("files", "wired"),
    [(["dns/zones.yml"], True), (["dhcp/dhcpd.conf"], True), (["README.md"], False), ([], False)],
)
def test_the_wiring_is_opt_in_on_what_the_home_checkout_declares(tmp_path: Path, files: list[str], wired: bool) -> None:
    for name in files:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x\n")
    script = f'home_repo_dir="{tmp_path}"\n{_setup_function("resolve_home_repo_dir")}\nresolve_home_repo_dir\n'
    assert (_bash(script).returncode == 0) is wired


def test_a_relative_home_repo_dir_becomes_the_same_absolute_path_everywhere(tmp_path: Path) -> None:
    line = next(entry for entry in SETUP.splitlines() if entry.startswith("home_repo_dir=") and "realpath" in entry)
    assert "readonly home_repo_dir" in SETUP
    (tmp_path / "house").mkdir()
    result = _bash(
        f'HOME=/h\n{line}\nprintf "%s" "$home_repo_dir"',
        env={"PATH": os.environ["PATH"], "HOME": "/h", "HOME_REPO_DIR": "house"},
    )
    assert Path(result.stdout).is_absolute()


def test_an_unused_home_repo_dir_never_reaches_the_sed_that_renders_every_unit() -> None:
    assert "s|@@HOME_REPO_DIR@@|${infra_unit_home_repo_dir}|g" in SETUP
    assert 'infra_unit_home_repo_dir="${home_repo_dir}"' in SETUP
    assert re.search(r'^infra_unit_home_repo_dir=""$', SETUP, re.M)


def test_the_wrapper_exits_2_not_1_when_uv_is_missing(tmp_path: Path) -> None:
    for tool in ("bash", "dirname"):  # what the wrapper needs, and nothing else: no uv
        found = shutil.which(tool)
        assert found
        (tmp_path / tool).symlink_to(found)
    result = subprocess.run(
        [str(REPO / "scripts" / "infra-health-check")],
        capture_output=True,
        text=True,
        timeout=20,
        env={"PATH": str(tmp_path), "HOME": str(tmp_path)},
        check=False,
    )
    assert result.returncode == 2 and "install uv" in result.stderr


def test_setup_service_refuses_the_infra_timer_when_uv_is_not_where_the_unit_looks() -> None:
    block = SETUP[SETUP.index("if ((infra_health_enabled)); then\n    if [[ ! -f") :]
    block = block[: block.index("if ((web_ui_enabled)); then")]
    assert '[[ ! -x "${HOME}/.local/bin/uv" ]]' in block and "uv not found" in block and "missing=1" in block


def test_setup_service_refuses_the_infra_timer_when_dig_is_not_on_the_units_path() -> None:
    block = SETUP[SETUP.index("if ((infra_health_enabled)); then\n    if [[ ! -f") :]
    block = block[: block.index("if ((web_ui_enabled)); then")]
    assert "command -v dig" in block and "dig not found" in block and "missing=1" in block
    assert re.search(r'PATH="\$\{HOME\}/\.local/bin:[^"]*" command -v dig', block)
