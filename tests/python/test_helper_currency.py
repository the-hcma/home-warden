"""Offline checks that a privileged helper older than the checkout is caught before a deploy (home-warden#417)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
SETUP_SERVICE = SCRIPTS / "setup-service"
HELPER_NAMES = ("deploy-stage", "host-guard", "nginx-pid")
LIB_NAMES = ("config-fingerprint", "host-guard", "nginx-conf-statements", "nginx-pid", "service-group", "timestamp")
RELOAD_NAMES = ("nginx-test-and-reload", "pdns-test-and-reload")


def _function(name: str) -> str:
    """The text of one top-level function of setup-service, so it can run without the rest of the installer."""
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", SETUP_SERVICE.read_text(), re.S | re.M)
    assert match, name
    return match.group(0)


def _install(installed: Path, script_dir: Path) -> None:
    """Lay out `installed` the way --install-sudoers does, from `script_dir`."""
    (installed / "lib").mkdir(parents=True)
    for name in HELPER_NAMES:
        shutil.copy(script_dir / "lib" / name, installed / name)
    for name in RELOAD_NAMES:
        shutil.copy(script_dir / name, installed / name)
    for name in LIB_NAMES:
        shutil.copy(script_dir / "lib" / name, installed / "lib" / name)
    rendered = _run(installed, script_dir, "render_deploy_helper")
    (installed / "setup-service-apply").write_text(rendered.stdout.rstrip("\n") + "\n")
    preview = _run(installed, script_dir, "render_preview_helper")
    (installed.parent / "preview-helper").write_text(preview.stdout.rstrip("\n") + "\n")


def _run(installed: Path, script_dir: Path, command: str) -> subprocess.CompletedProcess[str]:
    script = f"""set -euo pipefail
source "{SCRIPTS / "lib" / "helper-currency"}"
owner_home=/home/example-operator
installed_host_guard="{installed}/host-guard"
installed_deploy_stage_lib="{installed}/deploy-stage"
installed_nginx_pid_lib="{installed}/nginx-pid"
deploy_stage_path_dest=/usr/local/etc/home-warden-deploy-stage
deploy_helper_source="{script_dir}/setup-service-apply"
preview_helper_source="{script_dir}/nginx-test-candidate"
preview_helper_dest="{installed.parent}/preview-helper"
preview_conf_path_dest=/usr/local/etc/home-warden-preview-conf-path
installed_host_guard_dir="{installed}"
script_dir="{script_dir}"
{_function("render_deploy_helper")}
{_function("render_preview_helper")}
{_function("require_current_helpers")}
{command}
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)


@pytest.fixture
def installed(tmp_path: Path) -> Path:
    target = tmp_path / "libexec"
    _install(target, SCRIPTS)
    return target


def test_a_current_helper_passes_and_prints_nothing(installed: Path) -> None:
    result = _run(installed, SCRIPTS, "require_current_helpers")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "" and result.stderr == ""


def test_an_older_deploy_stage_library_fails_fast_and_names_the_install_command(installed: Path) -> None:
    (installed / "deploy-stage").write_text("# an older copy\n")
    result = _run(installed, SCRIPTS, "require_current_helpers")
    assert result.returncode == 1
    lines = result.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith("ERROR: HELPER_STALE ")
    assert f"{installed}/deploy-stage" in lines[0]
    assert "./scripts/setup-service --install-sudoers" in lines[0]


def test_an_older_rendered_helper_is_stale_but_host_values_alone_are_not(installed: Path) -> None:
    helper = installed / "setup-service-apply"
    assert "example-operator" in helper.read_text()  # the installer's host values are in the installed copy
    assert _run(installed, SCRIPTS, "require_current_helpers").returncode == 0
    helper.write_text(helper.read_text() + "# extra line from an older checkout\n")
    result = _run(installed, SCRIPTS, "require_current_helpers")
    assert result.returncode == 1 and f"{installed}/setup-service-apply" in result.stderr


def test_every_file_the_installer_writes_for_the_helper_is_compared(installed: Path) -> None:
    for relative in (
        "host-guard",
        "nginx-pid",
        "nginx-test-and-reload",
        "pdns-test-and-reload",
        "lib/timestamp",
        "lib/service-group",
    ):
        path = installed / relative
        original = path.read_text()
        path.write_text(original + "# drift\n")
        result = _run(installed, SCRIPTS, "require_current_helpers")
        assert result.returncode == 1 and str(path) in result.stderr, relative
        path.write_text(original)


def test_a_missing_installed_file_is_stale(installed: Path) -> None:
    (installed / "lib" / "timestamp").unlink()
    result = _run(installed, SCRIPTS, "require_current_helpers")
    assert result.returncode == 1 and f"{installed}/lib/timestamp" in result.stderr


def test_every_differing_file_is_listed_once(installed: Path) -> None:
    (installed / "deploy-stage").write_text("old\n")
    (installed / "nginx-pid").write_text("old\n")
    result = _run(installed, SCRIPTS, "require_current_helpers")
    assert result.stderr.count("deploy-stage") == 1 and result.stderr.count("nginx-pid") == 1


def test_a_checkout_that_changed_after_the_install_is_stale(installed: Path, tmp_path: Path) -> None:
    newer = tmp_path / "newer-scripts"
    shutil.copytree(SCRIPTS, newer)
    helper = newer / "setup-service-apply"
    helper.write_text(helper.read_text() + "# changed by a later commit (as #415 changed it)\n")
    result = _run(installed, newer, "require_current_helpers")
    assert result.returncode == 1 and f"{installed}/setup-service-apply" in result.stderr


def test_nothing_is_changed_by_the_check(installed: Path) -> None:
    (installed / "deploy-stage").write_text("old\n")
    before = {p: p.read_bytes() for p in installed.rglob("*") if p.is_file()}
    _run(installed, SCRIPTS, "require_current_helpers")
    assert before == {p: p.read_bytes() for p in installed.rglob("*") if p.is_file()}


def test_the_check_runs_after_the_presence_checks_and_before_any_stage_work() -> None:
    body = _function("require_unattended_deploy")
    assert body.index("require_installed_reload_scripts") < body.index("require_current_helpers")
    assert body.index("require_current_helpers") < body.index("deploy_helper_nopasswd")
    assert "require_current_helpers" not in _function("install_deploy_helper")


def test_an_older_preview_helper_is_stale(installed: Path) -> None:
    preview = installed.parent / "preview-helper"
    preview.write_text(preview.read_text() + "# older\n")
    result = _run(installed, SCRIPTS, "require_current_helpers")
    assert result.returncode == 1 and str(preview) in result.stderr


def test_a_failed_render_is_reported_as_such_not_as_a_stale_helper(installed: Path, tmp_path: Path) -> None:
    broken = tmp_path / "no-scripts"
    broken.mkdir()
    result = _run(installed, broken, "require_current_helpers")
    assert result.returncode == 1
    assert "could not render" in result.stderr and "HELPER_STALE" not in result.stderr
