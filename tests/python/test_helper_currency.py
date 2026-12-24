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


INSTALLER_FUNCTIONS = (
    "render_deploy_helper",
    "render_preview_helper",
    "install_host_guard_library",
    "install_deploy_libraries",
    "install_reload_scripts",
    "install_deploy_helper",
    "install_preview_helper",
)


def _function(name: str) -> str:
    """The text of one top-level function of setup-service, so it can run without the rest of the installer."""
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", SETUP_SERVICE.read_text(), re.S | re.M)
    assert match, name
    return match.group(0)


def _run(installed: Path, script_dir: Path, command: str) -> subprocess.CompletedProcess[str]:
    """Run `command` with the installer's own functions loaded and `sudo` replaced by a plain, unprivileged install."""
    script = f"""set -euo pipefail
source "{SCRIPTS / "lib" / "helper-currency"}"
dry_run=0
owner_home=/home/example-operator
installed_host_guard_dir="{installed}"
installed_host_guard="{installed}/host-guard"
installed_deploy_stage_lib="{installed}/deploy-stage"
installed_nginx_pid_lib="{installed}/nginx-pid"
deploy_helper_dest="{installed}/setup-service-apply"
deploy_helper_source="{script_dir}/setup-service-apply"
deploy_stage_path_dest=/usr/local/etc/home-warden-deploy-stage
preview_helper_source="{script_dir}/nginx-test-candidate"
preview_helper_dest="{installed.parent}/preview-helper"
preview_conf_path_dest=/usr/local/etc/home-warden-preview-conf-path
script_dir="{script_dir}"
run() {{ "$@"; }}
sudo() {{
  local args=()
  while (($#)); do
    case "$1" in
      -o | -g | -m) shift 2 ;;
      *) args+=("$1"); shift ;;
    esac
  done
  "${{args[@]}}"
}}
{"".join(_function(name) for name in INSTALLER_FUNCTIONS)}
{_function("require_current_helpers")}
{command}
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)


def _install(installed: Path, script_dir: Path) -> None:
    """Lay out `installed` by running the installer's own functions, so no list of names is repeated here."""
    result = _run(installed, script_dir, "; ".join(INSTALLER_FUNCTIONS[2:]))
    assert result.returncode == 0, result.stderr


def _installed_files(installed: Path) -> list[Path]:
    return [*sorted(p for p in installed.rglob("*") if p.is_file()), installed.parent / "preview-helper"]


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


def test_every_file_the_installer_writes_is_compared(installed: Path) -> None:
    files = _installed_files(installed)
    assert len(files) == 13  # the helper, its libraries, the reload scripts and the preview helper
    for path in files:
        original = path.read_text()
        path.write_text(original + "# drift\n")
        result = _run(installed, SCRIPTS, "require_current_helpers")
        assert result.returncode == 1 and str(path) in result.stderr, path
        path.write_text(original)
    assert _run(installed, SCRIPTS, "require_current_helpers").returncode == 0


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


def test_the_check_runs_under_the_transaction_lock_before_any_stage_work() -> None:
    main = _function("main")
    assert "require_current_helpers" not in _function("require_unattended_deploy")
    assert main.index("acquire_deploy_transaction_lock\n  trap release_deploy_transaction_lock EXIT\n  # --install") < (
        main.index("require_current_helpers")
    )
    assert main.index("require_current_helpers") < main.index("recover_leftover_frozen_deploy")
    assert main.index("require_current_helpers") < main.index("prepare_scratch")
    assert "install_sudoers)) && ((!dry_run" in main.replace("!install_sudoers", "install_sudoers")


def test_an_unreadable_checkout_file_is_a_comparison_error_not_a_stale_helper(installed: Path, tmp_path: Path) -> None:
    broken = tmp_path / "scripts-copy"
    shutil.copytree(SCRIPTS, broken)
    (broken / "lib" / "timestamp").unlink()
    result = _run(installed, broken, "require_current_helpers")
    assert result.returncode == 1
    assert "could not compare" in result.stderr and "HELPER_STALE" not in result.stderr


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
