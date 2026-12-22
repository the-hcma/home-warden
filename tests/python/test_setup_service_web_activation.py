"""Apply-helper checks for the web UI activation stamp."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER_SOURCE = ROOT / "scripts" / "setup-service-apply"
STAGE_LIB = ROOT / "scripts" / "lib" / "deploy-stage"


def test_a_matching_web_stamp_does_not_restart_the_web_ui(tmp_path: Path) -> None:
    result, actions = _apply_web_ui_unit(tmp_path, stamp_invocation="inv-now", running_invocation="inv-now")
    assert result.returncode == 0, result.stderr
    assert "restart" not in actions
    assert (tmp_path / "web-activation").read_text() == "commit=abc123\ninvocation=inv-now\n"


@pytest.mark.parametrize(
    "trigger",
    ["files_changed", "inactive", "on_deploy_changed", "resume_pending"],
)
def test_a_matching_web_stamp_still_restarts_when_activation_requires_it(tmp_path: Path, trigger: str) -> None:
    result, actions = _apply_web_ui_unit(
        tmp_path,
        stamp_invocation="inv-now",
        running_invocation="inv-now",
        restarted_invocation="inv-new",
        trigger=trigger,
    )
    assert result.returncode == 0, result.stderr
    assert "restart" in actions
    assert (tmp_path / "web-activation").read_text() == "commit=abc123\ninvocation=inv-new\n"


def test_a_stale_web_stamp_restarts_the_web_ui(tmp_path: Path) -> None:
    result, actions = _apply_web_ui_unit(
        tmp_path,
        stamp_invocation="inv-old",
        running_invocation="inv-current",
        restarted_invocation="inv-new",
    )
    assert result.returncode == 0, result.stderr
    assert "restart" in actions
    assert (tmp_path / "web-activation").read_text() == "commit=abc123\ninvocation=inv-new\n"


def test_a_web_stamp_for_another_commit_restarts_the_web_ui(tmp_path: Path) -> None:
    result, actions = _apply_web_ui_unit(
        tmp_path,
        stamp_commit="old456",
        stamp_invocation="inv-now",
        running_invocation="inv-now",
        restarted_invocation="inv-new",
    )
    assert result.returncode == 0, result.stderr
    assert "restart" in actions
    assert (tmp_path / "web-activation").read_text() == "commit=abc123\ninvocation=inv-new\n"


def test_web_activation_stamp_refuses_a_changed_invocation(tmp_path: Path) -> None:
    result = _write_web_activation_stamp(tmp_path, expected="inv-a", current="inv-b")
    assert result.returncode == 1
    assert "could not record the web UI activation stamp" in result.stderr
    assert not (tmp_path / "web-activation").exists()


def _apply_web_ui_unit(
    tmp_path: Path,
    *,
    stamp_invocation: str,
    running_invocation: str,
    restarted_invocation: str = "",
    stamp_commit: str = "abc123",
    trigger: str = "",
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# apply_web_ui_unit")
    end = helper.index("\napply_units() {")
    stamp = tmp_path / "web-activation"
    stamp.write_text(f"commit={stamp_commit}\ninvocation={stamp_invocation}\n")
    action_log = tmp_path / "actions"
    invocation_file = tmp_path / "invocation"
    invocation_file.write_text(f"{running_invocation}\n")
    runner = tmp_path / "apply-web-ui"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'source "{STAGE_LIB}"\n'
        f"web_activation_file={shlex.quote(str(stamp))}\n"
        f"web_ui_files_changed={1 if trigger == 'files_changed' else 0}\n"
        f"resume_pending_activation={1 if trigger == 'resume_pending' else 0}\n"
        f"action_log={shlex.quote(str(action_log))}\n"
        f"invocation_file={shlex.quote(str(invocation_file))}\n"
        f"restarted_invocation={shlex.quote(restarted_invocation or running_invocation)}\n"
        "flag() {\n"
        '  if [[ "$1" == web_ui_enabled ]]; then\n'
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == on_deploy_changed ]]; then\n'
        f"    return {0 if trigger == 'on_deploy_changed' else 1}\n"
        "  fi\n"
        "  return 1\n"
        "}\n"
        "hw_deploy_environment_value() { printf '%s\\n' abc123; }\n"
        f"{_install_stub()}"
        "systemctl() {\n"
        '  if [[ "$1" == "enable" ]]; then\n'
        "    printf '%s\\n' enable >>\"${action_log}\"\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "is-active" ]]; then\n'
        f"    return {1 if trigger == 'inactive' else 0}\n"
        "  fi\n"
        '  if [[ "$1" == "restart" ]]; then\n'
        "    printf '%s\\n' restart >>\"${action_log}\"\n"
        '    printf \'%s\\n\' "${restarted_invocation}" >"${invocation_file}"\n'
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "show" && "$2" == "--property=InvocationID" ]]; then\n'
        "    tr -d '[:space:]' <\"${invocation_file}\"\n"
        "    printf '\\n'\n"
        "    return 0\n"
        "  fi\n"
        "  return 0\n"
        "}\n"
        f"{helper[start:end]}\n"
        f"{_web_stamp_writer(helper)}"
        "apply_web_ui_unit\n"
    )
    runner.chmod(0o755)
    result = subprocess.run([str(runner)], capture_output=True, text=True, timeout=5)
    actions = action_log.read_text().splitlines() if action_log.is_file() else []
    return result, actions


def _install_stub() -> str:
    return (
        "install() {\n"
        "  local make_dir=0\n"
        "  while (($#)); do\n"
        '    case "$1" in\n'
        "      -d) make_dir=1; shift ;;\n"
        "      -o | -g | -m) shift 2 ;;\n"
        "      --) shift; break ;;\n"
        "      *) break ;;\n"
        "    esac\n"
        "  done\n"
        "  if ((make_dir)); then\n"
        '    mkdir -p -- "$@"\n'
        "    return 0\n"
        "  fi\n"
        '  cp -- "$1" "$2"\n'
        "}\n"
    )


def _web_stamp_writer(helper: str) -> str:
    start = helper.index("# write_web_activation_stamp")
    end = helper.index("\nload_plan\n")
    return helper[start:end]


def _write_web_activation_stamp(
    tmp_path: Path,
    *,
    expected: str,
    current: str,
) -> subprocess.CompletedProcess[str]:
    helper = HELPER_SOURCE.read_text()
    stamp = tmp_path / "web-activation"
    runner = tmp_path / "write-web-stamp"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"web_activation_file={shlex.quote(str(stamp))}\n"
        "hw_deploy_environment_value() { printf '%s\\n' abc123; }\n"
        f"{_install_stub()}"
        "systemctl() {\n"
        '  if [[ "$1" == "show" && "$2" == "--property=InvocationID" ]]; then\n'
        f"    printf '%s\\n' {shlex.quote(current)}\n"
        "    return 0\n"
        "  fi\n"
        "  return 0\n"
        "}\n"
        f"{_web_stamp_writer(helper)}\n"
        f"write_web_activation_stamp {shlex.quote(expected)}\n"
    )
    runner.chmod(0o755)
    return subprocess.run([str(runner)], capture_output=True, text=True, timeout=5)
