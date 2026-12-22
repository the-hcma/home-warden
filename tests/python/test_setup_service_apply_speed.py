"""Apply-helper checks for the unchanged-deploy speed path."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HELPER_SOURCE = ROOT / "scripts" / "setup-service-apply"
STAGE_LIB = ROOT / "scripts" / "lib" / "deploy-stage"


def test_a_matching_web_stamp_does_not_restart_the_web_ui(tmp_path: Path) -> None:
    result, actions = _apply_web_ui_unit(tmp_path, stamp_invocation="inv-now", running_invocation="inv-now")
    assert result.returncode == 0, result.stderr
    assert "restart" not in actions
    assert (tmp_path / "web-activation").read_text() == "commit=abc123\ninvocation=inv-now\n"


def test_a_shared_environment_file_refreshed_by_an_earlier_unit_marks_the_web_ui(tmp_path: Path) -> None:
    runner, config_dir, protected = _protect_environment_harness(tmp_path)
    certbot_env = config_dir / "home-warden-certbot.env"
    certbot_env.write_text("CERTBOT_CONFIG_DIR=/srv/certs\n")
    (protected / "home-warden-certbot.env").write_text("CERTBOT_CONFIG_DIR=/old/certs\n")
    web_unit = tmp_path / "home-warden.service"
    web_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    certbot_unit = tmp_path / "home-warden-certbot.service"
    certbot_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    rewritten = tmp_path / "rewritten"
    result = subprocess.run(
        [str(runner), str(web_unit), str(certbot_unit), str(rewritten)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "changed=1\n"
    assert (protected / "home-warden-certbot.env").read_text() == "CERTBOT_CONFIG_DIR=/srv/certs\n"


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


def test_an_unrelated_environment_file_does_not_mark_the_web_ui(tmp_path: Path) -> None:
    runner, config_dir, protected = _protect_environment_harness(tmp_path)
    certbot_env = config_dir / "home-warden-certbot.env"
    health_env = config_dir / "home-warden-healthcheck.env"
    certbot_env.write_text("CERTBOT_CONFIG_DIR=/srv/certs\n")
    health_env.write_text("HEALTHCHECK_URL=https://example.com\n")
    (protected / "home-warden-certbot.env").write_text("CERTBOT_CONFIG_DIR=/srv/certs\n")
    (protected / "home-warden-healthcheck.env").write_text("HEALTHCHECK_URL=https://old.example.com\n")
    web_unit = tmp_path / "home-warden.service"
    web_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    health_unit = tmp_path / "home-warden-healthcheck.service"
    health_unit.write_text(f"EnvironmentFile=-{health_env}\n")
    rewritten = tmp_path / "rewritten"
    result = subprocess.run(
        [str(runner), str(web_unit), str(health_unit), str(rewritten)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "changed=0\n"


def test_confirm_running_accepts_a_new_invocation_when_the_budget_equals_the_settle(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, budget="10")
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    assert set(sleeps) == {"0.2"}
    elapsed = int(result.stdout.strip().splitlines()[-1].removeprefix("elapsed="))
    assert elapsed >= 10
    assert (tmp_path / "stamp-invocation").read_text() == "inv-new\n"


def test_confirm_running_finishes_the_settle_after_activation_uses_the_budget(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, budget="10", states=["activating", "activating", "active"])
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    assert set(sleeps) == {"0.2"}
    elapsed = int(result.stdout.strip().splitlines()[-1].removeprefix("elapsed="))
    assert elapsed >= 10
    assert (tmp_path / "stamp-invocation").read_text() == "inv-new\n"


def test_confirm_running_restarts_the_settle_when_the_invocation_changes(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(
        tmp_path,
        budget="30",
        invocations=["inv-a", "inv-a", "inv-a", "inv-b"],
    )
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    assert set(sleeps) == {"0.2"}
    elapsed = int(result.stdout.strip().splitlines()[-1].removeprefix("elapsed="))
    assert elapsed >= 13
    assert (tmp_path / "stamp-invocation").read_text() == "inv-b\n"


def test_nginx_activation_stamp_refuses_a_changed_invocation(tmp_path: Path) -> None:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# write_nginx_activation_stamp")
    end = helper.index("\n# write_web_activation_stamp")
    stamp = tmp_path / "nginx-activation"
    runner = tmp_path / "write-stamp"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"nginx_activation_file={shlex.quote(str(stamp))}\n"
        "hw_deploy_environment_value() { printf '%s\\n' abc123; }\n"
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
        "systemctl() {\n"
        '  if [[ "$1" == "show" && "$2" == "--property=InvocationID" ]]; then\n'
        "    printf '%s\\n' inv-b\n"
        "    return 0\n"
        "  fi\n"
        "  return 0\n"
        "}\n"
        f"{helper[start:end]}\n"
        "write_nginx_activation_stamp inv-a\n"
    )
    runner.chmod(0o755)
    result = subprocess.run([str(runner)], capture_output=True, text=True, timeout=5)
    assert result.returncode == 1
    assert "could not record the nginx activation stamp" in result.stderr
    assert not stamp.exists()


def test_removing_a_shared_optional_environment_file_marks_the_web_ui(tmp_path: Path) -> None:
    runner, config_dir, protected = _protect_environment_harness(tmp_path)
    certbot_env = config_dir / "home-warden-certbot.env"
    (protected / "home-warden-certbot.env").write_text("CERTBOT_CONFIG_DIR=/old/certs\n")
    web_unit = tmp_path / "home-warden.service"
    web_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    certbot_unit = tmp_path / "home-warden-certbot.service"
    certbot_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    rewritten = tmp_path / "rewritten"
    result = subprocess.run(
        [str(runner), str(web_unit), str(certbot_unit), str(rewritten)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "changed=1\n"
    assert not (protected / "home-warden-certbot.env").exists()


def test_web_activation_stamp_refuses_a_changed_invocation(tmp_path: Path) -> None:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# write_web_activation_stamp")
    end = helper.index("\nload_plan\n")
    stamp = tmp_path / "web-activation"
    runner = tmp_path / "write-web-stamp"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"web_activation_file={shlex.quote(str(stamp))}\n"
        "hw_deploy_environment_value() { printf '%s\\n' abc123; }\n"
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
        "systemctl() {\n"
        '  if [[ "$1" == "show" && "$2" == "--property=InvocationID" ]]; then\n'
        "    printf '%s\\n' inv-b\n"
        "    return 0\n"
        "  fi\n"
        "  return 0\n"
        "}\n"
        f"{helper[start:end]}\n"
        "write_web_activation_stamp inv-a\n"
    )
    runner.chmod(0o755)
    result = subprocess.run([str(runner)], capture_output=True, text=True, timeout=5)
    assert result.returncode == 1
    assert "could not record the web UI activation stamp" in result.stderr
    assert not stamp.exists()


def _apply_web_ui_unit(
    tmp_path: Path,
    *,
    stamp_invocation: str,
    running_invocation: str,
    restarted_invocation: str = "",
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# apply_web_ui_unit")
    end = helper.index("\napply_units() {")
    stamp_start = helper.index("# write_web_activation_stamp")
    stamp_end = helper.index("\nload_plan\n")
    stamp = tmp_path / "web-activation"
    stamp.write_text(f"commit=abc123\ninvocation={stamp_invocation}\n")
    action_log = tmp_path / "actions"
    invocation_file = tmp_path / "invocation"
    invocation_file.write_text(f"{running_invocation}\n")
    runner = tmp_path / "apply-web-ui"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'source "{STAGE_LIB}"\n'
        f"web_activation_file={shlex.quote(str(stamp))}\n"
        "web_ui_files_changed=0\n"
        "resume_pending_activation=0\n"
        f"action_log={shlex.quote(str(action_log))}\n"
        f"invocation_file={shlex.quote(str(invocation_file))}\n"
        f"restarted_invocation={shlex.quote(restarted_invocation or running_invocation)}\n"
        'flag() { [[ "$1" == web_ui_enabled ]]; }\n'
        "hw_deploy_environment_value() { printf '%s\\n' abc123; }\n"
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
        "systemctl() {\n"
        '  if [[ "$1" == "enable" ]]; then\n'
        "    printf '%s\\n' enable >>\"${action_log}\"\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "is-active" ]]; then\n'
        "    return 0\n"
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
        f"{helper[stamp_start:stamp_end]}\n"
        "apply_web_ui_unit\n"
    )
    runner.chmod(0o755)
    result = subprocess.run([str(runner)], capture_output=True, text=True, timeout=5)
    actions = action_log.read_text().splitlines() if action_log.is_file() else []
    return result, actions


def _confirm_running(
    tmp_path: Path,
    *,
    budget: str,
    invocations: list[str] | None = None,
    states: list[str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# report_nginx_not_staying_up")
    end = helper.index("\n# write_nginx_activation_stamp")
    sleep_log = tmp_path / "sleeps"
    phase_index = tmp_path / "phase-index"
    phase_index.write_text("0\n")
    quoted_states = " ".join(shlex.quote(state) for state in (states or ["active"]))
    quoted_invocations = " ".join(shlex.quote(invocation) for invocation in (invocations or ["inv-new"]))
    invocation_index = tmp_path / "invocation-index"
    invocation_index.write_text("0\n")
    runner = tmp_path / "confirm-running"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "plan_service_user=svc\n"
        "plan_service_group=svc\n"
        "plan_scratch_dir=/tmp/scratch\n"
        f"nginx_activation_file={shlex.quote(str(tmp_path / 'nginx-activation'))}\n"
        f"export CONFIRM_RUNNING_BUDGET_SEC={shlex.quote(budget)}\n"
        f"phase_list=({quoted_states})\n"
        f"invocation_list=({quoted_invocations})\n"
        f"phase_index={shlex.quote(str(phase_index))}\n"
        f"invocation_index={shlex.quote(str(invocation_index))}\n"
        "_next_state() {\n"
        "  local _i=0\n"
        "  local _n=0\n"
        "  local _pick=0\n"
        '  _i="$(tr -d \'[:space:]\' < "${phase_index}")"\n'
        '  _n="${#phase_list[@]}"\n'
        '  _pick="${_i}"\n'
        "  if ((_pick >= _n)); then\n"
        "    _pick=$((_n - 1))\n"
        "  fi\n"
        '  printf \'%s\\n\' "$((_i + 1))" >"${phase_index}"\n'
        "  printf '%s\\n' \"${phase_list[_pick]}\"\n"
        "}\n"
        "sleep() {\n"
        f"  printf '%s\\n' \"$1\" >> {shlex.quote(str(sleep_log))}\n"
        "  SECONDS=$((SECONDS + 1))\n"
        "}\n"
        "id() { printf '%s\\n' 42; }\n"
        "getent() { printf '%s\\n' 'svc:x:42:'; }\n"
        "ps() { printf '%s\\n' '42 42'; }\n"
        "hw_deploy_plan_get() { return 1; }\n"
        "write_nginx_activation_stamp() { printf '%s\\n' \"${1:-}\" >> "
        f"{shlex.quote(str(tmp_path / 'stamp-invocation'))}; }}\n"
        "journalctl() { return 0; }\n"
        "systemctl() {\n"
        '  if [[ "$1" == "--no-pager" ]]; then\n'
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "is-active" ]]; then\n'
        "    _next_state\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "show" && "$2" == "--property=NRestarts" ]]; then\n'
        "    printf '%s\\n' 0\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "show" && "$2" == "--property=MainPID" ]]; then\n'
        "    printf '%s\\n' 99\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "show" && "$2" == "--property=InvocationID" ]]; then\n'
        '    _i="$(tr -d \'[:space:]\' < "${invocation_index}")"\n'
        '    _n="${#invocation_list[@]}"\n'
        '    _pick="${_i}"\n'
        "    if ((_pick >= _n)); then\n"
        "      _pick=$((_n - 1))\n"
        "    fi\n"
        '    printf \'%s\\n\' "$((_i + 1))" >"${invocation_index}"\n'
        "    printf '%s\\n' \"${invocation_list[_pick]}\"\n"
        "    return 0\n"
        "  fi\n"
        "  return 0\n"
        "}\n"
        f"{helper[start:end]}\n"
        'confirm_seconds="${SECONDS}"\n'
        "confirm_running\n"
        "printf 'elapsed=%s\\n' \"$((SECONDS - confirm_seconds))\"\n"
    )
    runner.chmod(0o755)
    result = subprocess.run([str(runner)], capture_output=True, text=True, timeout=5)
    sleeps = sleep_log.read_text().splitlines() if sleep_log.is_file() else []
    return result, sleeps


def _protect_environment_harness(tmp_path: Path) -> tuple[Path, Path, Path]:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# record_web_ui_environment_files")
    end = helper.index("\ninstall_staged_files() {")
    protect_start = helper.index("# protect_unit_environment_files")
    protect_end = helper.index("\nfreeze_grant_paths() {")
    owner_home = tmp_path / "owner"
    config_dir = owner_home / ".config"
    protected = tmp_path / "protected"
    config_dir.mkdir(parents=True)
    protected.mkdir()
    runner = tmp_path / "protect-environment"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'source "{STAGE_LIB}"\n'
        f"owner_home={shlex.quote(str(owner_home))}\n"
        f"protected_environment_dir={shlex.quote(str(protected))}\n"
        "plan_owner=operator\n"
        "web_ui_files_changed=0\n"
        "web_ui_protected_environment_names=()\n"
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
        "runuser() {\n"
        "  shift 2\n"
        '  if [[ "${1:-}" == "--" ]]; then\n'
        "    shift\n"
        "  fi\n"
        '  "$@"\n'
        "}\n"
        f"{helper[start:end]}\n"
        f"{helper[protect_start:protect_end]}\n"
        'record_web_ui_environment_files "$1"\n'
        'protect_unit_environment_files "$2" "$3"\n'
        'printf "changed=%s\\n" "${web_ui_files_changed}"\n'
    )
    runner.chmod(0o755)
    return runner, config_dir, protected
