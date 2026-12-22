"""Apply-helper checks for the nginx confirm path on an unchanged deploy."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HELPER_SOURCE = ROOT / "scripts" / "setup-service-apply"


def test_confirm_running_accepts_a_new_invocation_after_the_settle(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    assert set(sleeps) == {"0.2"}
    elapsed = int(result.stdout.strip().splitlines()[-1].removeprefix("elapsed="))
    assert elapsed >= 10
    assert (tmp_path / "stamp-invocation").read_text() == "inv-new\n"


def test_confirm_running_fails_when_replacements_keep_restarting_the_settle(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(
        tmp_path,
        invocations=[f"inv-{index}" for index in range(80)],
    )
    assert result.returncode == 1
    assert "is not staying up" in result.stderr
    assert sleeps
    # The sleep stub advances SECONDS by 1, and the shell clock can add another
    # second while the loop runs, so the overall stop lands near 40 polls.
    assert len(sleeps) >= 30
    assert len(sleeps) < 50


def test_confirm_running_finishes_the_settle_after_activation_uses_the_budget(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, states=["activating"] * 30 + ["active"])
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    assert set(sleeps) == {"0.2"}
    elapsed = int(result.stdout.strip().splitlines()[-1].removeprefix("elapsed="))
    assert elapsed >= 40
    assert (tmp_path / "stamp-invocation").read_text() == "inv-new\n"


def test_confirm_running_restarts_the_settle_when_the_invocation_changes(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(
        tmp_path,
        invocations=["inv-a", "inv-a", "inv-a", "inv-b"],
    )
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    assert set(sleeps) == {"0.2"}
    elapsed = int(result.stdout.strip().splitlines()[-1].removeprefix("elapsed="))
    assert elapsed >= 13
    assert (tmp_path / "stamp-invocation").read_text() == "inv-b\n"


def test_confirm_running_waits_while_a_new_master_drops_to_the_service_account(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, uids=["0 0", "0 0", "42 42"])
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    elapsed = int(result.stdout.strip().splitlines()[-1].removeprefix("elapsed="))
    assert elapsed >= 12
    assert (tmp_path / "stamp-invocation").read_text() == "inv-new\n"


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


def _confirm_running(
    tmp_path: Path,
    *,
    invocations: list[str] | None = None,
    states: list[str] | None = None,
    uids: list[str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# report_nginx_not_staying_up")
    end = helper.index("\n# write_nginx_activation_stamp")
    sleep_log = tmp_path / "sleeps"
    phase_index = tmp_path / "phase-index"
    phase_index.write_text("0\n")
    quoted_states = " ".join(shlex.quote(state) for state in (states or ["active"]))
    quoted_invocations = " ".join(shlex.quote(invocation) for invocation in (invocations or ["inv-new"]))
    quoted_uids = " ".join(shlex.quote(uid) for uid in (uids or ["42 42"]))
    invocation_index = tmp_path / "invocation-index"
    invocation_index.write_text("0\n")
    uid_index = tmp_path / "uid-index"
    uid_index.write_text("0\n")
    runner = tmp_path / "confirm-running"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "plan_service_user=svc\n"
        "plan_service_group=svc\n"
        "plan_scratch_dir=/tmp/scratch\n"
        f"nginx_activation_file={shlex.quote(str(tmp_path / 'nginx-activation'))}\n"
        f"phase_list=({quoted_states})\n"
        f"invocation_list=({quoted_invocations})\n"
        f"uid_list=({quoted_uids})\n"
        f"phase_index={shlex.quote(str(phase_index))}\n"
        f"invocation_index={shlex.quote(str(invocation_index))}\n"
        f"uid_index={shlex.quote(str(uid_index))}\n"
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
        "ps() {\n"
        '  _i="$(tr -d \'[:space:]\' < "${uid_index}")"\n'
        '  _n="${#uid_list[@]}"\n'
        '  _pick="${_i}"\n'
        "  if ((_pick >= _n)); then\n"
        "    _pick=$((_n - 1))\n"
        "  fi\n"
        '  printf \'%s\\n\' "$((_i + 1))" >"${uid_index}"\n'
        "  printf '%s\\n' \"${uid_list[_pick]}\"\n"
        "}\n"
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
