"""`.github/ci/apt-install`: bounded retries of apt for CI, driven with stubbed sudo, timeout and apt-get.

Nothing here touches the network or the package manager: `sudo` and `timeout` are stubs that run the rest of their
command line, and `apt-get` is a stub that plays back scripted exit codes and output.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

CI_WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"


REPO = Path(__file__).resolve().parents[2]


SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "ci" / "apt-install"


@pytest.fixture
def stubs(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "sudo").write_text('#!/usr/bin/env bash\nexec "$@"\n')
    # Drop `--kill-after=N <seconds>` and run the command, as timeout does when it does not expire.
    (bin_dir / "timeout").write_text('#!/usr/bin/env bash\nshift 2\nexec "$@"\n')
    (bin_dir / "apt-get").write_text(_APT_GET)
    (bin_dir / "dpkg").write_text(
        '#!/usr/bin/env bash\necho "$*" >>"$STUB_DIR/dpkg_calls"\nexit "${STUB_DPKG_RC:-0}"\n'
    )
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)
    return tmp_path


def test_a_403_for_one_package_does_not_hide_a_transient_failure_for_another_in_the_install(stubs: Path) -> None:
    install = (
        "E: Failed to fetch http://mirror.example/pool/a.deb  403  Forbidden [IP: 192.0.2.1 80]\\n"
        "E: Failed to fetch http://mirror.example/pool/b.deb  Connection timed out [IP: 192.0.2.1 80]"
    )
    result = _run(stubs, ["0|ok", f"100|{install}", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert "reason=fetch" in result.stderr


def test_a_403_from_an_unrelated_repository_does_not_cancel_a_retry_for_a_real_transient_failure(stubs: Path) -> None:
    update = (
        "W: Failed to fetch https://packages.example.net/dists/x/InRelease  403  Forbidden [IP: 192.0.2.1 443]\\n"
        "W: Failed to fetch http://archive.example/dists/y/InRelease  Connection timed out [IP: 192.0.2.2 80]"
    )
    result = _run(stubs, [f"0|{update}", "100|E: Unable to locate package nginx", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert "reason=fetch" in result.stderr


def test_a_budget_spent_by_the_update_stops_before_the_install(stubs: Path) -> None:
    # The update stub takes 4s of an 8s budget, which leaves less than the 5s kill grace for an install.
    (stubs / "bin" / "timeout").write_text(
        '#!/usr/bin/env bash\nshift 2\nif [[ "$2" == update ]]; then sleep 4; fi\nexec "$@"\n'
    )
    result = _run(
        stubs, ["0|ok", "0|ok"], "nginx", extra_env={"APT_INSTALL_BUDGET": "8", "APT_INSTALL_MIN_ATTEMPT": "1"}
    )
    assert result.returncode == 1
    assert "ERROR: WAIT_TIMEOUT what=apt-install budget=8s attempts_made=1" in result.stderr
    assert [call.split()[0] for call in _calls(stubs)] == ["update"]


def test_a_budget_within_the_kill_grace_stops_before_the_update_even_with_a_tiny_minimum(stubs: Path) -> None:
    result = _run(stubs, ["0|ok"], "nginx", extra_env={"APT_INSTALL_BUDGET": "5", "APT_INSTALL_MIN_ATTEMPT": "1"})
    assert result.returncode == 1
    assert "ERROR: WAIT_TIMEOUT what=apt-install budget=5s attempts_made=0" in result.stderr
    assert _calls(stubs) == []


def test_a_failed_dpkg_recovery_is_reported_and_the_retry_still_happens(stubs: Path) -> None:
    result = _run(stubs, ["0|ok", "124|", "0|ok", "0|ok"], "nginx", extra_env={"STUB_DPKG_RC": "1"})
    assert result.returncode == 0, result.stderr
    assert "NOTE: APT_INSTALL_RECOVER_FAILED exit=1" in result.stderr


def test_a_fetch_error_from_the_mirror_is_retried(stubs: Path) -> None:
    result = _run(
        stubs, ["0|ok", "100|E: Failed to fetch http://mirror.example/x  Connection timed out", "0|ok", "0|ok"], "nginx"
    )
    assert result.returncode == 0, result.stderr
    assert "reason=fetch" in result.stderr


def test_a_healthy_mirror_installs_once(stubs: Path) -> None:
    result = _run(stubs, ["0|ok", "0|ok"], "nginx", "shellcheck")
    assert result.returncode == 0, result.stderr
    calls = _calls(stubs)
    assert len(calls) == 2
    assert calls[0].startswith("update") and calls[1].startswith("install")
    assert "nginx shellcheck" in calls[1]
    assert "RETRY" not in result.stderr


def test_a_junk_pause_is_rejected_and_zero_is_allowed(stubs: Path) -> None:
    result = _run(stubs, ["0|ok"], "nginx", extra_env={"APT_INSTALL_PAUSE": "-1"})
    assert result.returncode == 2 and "APT_INSTALL_PAUSE" in result.stderr
    assert _run(stubs, ["0|ok", "0|ok"], "nginx", extra_env={"APT_INSTALL_PAUSE": "0"}).returncode == 0


@pytest.mark.parametrize("name", ["APT_INSTALL_ATTEMPTS", "APT_INSTALL_BUDGET", "APT_INSTALL_UPDATE_TIMEOUT"])
def test_a_junk_setting_is_rejected(stubs: Path, name: str) -> None:
    result = _run(stubs, ["0|ok"], "nginx", extra_env={name: "soon"})
    assert result.returncode == 2 and name in result.stderr
    assert _calls(stubs) == []


def test_a_killed_apt_is_treated_as_a_timeout(stubs: Path) -> None:
    result = _run(stubs, ["137|", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert "reason=timeout" in result.stderr


def test_a_mirror_that_never_answers_fails_after_the_attempts_with_a_parseable_line(stubs: Path) -> None:
    result = _run(stubs, ["124|"], "nginx", extra_env={"APT_INSTALL_ATTEMPTS": "3"})
    assert result.returncode == 124
    assert "ERROR: APT_INSTALL_FAILED attempt=3/3 exit=124 reason=timeout packages=nginx" in result.stderr
    assert len(_calls(stubs)) == 3  # one timed-out update per attempt, never more than the attempts


def test_a_pause_that_cannot_lead_to_an_attempt_is_not_slept_through(stubs: Path) -> None:
    sleeps = _record_sleeps(stubs)
    # 8s budget, 4s pause: 4s would be left for the next attempt, which needs more than the 5s kill grace.
    result = _run(
        stubs,
        ["124|"],
        "nginx",
        extra_env={
            "APT_INSTALL_BUDGET": "8",
            "APT_INSTALL_MIN_ATTEMPT": "1",
            "APT_INSTALL_PAUSE": "4",
            "APT_INSTALL_JITTER": "0",
        },
    )
    assert result.returncode == 1
    assert "ERROR: WAIT_TIMEOUT what=apt-install budget=8s attempts_made=1" in result.stderr
    assert not sleeps.exists(), "it slept for a retry the loop would have refused"


def test_a_permanent_apt_failure_is_not_retried(stubs: Path) -> None:
    result = _run(stubs, ["0|ok", "100|E: Unable to locate package nope"], "nope")
    assert result.returncode == 100
    assert "transient=0" in result.stderr and "RETRY" not in result.stderr
    assert len(_calls(stubs)) == 2


def test_a_retry_that_the_budget_cannot_hold_stops_at_once_instead_of_sleeping(stubs: Path) -> None:
    sleeps = stubs / "sleeps"
    (stubs / "bin" / "sleep").write_text(f'#!/usr/bin/env bash\necho "$1" >>"{sleeps}"\n')
    (stubs / "bin" / "sleep").chmod(0o755)
    result = _run(
        stubs,
        ["124|"],
        "nginx",
        extra_env={"APT_INSTALL_BUDGET": "30", "APT_INSTALL_MIN_ATTEMPT": "20", "APT_INSTALL_PAUSE": "25"},
    )
    assert result.returncode == 1
    assert "ERROR: WAIT_TIMEOUT what=apt-install budget=30s attempts_made=1 reason=timeout" in result.stderr
    assert not sleeps.exists(), "it slept although no attempt could follow"
    assert len(_calls(stubs)) == 1


def test_a_spent_budget_stops_with_wait_timeout_before_touching_apt(stubs: Path) -> None:
    result = _run(stubs, ["0|ok"], "nginx", extra_env={"APT_INSTALL_BUDGET": "5", "APT_INSTALL_MIN_ATTEMPT": "20"})
    assert result.returncode == 1
    assert "ERROR: WAIT_TIMEOUT what=apt-install budget=5s attempts_made=0" in result.stderr
    assert _calls(stubs) == []


def test_a_timeout_in_the_install_phase_is_retried_with_a_fresh_update(stubs: Path) -> None:
    result = _run(stubs, ["0|ok", "124|", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert "NOTE: APT_INSTALL_RETRY attempt=1/3 reason=timeout" in result.stderr
    assert [call.split()[0] for call in _calls(stubs)] == ["update", "install", "update", "install"]


def test_a_timeout_is_retried_and_then_succeeds(stubs: Path) -> None:
    result = _run(stubs, ["124|", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert "NOTE: APT_INSTALL_RETRY attempt=1/3 reason=timeout" in result.stderr
    assert len(_calls(stubs)) == 3  # a timed-out update, then a whole new update and install


@pytest.mark.parametrize("value", ["010", "00", "000001000"])
def test_a_zero_padded_number_is_rejected_because_bash_would_read_it_as_octal(stubs: Path, value: str) -> None:
    for name in ("APT_INSTALL_PAUSE", "APT_INSTALL_JITTER"):
        result = _run(stubs, ["0|ok"], "nginx", extra_env={name: value})
        assert result.returncode == 2 and name in result.stderr
        assert _calls(stubs) == []


def test_an_access_error_in_an_update_warning_does_not_make_a_missing_index_a_retry(stubs: Path) -> None:
    warning = "W: Failed to fetch https://packages.example.net/dists/x/InRelease  403  Forbidden [IP: 192.0.2.1 443]"
    result = _run(stubs, [f"0|{warning}", "100|E: Unable to locate package nginx"], "nginx")
    assert result.returncode == 100
    assert "transient=0" in result.stderr and "RETRY" not in result.stderr
    assert len(_calls(stubs)) == 2


@pytest.mark.parametrize("status", ["401  Unauthorized", "403  Forbidden", "407  Proxy Authentication Required"])
def test_an_access_error_is_permanent_even_though_apt_calls_it_a_failed_fetch(stubs: Path, status: str) -> None:
    result = _run(
        stubs,
        ["0|ok", f"100|E: Failed to fetch http://mirror.example/pool/x.deb  {status} [IP: 192.0.2.1 80]"],
        "nginx",
    )
    assert result.returncode == 100
    assert "transient=0" in result.stderr and "RETRY" not in result.stderr
    assert len(_calls(stubs)) == 2


def test_an_install_killed_by_its_timeout_is_followed_by_a_dpkg_recovery_before_the_retry(stubs: Path) -> None:
    result = _run(stubs, ["0|ok", "124|", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert _dpkg_calls(stubs) == ["--configure --pending"]
    assert "NOTE: APT_INSTALL_RECOVERED" in result.stderr


def test_an_interrupted_dpkg_is_recovered_and_retried_not_called_permanent(stubs: Path) -> None:
    interrupted = "E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."
    result = _run(stubs, ["0|ok", f"100|{interrupted}", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert "reason=interrupted" in result.stderr
    assert _dpkg_calls(stubs) == ["--configure --pending"]


def test_an_unrelated_update_warning_does_not_turn_a_broken_dependency_into_a_retry(stubs: Path) -> None:
    result = _run(
        stubs,
        [
            "0|W: Failed to fetch https://packages.example.net/dists/x/InRelease  Could not resolve host",
            "100|E: Unable to correct problems, you have held broken packages.",
        ],
        "nginx",
    )
    assert result.returncode == 100
    assert "transient=0" in result.stderr and "RETRY" not in result.stderr
    assert len(_calls(stubs)) == 2


def test_an_update_that_fetched_nothing_but_exited_zero_makes_the_failed_install_a_retry(stubs: Path) -> None:
    result = _run(
        stubs,
        [
            "0|W: Failed to fetch http://mirror.example/dists/x/InRelease  Temporary failure resolving",
            "100|E: Unable to locate package nginx",
            "0|ok",
            "0|ok",
        ],
        "nginx",
    )
    assert result.returncode == 0, result.stderr
    assert "NOTE: APT_INSTALL_RETRY attempt=1/3 reason=fetch" in result.stderr


@pytest.mark.parametrize("status", ["401  Unauthorized", "403  Forbidden", "407  Proxy Authentication Required"])
def test_an_update_that_itself_fails_with_an_access_error_is_permanent(stubs: Path, status: str) -> None:
    result = _run(
        stubs, [f"100|E: Failed to fetch http://mirror.example/dists/x/InRelease  {status} [IP: 192.0.2.1 80]"], "nginx"
    )
    assert result.returncode == 100
    assert "transient=0" in result.stderr and "RETRY" not in result.stderr
    assert [call.split()[0] for call in _calls(stubs)] == ["update"]


def test_an_update_that_timed_out_needs_no_dpkg_recovery(stubs: Path) -> None:
    result = _run(stubs, ["124|", "0|ok", "0|ok"], "nginx")
    assert result.returncode == 0, result.stderr
    assert _dpkg_calls(stubs) == []


def test_every_apt_step_of_the_workflow_goes_through_the_helper() -> None:
    text = CI_WORKFLOW.read_text()
    code_lines = [line for line in text.splitlines() if not line.strip().startswith("#")]
    assert not [line for line in code_lines if "apt-get" in line], "call .github/ci/apt-install, not apt-get"
    assert sum(".github/ci/apt-install" in line for line in code_lines) == 3


def test_no_package_is_a_usage_error(stubs: Path) -> None:
    result = _run(stubs, ["0|ok"])
    assert result.returncode == 2 and "Usage: apt-install" in result.stderr


def test_one_attempt_means_no_retry(stubs: Path) -> None:
    result = _run(stubs, ["124|"], "nginx", extra_env={"APT_INSTALL_ATTEMPTS": "1"})
    assert result.returncode == 124
    assert "ERROR: APT_INSTALL_FAILED attempt=1/1" in result.stderr and "RETRY" not in result.stderr
    assert len(_calls(stubs)) == 1


def test_the_aggregate_index_warning_is_not_evidence_that_an_access_error_was_transient(stubs: Path) -> None:
    update = (
        "W: Failed to fetch https://packages.example.net/dists/x/InRelease  403  Forbidden [IP: 192.0.2.1 443]\\n"
        "W: Some index files failed to download. They have been ignored, or old ones used instead."
    )
    result = _run(stubs, [f"0|{update}", "100|E: Unable to locate package nginx"], "nginx")
    assert result.returncode == 100
    assert "transient=0" in result.stderr and "RETRY" not in result.stderr


def test_the_jitter_stays_within_its_bound_and_the_log_shows_the_delay_slept(stubs: Path) -> None:
    sleeps = _record_sleeps(stubs)
    result = _run(
        stubs,
        ["124|"],
        "nginx",
        extra_env={"APT_INSTALL_PAUSE": "2", "APT_INSTALL_JITTER": "3", "APT_INSTALL_ATTEMPTS": "3"},
    )
    first, second = (int(value) for value in sleeps.read_text().split())
    assert 2 <= first <= 5 and 4 <= second <= 7
    assert f"pause={first}s" in result.stderr and f"pause={second}s" in result.stderr


def test_the_jobs_that_install_packages_have_room_for_the_whole_retry_budget() -> None:
    jobs = yaml.safe_load(CI_WORKFLOW.read_text())["jobs"]
    budget_minutes = 300 / 60
    for job in ("validate", "catalog-render-validate", "dns-catalog-validate"):
        assert "timeout-minutes" in jobs[job], f"{job} has no timeout-minutes of its own"
        assert jobs[job]["timeout-minutes"] > budget_minutes, f"{job} cannot fit apt-install's 300s budget"


def test_the_kill_grace_is_reserved_out_of_each_attempts_limit(stubs: Path) -> None:
    (stubs / "bin" / "timeout").write_text(
        '#!/usr/bin/env bash\necho "$1 $2" >>"$STUB_DIR/limits"\nshift 2\nexec "$@"\n'
    )
    result = _run(stubs, ["0|ok", "0|ok"], "nginx", extra_env={"APT_INSTALL_BUDGET": "40"})
    assert result.returncode == 0, result.stderr
    for line in (stubs / "limits").read_text().splitlines():
        grace, limit = line.split()
        assert grace == "--kill-after=5" and int(limit) <= 35


def test_the_pause_doubles_on_each_retry(stubs: Path) -> None:
    sleeps = _record_sleeps(stubs)
    result = _run(
        stubs,
        ["124|"],
        "nginx",
        extra_env={"APT_INSTALL_PAUSE": "2", "APT_INSTALL_JITTER": "0", "APT_INSTALL_ATTEMPTS": "3"},
    )
    assert result.returncode == 124
    assert sleeps.read_text().split() == ["2", "4"]
    assert "pause=2s" in result.stderr and "pause=4s" in result.stderr


def test_the_recovery_is_skipped_when_the_budget_cannot_give_it_a_real_limit(stubs: Path) -> None:
    _record_sleeps(stubs)  # no real sleeping
    result = _run(
        stubs,
        ["0|ok", "124|", "0|ok", "0|ok"],
        "nginx",
        extra_env={
            "APT_INSTALL_BUDGET": "33",  # 33 - 10 (pause) - 20 (minimum attempt) leaves 3s, under the 5s kill grace
            "APT_INSTALL_MIN_ATTEMPT": "20",
            "APT_INSTALL_PAUSE": "10",
            "APT_INSTALL_JITTER": "0",
        },
    )
    assert result.returncode == 0, result.stderr
    # SECONDS counts whole seconds, so a boundary can fall mid-run: the value is only required to be within the grace.
    match = re.search(r"NOTE: APT_INSTALL_RECOVER_SKIPPED budget_left=(\d+)s", result.stderr)
    assert match and int(match.group(1)) <= 5
    assert _dpkg_calls(stubs) == []


def test_the_timeouts_are_clamped_to_the_budget_left(stubs: Path) -> None:
    (stubs / "bin" / "timeout").write_text(
        '#!/usr/bin/env bash\necho "limit=$2" >>"$STUB_DIR/limits"\nshift 2\nexec "$@"\n'
    )
    result = _run(
        stubs,
        ["0|ok", "0|ok"],
        "nginx",
        extra_env={
            "APT_INSTALL_BUDGET": "40",
            "APT_INSTALL_UPDATE_TIMEOUT": "60",
            "APT_INSTALL_INSTALL_TIMEOUT": "150",
        },
    )
    assert result.returncode == 0, result.stderr
    limits = [int(line.split("=")[1]) for line in (stubs / "limits").read_text().splitlines()]
    assert len(limits) == 2 and all(limit <= 40 for limit in limits)


def test_the_workflow_timeout_test_notices_a_job_that_lost_its_own_timeout() -> None:
    text = CI_WORKFLOW.read_text()
    # Drop only validate's job-level timeout: the next job's value must not stand in for it.
    broken = text.replace("    timeout-minutes: 10\n", "", 1)
    jobs = yaml.safe_load(broken)["jobs"]
    assert "timeout-minutes" not in jobs["validate"]


# One line per call, in order: "<exit code>|<text printed>". The stub repeats the last line once the script runs out.
_APT_GET = """#!/usr/bin/env bash
n_file="$STUB_DIR/calls"
echo "$*" >>"$n_file"
n=$(wc -l <"$n_file")
line=$(sed -n "${n}p" "$STUB_DIR/script")
[[ -n "$line" ]] || line=$(tail -n 1 "$STUB_DIR/script")
printf '%b\\n' "${line#*|}"
exit "${line%%|*}"
"""


def _calls(stubs: Path) -> list[str]:
    return (stubs / "calls").read_text().splitlines()


def _dpkg_calls(stubs: Path) -> list[str]:
    path = stubs / "dpkg_calls"
    return path.read_text().splitlines() if path.exists() else []


def _record_sleeps(stubs: Path) -> Path:
    sleeps = stubs / "sleeps"
    (stubs / "bin" / "sleep").write_text(f'#!/usr/bin/env bash\necho "$1" >>"{sleeps}"\n')
    (stubs / "bin" / "sleep").chmod(0o755)
    return sleeps


def _run(
    stubs: Path, script: list[str], *args: str, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    (stubs / "script").write_text("\n".join(script) + "\n")
    (stubs / "calls").write_text("")
    env = {
        "PATH": f"{stubs / 'bin'}{os.pathsep}/usr/bin:/bin",
        "HOME": str(stubs),
        "STUB_DIR": str(stubs),
        "APT_INSTALL_PAUSE": "0",
        **(extra_env or {}),
    }
    bash = shutil.which("bash")
    assert bash
    return subprocess.run([bash, str(SCRIPT), *args], capture_output=True, text=True, timeout=60, env=env, check=False)
