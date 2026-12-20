"""scripts/healthcheck confirms a connection-level failure before it alerts, and says what nginx was doing (#373).

Runs the real script with stub curl, systemctl, journalctl and sendmail on PATH. The stub curl plays a script, one
entry per call: `ok` answers HTTP 200, `35` fails with curl exit 35 (broken pipe), `22` is a non-retryable exit.
"""

import os
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HEALTHCHECK = REPO / "scripts" / "healthcheck"

_CURL = """#!/usr/bin/env bash
counter="{dir}/curl-calls"
n=$(( $(cat "$counter" 2>/dev/null || echo 0) + 1 ))
echo "$n" >"$counter"
step="$(sed -n "${{n}}p" "{dir}/curl-script")"
step="${{step:-fail}}"
case "$step" in
  ok) printf 200 ;;
  503) printf 503 ;;
  503stall) echo "curl: (28) Operation timed out" >&2; printf 503; exit 28 ;;
  200stall) echo "curl: (28) Operation timed out" >&2; printf 200; exit 28 ;;
  *) echo "curl: ($step) Send failure: Broken pipe" >&2; printf 000; exit "$step" ;;
esac
"""

_SYSTEMCTL = """#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  show) echo "ActiveState=active SubState=running NRestarts=0 ActiveEnterTimestamp=Mon 2026-12-14 22:55:00 EST" ;;
esac
exit 0
"""


def test_a_single_dropped_handshake_is_a_blip_not_an_alert(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "ok"])

    assert run.curl_calls == 2
    assert run.mail is None
    assert "NOTE: HEALTHCHECK_BLIP attempts=2 code=35" in run.log
    assert "needed 2 attempts" in run.log
    assert run.journal == [
        "--tag home-warden-healthcheck --priority user.notice -- NOTE: HEALTHCHECK_BLIP attempts=2 code=35"
    ]


def test_a_probe_that_passes_first_time_leaves_no_blip_note(tmp_path: Path) -> None:
    run = _run(tmp_path, ["ok"])

    assert run.curl_calls == 1
    assert run.mail is None
    assert "HEALTHCHECK_BLIP" not in run.log


def test_every_attempt_failing_sends_one_mail_with_the_evidence(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "35", "35"])

    assert run.curl_calls == 3
    assert run.mail is not None
    assert "UNHEALTHY" in run.mail
    assert 'From: "Home Warden (' in run.mail
    assert "Sent by: Home Warden on " in run.mail
    assert "healthcheck (UNHEALTHY)" in run.mail
    assert "after 3 attempt(s)" in run.mail
    assert "attempt 1: curl exit 35: curl: (35) Send failure: Broken pipe" in run.mail
    assert "attempt 3: curl exit 35" in run.mail
    assert "Unit state: ActiveState=active SubState=running" in run.mail
    assert "ActiveEnterTimestamp=Mon 2026-12-14 22:55:00 EST" in run.mail
    assert "Last 20 journal lines of home-warden-nginx.service:" in run.mail
    assert "journal line 20" in run.mail
    assert "HEALTHCHECK_BLIP" not in run.log
    assert "last_evidence=" in run.state


def test_a_curl_error_that_is_not_a_connection_failure_does_not_retry(tmp_path: Path) -> None:
    run = _run(tmp_path, ["22", "ok"])

    assert run.curl_calls == 1
    assert run.mail is not None
    assert "after 1 attempt(s)" in run.mail


def test_an_unaccepted_http_status_fails_at_once(tmp_path: Path) -> None:
    run = _run(tmp_path, ["503", "ok"])

    assert run.curl_calls == 1
    assert run.mail is not None
    assert "returned HTTP 503" in run.mail


def test_a_failed_attempt_is_kept_when_the_last_answer_is_an_unaccepted_status(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "503"])

    assert run.mail is not None
    assert "returned HTTP 503" in run.mail
    assert "earlier: attempt 1: curl exit 35" in run.mail


def test_the_pause_doubles_up_to_twice_the_base_with_bounded_jitter(tmp_path: Path) -> None:
    run = _run(
        tmp_path, ["35", "35", "35", "35", "ok"], {"HEALTHCHECK_ATTEMPTS": "5", "HEALTHCHECK_RETRY_DELAY_SEC": "4"}
    )

    assert run.curl_calls == 5
    pauses = [int(p) for p in run.sleeps]
    assert len(pauses) == 4
    # base 4: 4, 8, then capped at 8; jitter adds 0 to 2.
    for pause, floor in zip(pauses, [4, 8, 8, 8]):
        assert floor <= pause <= floor + 2


def test_a_non_numeric_delay_falls_back_to_three_seconds(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "ok"], {"HEALTHCHECK_RETRY_DELAY_SEC": "soon"})

    assert 3 <= int(run.sleeps[0]) <= 4


def test_the_attempt_count_is_capped_at_five(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35"] * 20, {"HEALTHCHECK_ATTEMPTS": "50"})

    assert run.curl_calls == 5
    assert run.mail is not None


def test_no_retry_starts_when_it_could_end_past_the_budget(tmp_path: Path) -> None:
    run = _run(
        tmp_path,
        ["35", "ok"],
        {"HEALTHCHECK_TIMEOUT_SEC": "85", "HEALTHCHECK_RETRY_DELAY_SEC": "10", "HEALTHCHECK_BUDGET_SEC": "90"},
    )

    assert run.curl_calls == 1
    assert run.sleeps == []
    assert run.mail is not None
    assert "retry budget of 90s reached" in run.mail


def test_an_unaccepted_status_that_curl_did_not_finish_fails_at_once(tmp_path: Path) -> None:
    run = _run(tmp_path, ["503stall", "ok"])

    assert run.curl_calls == 1
    assert run.mail is not None
    assert "returned HTTP 503" in run.mail


def test_the_default_budget_stops_retries_that_each_time_out(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "35", "35"], {"HEALTHCHECK_TIMEOUT_SEC": "15", "HEALTHCHECK_RETRY_DELAY_SEC": "3"})

    # The first pause (3 to 4) plus a 16 second allowance fits in 20 (the stub curl takes no time).
    # The next pause (6 to 7) no longer does.
    assert run.curl_calls == 2
    assert run.mail is not None
    assert "retry budget of 20s reached" in run.mail


def test_the_final_attempts_curl_diagnostics_are_kept_with_an_unaccepted_status(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "503stall"])

    assert run.mail is not None
    assert "attempt 2: HTTP 503, curl exit 28: curl: (28) Operation timed out" in run.mail


def test_a_fractional_timeout_still_counts_against_the_budget(tmp_path: Path) -> None:
    run = _run(
        tmp_path,
        ["35", "ok"],
        {"HEALTHCHECK_TIMEOUT_SEC": "85.5", "HEALTHCHECK_RETRY_DELAY_SEC": "10", "HEALTHCHECK_BUDGET_SEC": "90"},
    )

    assert run.curl_calls == 1
    assert run.mail is not None
    assert "retry budget of 90s reached" in run.mail


def test_the_default_pauses_confirm_an_outage_within_about_fifteen_seconds(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "35", "35"], {"HEALTHCHECK_RETRY_DELAY_SEC": ""})

    pauses = [int(p) for p in run.sleeps]
    assert len(pauses) == 2
    assert sum(pauses) <= 15


def test_the_state_file_keeps_the_attempts_and_the_evidence_while_the_alert_is_suppressed(tmp_path: Path) -> None:
    first = _run(tmp_path, ["35", "35", "35"])
    second = _run(tmp_path, ["35", "35", "35"])

    assert first.mail is not None
    assert second.mail is None
    for state in (first.state, second.state):
        assert "last_evidence=Attempts: HTTPS probe failed" in state
        assert "curl exit 35" in state
        assert "Unit state: ActiveState=active" in state


def test_an_http_200_that_curl_did_not_finish_is_retried(tmp_path: Path) -> None:
    run = _run(tmp_path, ["200stall", "ok"])

    assert run.curl_calls == 2
    assert run.mail is None
    assert "NOTE: HEALTHCHECK_BLIP attempts=2 code=28" in run.log


def test_an_attempt_count_with_a_leading_zero_is_decimal(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "35", "35", "35", "ok"], {"HEALTHCHECK_ATTEMPTS": "08"})

    assert run.curl_calls == 5
    assert run.mail is None


class _Run:
    def __init__(self, curl_calls: int, mail: str | None, log: str, state: str) -> None:
        self.curl_calls = curl_calls
        self.mail = mail
        self.log = log
        self.state = state
        self.sleeps: list[str] = []
        self.journal: list[str] = []


def _run(tmp_path: Path, script: list[str], overrides: dict[str, str] | None = None) -> _Run:
    stubs = tmp_path / "bin"
    stubs.mkdir(exist_ok=True)
    (tmp_path / "curl-calls").unlink(missing_ok=True)
    (tmp_path / "sleeps").unlink(missing_ok=True)
    (tmp_path / "mail").unlink(missing_ok=True)
    (tmp_path / "logger").unlink(missing_ok=True)
    (tmp_path / "curl-script").write_text("\n".join(script) + "\n")
    (stubs / "curl").write_text(_CURL.format(dir=tmp_path))
    (stubs / "systemctl").write_text(_SYSTEMCTL)
    journal = "".join(f"echo 'journal line {i}'\n" for i in range(1, 21))
    (stubs / "journalctl").write_text("#!/usr/bin/env bash\n" + journal)
    (stubs / "sleep").write_text(f'#!/usr/bin/env bash\necho "$1" >>"{tmp_path}/sleeps"\n')
    (stubs / "logger").write_text(f'#!/usr/bin/env bash\necho "$*" >>"{tmp_path}/logger"\n')
    (stubs / "sendmail").write_text(f'#!/usr/bin/env bash\ncat >"{tmp_path}/mail"\n')
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    scratch = tmp_path / "scratch"
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("HEALTHCHECK_") and k != "INVOCATION_ID"},
        "HEALTHCHECK_EMAIL_TO": "ops@example.com",
        "HEALTHCHECK_RETRY_DELAY_SEC": "0",
        "HOME_WARDEN_SKIP_HOST_GUARD": "1",
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "SCRATCH_DIR": str(scratch),
        **(overrides or {}),
    }
    result = subprocess.run([str(HEALTHCHECK)], capture_output=True, env=env, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    mail = tmp_path / "mail"
    calls = tmp_path / "curl-calls"
    sleeps = tmp_path / "sleeps"
    run = _Run(
        curl_calls=int(calls.read_text()),
        mail=mail.read_text() if mail.exists() else None,
        log=(scratch / "healthcheck.log").read_text(),
        state=(scratch / "healthcheck.state").read_text(),
    )
    run.sleeps = sleeps.read_text().split() if sleeps.exists() else []
    logged = tmp_path / "logger"
    run.journal = logged.read_text().splitlines() if logged.exists() else []
    return run


def test_the_mail_fallback_sets_a_display_name_from_and_keeps_the_envelope_bare(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (tmp_path / "curl-script").write_text("35\n35\n35\n")
    (stubs / "curl").write_text(_CURL.format(dir=tmp_path))
    (stubs / "systemctl").write_text(_SYSTEMCTL)
    (stubs / "journalctl").write_text("#!/usr/bin/env bash\nexit 0\n")
    (stubs / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
    (stubs / "logger").write_text("#!/usr/bin/env bash\nexit 0\n")
    (stubs / "mail").write_text(
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$@" >"{tmp_path}/mail-args"\ncat >"{tmp_path}/mail"\n'
    )
    for tool in ("bash", "cat", "date", "hostname", "mkdir", "mv", "rm"):
        resolved = shutil.which(tool)
        assert resolved is not None
        (stubs / tool).symlink_to(resolved)
    for stub in stubs.iterdir():
        if not stub.is_symlink():
            stub.chmod(0o755)
    scratch = tmp_path / "scratch"
    path_without_sendmail = [
        part for part in os.environ["PATH"].split(os.pathsep) if not (Path(part) / "sendmail").exists()
    ]
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("HEALTHCHECK_") and k != "INVOCATION_ID"},
        "HEALTHCHECK_EMAIL_FROM": "home-warden@example.com",
        "HEALTHCHECK_EMAIL_TO": "ops@example.com",
        "HEALTHCHECK_RETRY_DELAY_SEC": "0",
        "HOME_WARDEN_SKIP_HOST_GUARD": "1",
        "PATH": os.pathsep.join([str(stubs), *path_without_sendmail]),
        "SCRATCH_DIR": str(scratch),
    }
    result = subprocess.run([str(HEALTHCHECK)], capture_output=True, env=env, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    args = (tmp_path / "mail-args").read_text().splitlines()
    mail = (tmp_path / "mail").read_text()
    assert "-r" in args
    assert args[args.index("-r") + 1] == "home-warden@example.com"
    assert "-a" in args
    from_header = args[args.index("-a") + 1]
    assert from_header.startswith('From: "Home Warden (')
    assert from_header.endswith("<home-warden@example.com>")
    assert "Sent by: Home Warden on " in mail
    assert "healthcheck (UNHEALTHY)" in mail


def test_a_display_name_email_from_keeps_only_the_bare_mailbox(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "35", "35"], {"HEALTHCHECK_EMAIL_FROM": "Ops <ops@example.com>"})
    assert run.mail is not None
    assert 'From: "Home Warden (' in run.mail
    assert "<ops@example.com>" in run.mail
    assert "Ops <ops@example.com>" not in run.mail
