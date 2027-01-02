"""scripts/healthcheck confirms a connection-level failure before it alerts, and says what nginx was doing (#373).

Runs the real script with stub curl, systemctl, journalctl and sendmail on PATH. The stub curl plays a script, one
entry per call: `ok` answers HTTP 200, `35` and `55` fail with that curl exit (a reset connection, with the `-v` trace
curl prints first), `22` is a non-retryable exit.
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
  503stall)
    echo "12:00:00.001000 * Connected to app.example.com (127.0.0.1) port 443" >&2
    echo "12:00:00.900000 * Operation timed out after 5002 milliseconds with 0 bytes received" >&2
    echo "curl: (28) Operation timed out" >&2; printf 503; exit 28 ;;
  55long)
    for i in $(seq 24); do echo "12:00:00.0$i * filler line $i: $(printf 'x%.0s' $(seq 70))" >&2; done
    echo "12:00:00.999000 * Send failure: Broken pipe" >&2
    echo "curl: (55) Send failure: Broken pipe" >&2; printf 000; exit 55 ;;
  200stall) echo "curl: (28) Operation timed out" >&2; printf 200; exit 28 ;;
  *)
    echo "12:00:00.001000 * Connected to app.example.com (127.0.0.1) port 443" >&2
    echo "12:00:00.002000 * TLSv1.3 (OUT), TLS handshake, Client hello (1):" >&2
    echo "12:00:00.004000 * Send failure: Broken pipe" >&2
    echo "12:00:00.004100 > GET / HTTP/1.1" >&2
    echo "curl: ($step) Send failure: Broken pipe" >&2; printf 000; exit "$step" ;;
esac
"""

_SYSTEMCTL = """#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  show) echo "ActiveState=active SubState=running NRestarts=0 ActiveEnterTimestamp=Mon 2026-12-14 22:55:00 EST" ;;
esac
exit 0
"""

_MAIL_PATH_TOOLS = (
    "bash",
    "cat",
    "cut",
    "date",
    "dirname",
    "grep",
    "hostname",
    "mkdir",
    "mktemp",
    "mv",
    "rm",
    "sed",
    "tail",
    "tr",
)

_MAILUTILS_HELP = """Usage: mail [OPTION...] [address...]
  -a, --append=HEADER: VALUE     append given header
  -r, --return-address=ADDR      return address
"""

_BSD_MAILX_HELP = """usage: mail [-dEIinv] [-a header] [-b bcc-addr] [-c cc-addr] [-r from-addr]
            [-s subject] to-addr ...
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


def test_a_send_failure_broken_pipe_is_retried_like_the_other_resets(tmp_path: Path) -> None:
    run = _run(tmp_path, ["55", "ok"])

    assert run.curl_calls == 2
    assert run.mail is None
    assert "NOTE: HEALTHCHECK_BLIP attempts=2 code=55" in run.log


def test_a_failed_attempt_logs_where_the_connection_broke_even_when_the_retry_passes(tmp_path: Path) -> None:
    run = _run(tmp_path, ["55", "ok"])

    assert run.mail is None
    note = next(line for line in run.log.splitlines() if "HEALTHCHECK_ATTEMPT_FAILED" in line)
    assert "attempt=1 curl_exit=55" in note
    assert "12:00:00.002000 TLSv1.3 (OUT), TLS handshake, Client hello (1):" in note
    assert "12:00:00.004000 Send failure: Broken pipe" in note
    # Request and response header lines of the trace are not part of the handshake story.
    assert "GET / HTTP/1.1" not in note


def test_the_mail_carries_the_trace_of_every_failed_attempt_and_the_message_stays_clean(tmp_path: Path) -> None:
    run = _run(tmp_path, ["55", "55", "55"])

    assert run.mail is not None
    assert "Connection trace of each failed attempt (curl -v):" in run.mail
    assert "attempt 1 trace: 12:00:00.001000 Connected to app.example.com" in run.mail
    assert "attempt 3 trace: " in run.mail
    # The per-attempt curl message is the error line only, never the trace.
    assert "attempt 1: curl exit 55: curl: (55) Send failure: Broken pipe;" in run.mail
    assert "last_evidence=" in run.state
    assert "last_traces=" in run.state


def test_the_trace_limit_keeps_the_end_where_the_connection_broke(tmp_path: Path) -> None:
    run = _run(tmp_path, ["55long", "ok"])

    note = next(line for line in run.log.splitlines() if "HEALTHCHECK_ATTEMPT_FAILED" in line)
    trace = note.split("trace: ", 1)[1]
    assert len(trace) <= 900
    assert trace.endswith("12:00:00.999000 Send failure: Broken pipe|")


def test_an_unaccepted_status_that_curl_did_not_finish_still_records_its_trace(tmp_path: Path) -> None:
    run = _run(tmp_path, ["503stall", "ok"])

    assert run.curl_calls == 1
    assert run.mail is not None
    note = next(line for line in run.log.splitlines() if "HEALTHCHECK_ATTEMPT_FAILED" in line)
    assert "attempt=1 curl_exit=28" in note
    assert "Operation timed out after 5002 milliseconds" in note
    assert "Connection trace of each failed attempt (curl -v):" in run.mail
    assert "attempt 1 trace: 12:00:00.001000 Connected to app.example.com" in run.mail


def test_the_traces_do_not_displace_the_journal_lines_in_the_state_file(tmp_path: Path) -> None:
    run = _run(tmp_path, ["55long", "55long", "55long"])

    evidence = next(line for line in run.state.splitlines() if line.startswith("# last_evidence="))
    assert "journal line 20" in evidence
    assert "Connection trace" not in evidence
    traces = next(line for line in run.state.splitlines() if line.startswith("# last_traces="))
    # The allowance keeps the end (the last attempt, where it broke), not the start.
    assert "attempt 3 trace: " in traces
    assert traces.rstrip("|").endswith("12:00:00.999000 Send failure: Broken pipe")
    assert len(traces) <= len("# last_traces=") + 2500
    assert run.mail is not None
    assert "journal line 20" in run.mail
    assert "attempt 3 trace: " in run.mail


def test_a_probe_that_passes_first_time_leaves_no_blip_note(tmp_path: Path) -> None:
    run = _run(tmp_path, ["ok"])

    assert run.curl_calls == 1
    assert run.mail is None
    assert "HEALTHCHECK_BLIP" not in run.log
    assert "HEALTHCHECK_ATTEMPT_FAILED" not in run.log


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
    run = _run(tmp_path, ["35", "35", "35"], {"HEALTHCHECK_TIMEOUT_SEC": "14", "HEALTHCHECK_RETRY_DELAY_SEC": "3"})

    # The first pause (3 to 4) plus a 15 second allowance fits in 20 with a second to spare for a slow machine (the
    # stub curl takes no time, but a second boundary crossed while the script runs counts as elapsed time).
    # The next pause (6 to 7) plus the same allowance no longer fits.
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


def _run_mail_fallback(
    tmp_path: Path,
    *,
    help_text: str,
    fail_first_send: bool = False,
    email_from: str = "home-warden@example.com",
) -> tuple[list[list[str]], str]:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (tmp_path / "curl-script").write_text("35\n35\n35\n")
    (stubs / "curl").write_text(_CURL.format(dir=tmp_path))
    (stubs / "systemctl").write_text(_SYSTEMCTL)
    (stubs / "journalctl").write_text("#!/usr/bin/env bash\nexit 0\n")
    (stubs / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
    (stubs / "logger").write_text("#!/usr/bin/env bash\nexit 0\n")
    fail_flag = "1" if fail_first_send else "0"
    (stubs / "mail").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"help_text={help_text!r}\n"
        f'fail_first="{fail_flag}"\n'
        f'calls="{tmp_path}/mail-calls"\n'
        f'body="{tmp_path}/mail"\n'
        'if [[ "${1:-}" == "--help" ]]; then\n'
        '  printf "%s" "${help_text}"\n'
        "  exit 0\n"
        "fi\n"
        'n=$(( $(cat "${calls}.n" 2>/dev/null || echo 0) + 1 ))\n'
        'echo "${n}" >"${calls}.n"\n'
        "{\n"
        '  printf "CALL %s\\n" "${n}"\n'
        '  printf "%s\\n" "$@"\n'
        '  printf "END\\n"\n'
        '} >>"${calls}"\n'
        'if [[ "${fail_first}" == "1" && "${n}" == "1" ]]; then\n'
        "  cat >/dev/null\n"
        "  exit 1\n"
        "fi\n"
        'cat >"${body}"\n'
    )
    for tool in _MAIL_PATH_TOOLS:
        resolved = shutil.which(tool)
        assert resolved is not None
        (stubs / tool).symlink_to(resolved)
    for stub in stubs.iterdir():
        if not stub.is_symlink():
            stub.chmod(0o755)
    scratch = tmp_path / "scratch"
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("HEALTHCHECK_") and k != "INVOCATION_ID"},
        "HEALTHCHECK_EMAIL_FROM": email_from,
        "HEALTHCHECK_EMAIL_TO": "ops@example.com",
        "HEALTHCHECK_RETRY_DELAY_SEC": "0",
        "HOME_WARDEN_SKIP_HOST_GUARD": "1",
        "PATH": str(stubs),
        "SCRATCH_DIR": str(scratch),
    }
    result = subprocess.run([str(HEALTHCHECK)], capture_output=True, env=env, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    calls: list[list[str]] = []
    current: list[str] | None = None
    for line in (tmp_path / "mail-calls").read_text().splitlines():
        if line.startswith("CALL "):
            current = []
            continue
        if line == "END":
            assert current is not None
            calls.append(current)
            current = None
            continue
        assert current is not None
        current.append(line)
    mail = (tmp_path / "mail").read_text()
    return calls, mail


def test_the_mail_fallback_sets_a_display_name_from_and_keeps_the_envelope_bare(tmp_path: Path) -> None:
    calls, mail = _run_mail_fallback(tmp_path, help_text=_MAILUTILS_HELP)
    assert len(calls) == 1
    args = calls[0]
    assert "-r" in args
    assert args[args.index("-r") + 1] == "home-warden@example.com"
    assert "-a" in args
    from_header = args[args.index("-a") + 1]
    assert from_header.startswith('From: "Home Warden (')
    assert from_header.endswith("<home-warden@example.com>")
    assert "Sent by: Home Warden on " in mail
    assert "healthcheck (UNHEALTHY)" in mail


def test_bsd_mailx_sets_the_display_name_with_dash_r_and_does_not_append_from(tmp_path: Path) -> None:
    calls, mail = _run_mail_fallback(tmp_path, help_text=_BSD_MAILX_HELP)
    assert len(calls) == 1
    args = calls[0]
    assert "-a" not in args
    assert "-r" in args
    from_header = args[args.index("-r") + 1]
    assert from_header.startswith('"Home Warden (')
    assert from_header.endswith("<home-warden@example.com>")
    assert "Sent by: Home Warden on " in mail
    assert "healthcheck (UNHEALTHY)" in mail


def test_a_rejected_display_name_mail_retries_the_bare_envelope_send(tmp_path: Path) -> None:
    calls, mail = _run_mail_fallback(tmp_path, help_text=_MAILUTILS_HELP, fail_first_send=True)
    assert len(calls) == 2
    first, second = calls
    assert "-a" in first
    assert "-r" in second
    assert second[second.index("-r") + 1] == "home-warden@example.com"
    assert "-a" not in second
    assert "Sent by: Home Warden on " in mail
    assert "healthcheck (UNHEALTHY)" in mail


def test_a_display_name_email_from_keeps_only_the_bare_mailbox(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "35", "35"], {"HEALTHCHECK_EMAIL_FROM": "Ops <ops@example.com>"})
    assert run.mail is not None
    assert 'From: "Home Warden (' in run.mail
    assert "<ops@example.com>" in run.mail
    assert "Ops <ops@example.com>" not in run.mail


def test_a_display_name_that_contains_a_mailbox_keeps_the_last_mailbox(tmp_path: Path) -> None:
    run = _run(
        tmp_path,
        ["35", "35", "35"],
        {"HEALTHCHECK_EMAIL_FROM": '"Ops <legacy@example.com>" <alerts@example.com>'},
    )
    assert run.mail is not None
    assert "<alerts@example.com>" in run.mail
    assert "legacy@example.com" not in run.mail


def test_a_quoted_local_part_survives_from_extraction(tmp_path: Path) -> None:
    run = _run(tmp_path, ["35", "35", "35"], {"HEALTHCHECK_EMAIL_FROM": 'Ops <"ops team"@example.com>'})
    assert run.mail is not None
    assert '<"ops team"@example.com>' in run.mail
    assert "Ops <" not in run.mail


def test_a_quoted_local_part_with_angle_brackets_survives_from_extraction(tmp_path: Path) -> None:
    run = _run(
        tmp_path,
        ["35", "35", "35"],
        {"HEALTHCHECK_EMAIL_FROM": 'Ops <"ops<team>"@example.com>'},
    )
    assert run.mail is not None
    assert '<"ops<team>"@example.com>' in run.mail
    assert "Ops <" not in run.mail
