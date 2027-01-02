"""scripts/healthcheck sends its mail through sendmail, or mailutils / bsd-mailx `mail` as the fallback (#373).

The From header carries the display name Home Warden (<host>) while the envelope stays a bare mailbox. Runs the real
script with every probe failing (stub curl exit 35), stub systemctl and a stub `mail` on a restricted PATH.
"""

import os
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HEALTHCHECK = REPO / "scripts" / "healthcheck"

_CURL_ALWAYS_RESET = """#!/usr/bin/env bash
echo "curl: (35) Send failure: Broken pipe" >&2
printf 000
exit 35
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


def _run_mail_fallback(
    tmp_path: Path,
    *,
    help_text: str,
    fail_first_send: bool = False,
    email_from: str = "home-warden@example.com",
) -> tuple[list[list[str]], str]:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "curl").write_text(_CURL_ALWAYS_RESET)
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
