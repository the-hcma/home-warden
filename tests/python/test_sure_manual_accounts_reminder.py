"""scripts/sure-manual-accounts-reminder: stub sendmail, bounded hostname."""

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "sure-manual-accounts-reminder"


def _base_env(stubs: Path, overrides: dict[str, str]) -> dict[str, str]:
    env = {
        **os.environ,
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        # Command name only — absolute stub paths break when basetemp contains spaces
        # (script splits MAIL_CMD on whitespace). Stub-first PATH selects the right binary.
        "SURE_REMINDER_MAIL_CMD": "sendmail",
        "SURE_REMINDER_TO": "operator@example.test",
        "SURE_REMINDER_HOSTNAME_TIMEOUT_SEC": "1",
        # Pin a valid send timeout so a parent-shell SURE_REMINDER_TIMEOUT_SEC=0 cannot break delivery tests.
        "SURE_REMINDER_TIMEOUT_SEC": "30",
        # Force hostname-derived From even if the parent shell exported one.
        "SURE_REMINDER_FROM": "",
    }
    env.update(overrides)
    return env


def test_reminder_mails_via_stub_sendmail(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(
        f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{shlex.quote(str(captured))}\nexit 0\n"
    )
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho reminder.host.test\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(stubs, {}),
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "NOTE: REMINDER_SENT to=operator@example.test" in result.stdout
    mailed = captured.read_text()
    assert "To: operator@example.test" in mailed
    assert 'From: "Home Warden (reminder)" <sure-reminder@reminder.host.test>' in mailed
    assert "Sent by: Home Warden on reminder · sure reminder (monthly)" in mailed
    assert "Merrill" in mailed
    assert "disable or delete" in mailed
    assert "activity/trade" in mailed
    assert "Positions snapshots" in mailed


def test_hostname_timeout_falls_back_to_example_com(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(
        f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{shlex.quote(str(captured))}\nexit 0\n"
    )
    # Hang the FQDN lookup until timeout(1) kills it. The short host still answers.
    (stubs / "hostname").write_text(
        '#!/usr/bin/env bash\nif [[ "${1:-}" == "-f" ]]; then\n  while true; do sleep 60; done\nfi\necho reminder\n'
    )
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(stubs, {}),
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "NOTE: REMINDER_SENT" in result.stdout
    mailed = captured.read_text()
    assert 'From: "Home Warden (reminder)" <sure-reminder@example.com>' in mailed
    assert "Sent by: Home Warden on reminder · sure reminder (monthly)" in mailed
    assert "Home Warden (example)" not in mailed
    assert "Home Warden on example" not in mailed


def test_a_hung_short_hostname_falls_back_without_naming_example(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(
        f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{shlex.quote(str(captured))}\nexit 0\n"
    )
    (stubs / "hostname").write_text("#!/usr/bin/env bash\nwhile true; do sleep 60; done\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(stubs, {"HOSTNAME": "reminder.host.test"}),
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    mailed = captured.read_text()
    assert 'From: "Home Warden (reminder)" <sure-reminder@example.com>' in mailed
    assert "Sent by: Home Warden on reminder · sure reminder (monthly)" in mailed
    assert "Home Warden (example)" not in mailed


def test_a_display_name_that_contains_a_mailbox_keeps_the_last_mailbox(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(
        f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{shlex.quote(str(captured))}\nexit 0\n"
    )
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho reminder.host.test\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(
            stubs,
            {"SURE_REMINDER_FROM": '"Ops <legacy@example.com>" <alerts@example.com>'},
        ),
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    mailed = captured.read_text()
    assert 'From: "Home Warden (reminder)" <alerts@example.com>' in mailed
    assert "legacy@example.com" not in mailed


def test_a_quoted_local_part_survives_from_extraction(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(
        f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{shlex.quote(str(captured))}\nexit 0\n"
    )
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho reminder.host.test\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(stubs, {"SURE_REMINDER_FROM": 'Ops <"ops team"@example.com>'}),
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    mailed = captured.read_text()
    assert '<"ops team"@example.com>' in mailed


def test_a_quoted_local_part_with_angle_brackets_survives_from_extraction(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(
        f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{shlex.quote(str(captured))}\nexit 0\n"
    )
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho reminder.host.test\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(stubs, {"SURE_REMINDER_FROM": 'Ops <"ops<team>"@example.com>'}),
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    mailed = captured.read_text()
    assert '<"ops<team>"@example.com>' in mailed
    assert "Ops <" not in mailed


def test_a_display_name_from_override_keeps_only_the_bare_mailbox(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(
        f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{shlex.quote(str(captured))}\nexit 0\n"
    )
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho reminder.host.test\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(stubs, {"SURE_REMINDER_FROM": "Ops <ops@example.com>"}),
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    mailed = captured.read_text()
    assert 'From: "Home Warden (reminder)" <ops@example.com>' in mailed
    assert "Ops <ops@example.com>" not in mailed


def test_missing_recipient_fails(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "sendmail").write_text("#!/usr/bin/env bash\nexit 0\n")
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho x\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    env = _base_env(stubs, {})
    del env["SURE_REMINDER_TO"]
    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert result.returncode == 1
    assert "ERROR: SURE_REMINDER_TO_REQUIRED" in result.stderr


def test_zero_timeout_rejected(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "sendmail").write_text("#!/usr/bin/env bash\nexit 0\n")
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho x\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=_base_env(stubs, {"SURE_REMINDER_TIMEOUT_SEC": "0"}),
        timeout=15,
        check=False,
    )
    assert result.returncode == 1
    assert "ERROR: BAD_TIMEOUT" in result.stderr
