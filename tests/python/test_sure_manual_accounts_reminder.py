"""scripts/sure-manual-accounts-reminder: stub sendmail, bounded hostname."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "sure-manual-accounts-reminder"


def test_reminder_mails_via_stub_sendmail(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{captured!s}\nexit 0\n")
    (stubs / "hostname").write_text("#!/usr/bin/env bash\necho reminder.host.test\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    env = {
        **os.environ,
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "SURE_REMINDER_MAIL_CMD": str(stubs / "sendmail"),
        "SURE_REMINDER_TO": "operator@example.test",
        "SURE_REMINDER_HOSTNAME_TIMEOUT_SEC": "1",
    }
    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "NOTE: REMINDER_SENT to=operator@example.test" in result.stdout
    mailed = captured.read_text()
    assert "To: operator@example.test" in mailed
    assert "From: sure-reminder@reminder.host.test" in mailed
    assert "Merrill" in mailed
    assert "double-counts" in mailed
    assert "activity/trade" in mailed
    assert "Positions snapshots" in mailed


def test_hostname_timeout_falls_back_to_tron(tmp_path: Path) -> None:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    captured = tmp_path / "mail.out"
    (stubs / "sendmail").write_text(f"#!/usr/bin/env bash\nset -uo pipefail\ncat >{captured!s}\nexit 0\n")
    # Hang until killed by timeout(1); script must still mail with @tron.
    (stubs / "hostname").write_text("#!/usr/bin/env bash\nwhile true; do sleep 60; done\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    env = {
        **os.environ,
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "SURE_REMINDER_MAIL_CMD": str(stubs / "sendmail"),
        "SURE_REMINDER_TO": "operator@example.test",
        "SURE_REMINDER_HOSTNAME_TIMEOUT_SEC": "1",
    }
    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "NOTE: REMINDER_SENT" in result.stdout
    assert "From: sure-reminder@tron" in captured.read_text()
