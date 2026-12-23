"""scripts/deploy reports "no change" on a host that is not Linux (a dev machine has no systemd)."""

import os
import stat
import subprocess
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[2] / "scripts" / "deploy"


def _run(tmp_path: Path, uname_out: str) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    uname = bin_dir / "uname"
    uname.write_text(f"#!/bin/sh\necho {uname_out}\n")
    uname.chmod(uname.stat().st_mode | stat.S_IXUSR)
    # A sibling setup-service stub proves whether deploy delegated to it.
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "deploy").write_text(DEPLOY.read_text())
    (scripts / "deploy").chmod(0o755)
    stub = scripts / "setup-service"
    stub.write_text("#!/bin/sh\necho SETUP_RAN\nexit 0\n")
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    return subprocess.run([str(scripts / "deploy")], capture_output=True, text=True, env=env, check=False)


def test_non_linux_skips_with_no_change_exit(tmp_path: Path) -> None:
    result = _run(tmp_path, "Darwin")
    assert result.returncode == 1
    assert "DEPLOY_SKIPPED" in result.stdout
    assert "SETUP_RAN" not in result.stdout


def test_linux_delegates_to_setup_service(tmp_path: Path) -> None:
    result = _run(tmp_path, "Linux")
    assert result.returncode == 0
    assert "SETUP_RAN" in result.stdout
