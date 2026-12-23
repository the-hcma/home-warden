"""scripts/deploy reports "no change" on a machine with no home-warden host pin at all."""

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _run(
    tmp_path: Path, *, pinned: bool, pin_name: str | None = None, args: tuple[str, ...] = ()
) -> subprocess.CompletedProcess[str]:
    scripts = tmp_path / "scripts"
    (scripts / "lib").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "deploy", scripts / "deploy")
    shutil.copy(ROOT / "scripts" / "lib" / "host-guard", scripts / "lib" / "host-guard")
    stub = scripts / "setup-service"
    stub.write_text('#!/usr/bin/env bash\necho "SETUP_RAN $*"\n')
    stub.chmod(0o755)
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    if pinned:
        short_host = subprocess.run(["hostname", "-s"], capture_output=True, text=True, check=True).stdout.strip()
        (home / ".config" / "home-warden-host").write_text((pin_name or short_host) + "\n")
    env = {k: v for k, v in os.environ.items() if k != "HOME_WARDEN_SKIP_HOST_GUARD"}
    return subprocess.run(
        ["bash", str(scripts / "deploy"), *args],
        capture_output=True,
        text=True,
        check=False,
        env={**env, "HOME": str(home)},
    )


def test_not_pinned_skips_with_no_change_exit(tmp_path: Path) -> None:
    result = _run(tmp_path, pinned=False)
    assert result.returncode == 1
    assert "DEPLOY_SKIPPED" in result.stdout
    assert "SETUP_RAN" not in result.stdout


def test_pin_naming_another_host_still_reaches_setup_service(tmp_path: Path) -> None:
    result = _run(tmp_path, pinned=True, pin_name="some-other-host")
    assert "DEPLOY_SKIPPED" not in result.stdout
    assert "SETUP_RAN" in result.stdout


def test_pinned_to_this_host_runs_setup_service(tmp_path: Path) -> None:
    result = _run(tmp_path, pinned=True)
    assert result.returncode == 0
    assert "SETUP_RAN" in result.stdout


def test_explicit_arguments_still_reach_setup_service_when_not_pinned(tmp_path: Path) -> None:
    result = _run(tmp_path, pinned=False, args=("--confirm-host",))
    assert result.returncode == 0
    assert "SETUP_RAN --confirm-host" in result.stdout
