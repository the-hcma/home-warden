"""Behavior of setup-service's legacy systemd unit migration, run against temporary unit directories."""

from __future__ import annotations

import subprocess
import textwrap
from pathlib import Path

import pytest

SETUP = Path(__file__).resolve().parents[2] / "scripts" / "setup-service"

FUNCTIONS = (
    "preflight_nginx_dropin_dir",
    "migrate_nginx_dropin_dir",
    "migrate_legacy_unit_names",
)

NGINX_SERVICE = "[Service]\nExecStart=/usr/sbin/nginx -g 'daemon off;'\n"
WEB_SERVICE = "[Service]\nExecStart=/usr/bin/uv run home-warden-web\n"


def _extract(name: str) -> str:
    lines = SETUP.read_text().splitlines()
    start = lines.index(f"{name}() {{")
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start : end + 1])


def _migrate(units: Path, home: Path, *, dry_run: int = 0) -> subprocess.CompletedProcess[str]:
    """Run migrate_legacy_unit_names with `sudo` running the command directly and `systemctl` logged."""
    log = units.parent / "systemctl.log"
    script = textwrap.dedent(
        f"""\
        set -euo pipefail
        system_unit_dir={units}
        owner_home={home}
        dry_run={dry_run}
        run() {{
          if ((dry_run)); then printf 'DRY-RUN: %s\\n' "$*"; return 0; fi
          "$@"
        }}
        sudo() {{
          if [[ "$1" == systemctl ]]; then echo "$*" >>{log}; return 0; fi
          "$@"
        }}
        """
    )
    script += "\n".join(_extract(name) for name in FUNCTIONS) + "\nmigrate_legacy_unit_names\n"
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)


@pytest.fixture
def units(tmp_path: Path) -> Path:
    path = tmp_path / "units"
    path.mkdir()
    (tmp_path / "home").mkdir()
    return path


def _systemctl_log(units: Path) -> str:
    log = units.parent / "systemctl.log"
    return log.read_text() if log.exists() else ""


def test_legacy_nginx_units_and_operator_dropins_move_to_the_nginx_names(units: Path) -> None:
    (units / "home-warden.service").write_text(NGINX_SERVICE)
    (units / "home-warden.socket").write_text("[Socket]\n")
    (units / "home-warden.service.d").mkdir()
    (units / "home-warden.service.d" / "override.conf").write_text("[Service]\nNice=5\n")
    (units / "home-warden.service.d" / "home-warden-ipv6.conf").write_text("generated\n")
    (units / "home-warden.socket.d").mkdir()
    (units / "home-warden.socket.d" / "listen.conf").write_text("[Socket]\nBacklog=9\n")

    result = _migrate(units, units.parent / "home")

    assert result.returncode == 0, result.stderr
    assert not (units / "home-warden.service").exists()
    assert not (units / "home-warden.socket").exists()
    assert not (units / "home-warden.service.d").exists()
    assert (units / "home-warden-nginx.service.d" / "override.conf").read_text() == "[Service]\nNice=5\n"
    assert not (units / "home-warden-nginx.service.d" / "home-warden-ipv6.conf").exists()
    assert (units / "home-warden-nginx.socket.d" / "listen.conf").exists()
    assert "disable --now home-warden.service home-warden.socket" in _systemctl_log(units)


def test_conflicting_dropin_is_refused_before_any_unit_is_stopped(units: Path) -> None:
    (units / "home-warden.service").write_text(NGINX_SERVICE)
    (units / "home-warden.service.d").mkdir()
    (units / "home-warden.service.d" / "override.conf").write_text("old\n")
    (units / "home-warden-nginx.service.d").mkdir()
    (units / "home-warden-nginx.service.d" / "override.conf").write_text("different\n")

    result = _migrate(units, units.parent / "home")

    assert result.returncode != 0
    assert "already exists with different content" in result.stderr
    assert _systemctl_log(units) == ""
    assert (units / "home-warden.service").exists()
    assert (units / "home-warden.service.d" / "override.conf").read_text() == "old\n"


def test_leftover_socket_next_to_the_web_backend_does_not_touch_the_backend(units: Path) -> None:
    (units / "home-warden.service").write_text(WEB_SERVICE)
    (units / "home-warden.socket").write_text("[Socket]\n")
    (units / "home-warden.service.d").mkdir()
    (units / "home-warden.service.d" / "services.conf").write_text("[Service]\nEnvironment=X=1\n")
    (units / "home-warden.socket.d").mkdir()
    (units / "home-warden.socket.d" / "listen.conf").write_text("[Socket]\nBacklog=9\n")

    result = _migrate(units, units.parent / "home")

    assert result.returncode == 0, result.stderr
    assert (units / "home-warden.service").read_text() == WEB_SERVICE
    assert (units / "home-warden.service.d" / "services.conf").exists()
    assert not (units / "home-warden-nginx.service.d").exists()
    assert not (units / "home-warden.socket").exists()
    assert (units / "home-warden-nginx.socket.d" / "listen.conf").exists()
    assert "disable --now home-warden.socket" in _systemctl_log(units)
    assert "disable --now home-warden.service" not in _systemctl_log(units)


def test_legacy_web_dropins_keep_a_file_named_like_the_generated_nginx_one(units: Path) -> None:
    (units / "home-warden-web.service").write_text(WEB_SERVICE)
    (units / "home-warden-web.service.d").mkdir()
    (units / "home-warden-web.service.d" / "home-warden-ipv6.conf").write_text("[Service]\nNice=1\n")

    result = _migrate(units, units.parent / "home")

    assert result.returncode == 0, result.stderr
    assert not (units / "home-warden-web.service").exists()
    assert not (units / "home-warden-web.service.d").exists()
    assert (units / "home-warden.service.d" / "home-warden-ipv6.conf").read_text() == "[Service]\nNice=1\n"


def test_rerun_after_a_completed_migration_changes_nothing(units: Path) -> None:
    (units / "home-warden.service").write_text(NGINX_SERVICE)
    (units / "home-warden.service.d").mkdir()
    (units / "home-warden.service.d" / "override.conf").write_text("[Service]\nNice=5\n")
    first = _migrate(units, units.parent / "home")
    assert first.returncode == 0, first.stderr
    (units / "home-warden-nginx.service").write_text(NGINX_SERVICE)
    (units / "home-warden.service").write_text(WEB_SERVICE)
    (units.parent / "systemctl.log").unlink()

    second = _migrate(units, units.parent / "home")

    assert second.returncode == 0, second.stderr
    assert _systemctl_log(units) == ""
    assert (units / "home-warden-nginx.service.d" / "override.conf").exists()
    assert (units / "home-warden.service").read_text() == WEB_SERVICE


def test_rerun_after_partial_migration_finishes_it(units: Path) -> None:
    # Drop-ins already moved, legacy unit file still present: the leftover is cleaned, nothing is lost.
    (units / "home-warden.service").write_text(NGINX_SERVICE)
    (units / "home-warden-nginx.service.d").mkdir()
    (units / "home-warden-nginx.service.d" / "override.conf").write_text("[Service]\nNice=5\n")

    result = _migrate(units, units.parent / "home")

    assert result.returncode == 0, result.stderr
    assert not (units / "home-warden.service").exists()
    assert (units / "home-warden-nginx.service.d" / "override.conf").read_text() == "[Service]\nNice=5\n"


def test_dry_run_changes_nothing(units: Path) -> None:
    (units / "home-warden.service").write_text(NGINX_SERVICE)
    (units / "home-warden.service.d").mkdir()
    (units / "home-warden.service.d" / "override.conf").write_text("x\n")

    result = _migrate(units, units.parent / "home", dry_run=1)

    assert result.returncode == 0, result.stderr
    assert "DRY-RUN: would migrate legacy systemd unit names" in result.stdout
    assert (units / "home-warden.service").exists()
    assert (units / "home-warden.service.d" / "override.conf").exists()
    assert _systemctl_log(units) == ""


def test_hidden_dropin_files_are_migrated_so_the_legacy_directory_can_be_removed(units: Path) -> None:
    (units / "home-warden.service").write_text(NGINX_SERVICE)
    (units / "home-warden.service.d").mkdir()
    (units / "home-warden.service.d" / ".keep").write_text("")
    (units / "home-warden.service.d" / "override.conf").write_text("[Service]\nNice=5\n")

    result = _migrate(units, units.parent / "home")

    assert result.returncode == 0, result.stderr
    assert not (units / "home-warden.service.d").exists()
    assert (units / "home-warden-nginx.service.d" / ".keep").exists()
    assert (units / "home-warden-nginx.service.d" / "override.conf").exists()


def test_hidden_dropin_conflict_is_refused_before_any_unit_is_stopped(units: Path) -> None:
    (units / "home-warden.service").write_text(NGINX_SERVICE)
    (units / "home-warden.service.d").mkdir()
    (units / "home-warden.service.d" / ".keep").write_text("old\n")
    (units / "home-warden-nginx.service.d").mkdir()
    (units / "home-warden-nginx.service.d" / ".keep").write_text("different\n")

    result = _migrate(units, units.parent / "home")

    assert result.returncode != 0
    assert _systemctl_log(units) == ""
