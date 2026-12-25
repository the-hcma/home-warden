"""cloudflare_token_verify: reading systemd unit and env-file syntax faithfully (#317)."""
# ruff: noqa: F401, F811  (the `work` pytest fixture is imported, and each test names it as a parameter)

from __future__ import annotations

import os
import pwd
import shutil
import subprocess
from pathlib import Path

import pytest
from cloudflare_token_fakes import FakeRunner, _cf_get, _status, _unit_text, work

from app import cloudflare_token_unit as ctu
from app import cloudflare_token_verify as ctv
from app.cloudflare_token_run import Account, as_account


def test_stale_daemon_reload_and_specifiers_fail_before_anything_runs(work: Path) -> None:
    class Stale(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["systemctl", "show"]:
                return subprocess.CompletedProcess(argv, 0, "yes\n", "")
            return super().__call__(argv, timeout)

    stale = Stale(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=stale, cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]
    assert "daemon-reload" in results[0].detail

    spec = FakeRunner(_unit_text(work, extra="Environment=X=%h/conf"), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=spec, cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]
    assert "specifiers" in results[0].detail


def test_numeric_home_and_double_quoted_escapes() -> None:
    assert ctu.parse_env_file("A=\"/srv/\\$x\\ny\"\nB='lit\\eral'\n") == {"A": "/srv/$x\\ny", "B": "lit\\eral"}
    spec = ctu.UnitSpec("u", user=str(os.getuid()))
    env = ctu.load_environment(spec, lambda *a: None)
    assert env is not None and env.get("HOME") == pwd.getpwuid(os.getuid()).pw_dir


def test_specifier_in_a_comment_is_fine_and_unknown_reload_state_fails(work: Path) -> None:
    commented = FakeRunner(_unit_text(work, extra="# %h resolves to the home directory"), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=commented, cf_get=_cf_get({}))
    assert all("specifiers" not in r.detail for r in results)

    class Unknown(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["systemctl", "show"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return super().__call__(argv, timeout)

    results = ctv.verify_unit("u.service", runner=Unknown(_unit_text(work), challenge_for=[]), cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]
    assert "could not be established" in results[0].detail

    for spelling in ("UnsetEnvironment=CLOUDFLARE_CREDENTIALS", "UnsetEnvironment = CLOUDFLARE_CREDENTIALS"):
        unset = FakeRunner(_unit_text(work, extra=spelling), challenge_for=[])
        results = ctv.verify_unit("u.service", runner=unset, cf_get=_cf_get({}))
        assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]


def test_working_directory_tilde_fails(work: Path) -> None:
    runner = FakeRunner(_unit_text(work).replace(f"WorkingDirectory={work}", "WorkingDirectory=~"), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]


def test_explicitly_empty_home_is_kept() -> None:
    spec = ctu.UnitSpec("u", user=str(os.getuid()), environment={"HOME": ""})
    env = ctu.load_environment(spec, lambda *a: None)
    assert env is not None and env["HOME"] == ""


def test_comment_lines_neither_continue_nor_swallow_the_next_setting() -> None:
    text = "[Service]\n# note \\\nEnvironmentFile=/x.env\nEnvironment=A=1 \\\n# inside\n  B=2\nUser=u\n"
    spec = ctu.parse_unit("u", text)
    assert spec.env_files == ["/x.env"]
    assert spec.environment == {"A": "1", "B": "2"}
    assert spec.user == "u"


def test_env_file_continuation_keeps_its_indentation() -> None:
    assert ctu.parse_env_file('A="/srv/cloudflare  \\\n  token.ini"\n') == {"A": "/srv/cloudflare    token.ini"}
    assert ctu.parse_env_file("B=one \\\n  two\n") == {"B": "one   two"}


def test_an_optional_env_file_that_cannot_be_parsed_fails_the_check(tmp_path: Path) -> None:
    env = tmp_path / "unit.env"
    env.write_text('A="first\nsecond"\nCLOUDFLARE_CREDENTIALS=/srv/other.ini\n')
    spec = ctu.UnitSpec("u", env_files=[f"-{env}"])
    seen: list[tuple[str, str, str, str]] = []
    assert ctu.load_environment(spec, lambda *a: seen.append(a)) is None
    assert seen and seen[0][2] == ctu.STATUS_FAIL
