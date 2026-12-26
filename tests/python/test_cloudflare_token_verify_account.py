"""cloudflare_token_verify: the unit's account (ids, groups, reads made with its rights) (#317)."""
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


def test_numeric_user_and_group_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()

    def no_account(uid: int) -> pwd.struct_passwd:
        raise KeyError(uid)

    monkeypatch.setattr(pwd, "getpwuid", no_account)  # the synthetic ids must not depend on this host's accounts
    assert ctv._ids(ctu.UnitSpec("u", user="12345", group="23456")) == (12345, 23456, (23456,))  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(KeyError, match="needs Group="):
        ctv._ids(ctu.UnitSpec("u", user="4294967000"))  # pyright: ignore[reportPrivateUsage]
    monkeypatch.undo()
    uid = os.getuid()
    assert ctv._ids(ctu.UnitSpec("u", user=str(uid)))[0] == uid  # pyright: ignore[reportPrivateUsage]


def test_huge_numeric_ids_and_trailing_comments(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()
    with pytest.raises(KeyError, match="beyond"):
        ctv._ids(ctu.UnitSpec("u", user="99999999999", group="1"))  # pyright: ignore[reportPrivateUsage]
    (work / "conf" / "certbot-domains").write_text("  # note\nwww.example.com # trailing\n")
    lines: list[str] = []
    ctv._domains_file_names({}, work, Account(os.getuid(), os.getgid(), ()), lambda *a: lines.append(a[0]))  # pyright: ignore[reportPrivateUsage]
    assert not lines
    assert ctv._domains_file_names({}, work, Account(os.getuid(), os.getgid(), ()), lambda *a: None) == [  # pyright: ignore[reportPrivateUsage]
        "www.example.com # trailing"
    ]


def test_as_account_switches_groups_and_ids_and_restores_them(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, object]] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "getegid", lambda: 0)
    monkeypatch.setattr(os, "getgroups", lambda: [0, 4])
    monkeypatch.setattr(os, "setgroups", lambda groups: calls.append(("groups", list(groups))))
    monkeypatch.setattr(os, "setegid", lambda gid: calls.append(("gid", gid)))
    monkeypatch.setattr(os, "seteuid", lambda uid: calls.append(("uid", uid)))
    with pytest.raises(RuntimeError):
        with as_account(Account(1000, 1001, (1001, 1002))):
            calls.append(("body", None))
            raise RuntimeError
    assert calls == [
        ("groups", [1001, 1002]),
        ("gid", 1001),
        ("uid", 1000),
        ("body", None),
        ("uid", 0),
        ("gid", 0),
        ("groups", [0, 4]),
    ]


def test_credentials_path_is_read_as_the_account(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    active: list[bool] = []
    real = ctv.as_account
    real_headers = ctv._token_headers  # pyright: ignore[reportPrivateUsage]

    def headers(*args: object, **kwargs: object) -> object:
        active.append(seen.count("enter") > seen.count("exit"))  # inside an account scope when the file is read
        return real_headers(*args, **kwargs)  # pyright: ignore[reportArgumentType]

    from contextlib import contextmanager

    @contextmanager
    def spy(account: Account):
        seen.append("enter")
        with real(account):
            yield
        seen.append("exit")

    monkeypatch.setattr(ctv, "as_account", spy)
    monkeypatch.setattr(ctv, "_token_headers", headers)
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert active == [True]  # the credentials file is read inside the account scope
    assert seen[:2] == ["enter", "exit"]  # the very first account-scoped read is the credentials file
    assert seen.count("enter") >= 3  # credentials, domains file, and the catalog check


def test_as_account_undoes_a_partial_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, object]] = []

    def fail(uid: int) -> None:
        raise PermissionError

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "getegid", lambda: 0)
    monkeypatch.setattr(os, "getgroups", lambda: [0])
    monkeypatch.setattr(os, "setgroups", lambda groups: calls.append(("groups", list(groups))))
    monkeypatch.setattr(os, "setegid", lambda gid: calls.append(("gid", gid)))
    monkeypatch.setattr(os, "seteuid", fail)
    with pytest.raises(PermissionError):
        with as_account(Account(1000, 1001, (1001,))):
            pytest.fail("the body must not run with a half-switched identity")
    assert calls == [("groups", [1001]), ("gid", 1001), ("gid", 0), ("groups", [0])]


def test_challenge_log_symlinks_and_pipes_are_ignored(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    target = tmp_path / "secret.log"
    target.write_text("dns-01 challenge for a.example.com\n")
    (logs / "a.log").symlink_to(target)
    os.mkfifo(logs / "b.log")
    assert not ctv.challenge_logged(logs, "a.example.com")
    (logs / "c.log").write_text("dns-01 challenge for a.example.com\n")
    assert ctv.challenge_logged(logs, "a.example.com")


def test_unreadable_credentials_file_is_a_failed_check_and_conf_dir_defaults_to_home(work: Path) -> None:
    ini = work / "conf" / "cloudflare.ini"
    ini.chmod(0)
    unit = _unit_text(work).replace(
        'Environment="SCRATCH_DIR=/var/scratch" CONF_DIR=/var/conf', "Environment=HOME=/home/o"
    )
    runner = FakeRunner(unit, challenge_for=["www.example.com", "lab.example.org"])
    try:
        results = ctv.verify_unit(
            "u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"})
        )
        if os.getuid() != 0:  # root reads a mode-0 file anyway
            assert _status(results, "credentials", str(ini)) == ctv.STATUS_FAIL
    finally:
        ini.chmod(0o600)
    runner = FakeRunner(unit, challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    run = next(c for c in runner.calls if "/usr/bin/env" in c)
    assert any(a.startswith('--property=ReadWritePaths="-/home/o/conf/home-warden" "-') for a in run)
