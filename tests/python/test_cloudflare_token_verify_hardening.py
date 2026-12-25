"""cloudflare_token_verify: hardening: bounded runs, account identity, systemd syntax (#317)."""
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
    assert ctv._ids(ctu.UnitSpec("u", user="12345", group="23456")) == (12345, 23456, (23456,))  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(KeyError, match="needs Group="):
        ctv._ids(ctu.UnitSpec("u", user="4294967000"))  # pyright: ignore[reportPrivateUsage]
    uid = os.getuid()
    assert ctv._ids(ctu.UnitSpec("u", user=str(uid)))[0] == uid  # pyright: ignore[reportPrivateUsage]


def test_domains_file_that_is_not_utf8_is_a_failed_check(work: Path) -> None:
    (work / "conf" / "certbot-domains").write_bytes(b"www.example.com\n\xff")
    runner = FakeRunner(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert any(r.check == "domains" and r.status == ctv.STATUS_FAIL for r in results)


def test_heal_unit_includes_the_web_ui_fqdn_from_the_units_config(work: Path, tmp_path: Path) -> None:
    config = tmp_path / "home" / ".config" / "home-warden"
    config.mkdir(parents=True)
    (config / "services.json").write_text('{"services": []}')
    (config / "config.toml").write_text('fqdn = "warden.example.com"\n')
    unit = _unit_text(work, exec_start=str(work / "scripts/catalog-heal")).replace(
        "Environment=PATH=", f"Environment=HOME={tmp_path / 'home'} PATH="
    )
    names = ["www.example.com", "lab.example.org", "warden.example.com"]
    results = ctv.verify_unit(
        "h.service",
        runner=FakeRunner(unit, challenge_for=names),
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
    )
    assert _status(results, "dns-01", "warden.example.com") == ctv.STATUS_OK


def test_certbot_run_is_bounded_sandboxed_and_stopped_on_timeout(work: Path) -> None:
    class Timeout(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            proc = super().__call__(argv, timeout)
            return subprocess.CompletedProcess(argv, 124, "", "") if "/usr/bin/env" in argv else proc

    runner = Timeout(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    run = next(c for c in runner.calls if "/usr/bin/env" in c)
    unit_name = next(a for a in run if a.startswith("--unit=")).split("=", 1)[1]
    assert "--property=RuntimeMaxSec=1800" in run
    assert "--property=ProtectSystem=full" in run
    assert any(a.startswith('--property=ReadWritePaths="-/var/conf" "-') for a in run)
    assert ["systemctl", "stop", f"{unit_name}.service"] in runner.calls
    assert _status(results, "dns-01", "www.example.com") == ctv.STATUS_FAIL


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


def test_unit_that_cannot_be_stopped_keeps_its_scratch(work: Path) -> None:
    class Stuck(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            proc = super().__call__(argv, timeout)
            if "/usr/bin/env" in argv:
                return subprocess.CompletedProcess(argv, 124, "", "")
            if argv[:2] == ["systemctl", "stop"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return proc

    runner = Stuck(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    failed = next(r for r in results if r.check == "dns-01" and r.subject == "www.example.com")
    assert "could not be stopped" in failed.detail
    kept = Path(failed.detail.rsplit("kept ", 1)[1])
    assert kept.is_dir()
    shutil.rmtree(kept)


def test_dns_sync_run_is_bounded_and_stopped_on_timeout(work: Path) -> None:
    class Timeout(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            proc = super().__call__(argv, timeout)
            return subprocess.CompletedProcess(argv, 124, "", "") if any(a.endswith("dns-sync") for a in argv) else proc

    runner = Timeout(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit(
        "u.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(dns_target="203.0.113.10"),
    )
    run = next(c for c in runner.calls if any(a.endswith("dns-sync") for a in c))
    name = next(a for a in run if a.startswith("--unit=")).split("=", 1)[1]
    assert "--property=RuntimeMaxSec=300" in run
    assert ["systemctl", "stop", f"{name}.service"] in runner.calls


def test_numeric_home_and_double_quoted_escapes() -> None:
    assert ctu.parse_env_file("A=\"/srv/\\$x\\ny\"\nB='lit\\eral'\n") == {"A": "/srv/$x\\ny", "B": "lit\\eral"}
    spec = ctu.UnitSpec("u", user=str(os.getuid()))
    env = ctu.load_environment(spec, lambda *a: None)
    assert env is not None and env.get("HOME") == pwd.getpwuid(os.getuid()).pw_dir


def test_cli_refuses_both_dns_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import cloudflare_token_verify_cli as cli

    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["--unit", "u.service", "--dns-target", "203.0.113.10", "--dns-declared", "/x.yml"]) == 2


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
    real = ctv.as_account

    from contextlib import contextmanager

    @contextmanager
    def spy(account: Account):
        seen.append("enter")
        with real(account):
            yield
        seen.append("exit")

    monkeypatch.setattr(ctv, "as_account", spy)
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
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


def test_comment_lines_neither_continue_nor_swallow_the_next_setting() -> None:
    text = "[Service]\n# note \\\nEnvironmentFile=/x.env\nEnvironment=A=1 \\\n# inside\n  B=2\nUser=u\n"
    spec = ctu.parse_unit("u", text)
    assert spec.env_files == ["/x.env"]
    assert spec.environment == {"A": "1", "B": "2"}
    assert spec.user == "u"


def _pages(pages: list[list[dict[str, str]]], total: int | None = None) -> ctv.CfGet:
    def get(url: str, headers: dict[str, str]) -> dict:
        page = int(url.rsplit("page=", 1)[1])
        return {
            "result": pages[min(page, len(pages)) - 1],
            "result_info": {"total_pages": total if total is not None else len(pages)},
        }

    return get


def test_zone_listing_reads_every_page_and_gives_up_after_the_page_limit() -> None:
    pages = [[{"name": "a.example.com", "id": "1"}], [{"name": "b.example.com", "id": "2"}]]
    zones = ctv._list_zones({}, _pages(pages))  # pyright: ignore[reportPrivateUsage]
    assert zones == {"a.example.com": "1", "b.example.com": "2"}
    with pytest.raises(RuntimeError, match="more than"):
        ctv._list_zones({}, _pages(pages, total=ctv.MAX_ZONE_PAGES + 1))  # pyright: ignore[reportPrivateUsage]
