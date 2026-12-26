"""cloudflare_token_verify: bounded transient runs, domains, zone paging (#317)."""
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
from app import cloudflare_token_verify_cli as cli
from app.cloudflare_token_run import Account, as_account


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


def test_cli_refuses_both_dns_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import cloudflare_token_verify_cli as cli

    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["--unit", "u.service", "--dns-target", "203.0.113.10", "--dns-declared", "/x.yml"]) == 2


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


def test_certbot_identifier_object_log_format_is_recognised(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text(
        "dns-01 challenge for Identifier(typ=IdentifierType(dns), value='sub.example.com')\n"
    )
    assert ctv.challenge_logged(tmp_path, "sub.example.com")
    assert not ctv.challenge_logged(tmp_path, "example.com")
    assert not ctv.challenge_logged(tmp_path, "ub.example.com")


def test_catalog_option_adds_to_the_units_own_catalog_and_a_missing_default_is_reported(
    work: Path, tmp_path: Path
) -> None:
    home = tmp_path / "home"
    heal = str(work / "scripts/catalog-heal")
    unit = _unit_text(work, exec_start=heal).replace("Environment=PATH=", f"Environment=HOME={home} PATH=")
    runner = FakeRunner(unit, challenge_for=[])
    results = ctv.verify_unit("h.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert any(r.check == "domains" and r.status == ctv.STATUS_FAIL and "services.json" in r.subject for r in results)

    (home / ".config" / "home-warden").mkdir(parents=True)
    (home / ".config" / "home-warden" / "services.json").write_text(
        '{"services": [{"name": "a", "kind": "proxy", "server_name": "unit.example.com"}]}'
    )
    extra = tmp_path / "extra.json"
    extra.write_text('{"services": [{"name": "b", "kind": "proxy", "server_name": "extra.example.com"}]}')
    names = ["www.example.com", "lab.example.org", "unit.example.com", "extra.example.com"]
    results = ctv.verify_unit(
        "h.service",
        runner=FakeRunner(unit, challenge_for=names),
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(catalog_path=extra),
    )
    assert _status(results, "dns-01", "unit.example.com") == ctv.STATUS_OK
    assert _status(results, "dns-01", "extra.example.com") == ctv.STATUS_OK


def test_quoted_environment_file_path_and_unclosed_quote() -> None:
    spec = ctu.parse_unit("u", '[Service]\nEnvironmentFile="-/srv/unit.env"\nEnvironmentFile=/srv/b.env\n')
    assert spec.env_files == ['"-/srv/unit.env"', "/srv/b.env"]  # kept raw: systemd does not unquote the path
    seen: list[tuple[str, ...]] = []
    assert ctu.load_environment(spec, lambda *a: seen.append(a)) is None
    assert seen and "not an absolute path" in seen[0][3]
    with pytest.raises(ValueError, match="does not close"):
        ctu.parse_env_file('A="first\\nCLOUDFLARE_CREDENTIALS=/x"\\n')


def test_execstart_credentials_override_is_not_mirrored(work: Path) -> None:
    heal = f"{work}/scripts/catalog-heal --cloudflare-credentials /srv/legacy.ini"
    results = ctv.verify_unit(
        "h.service", runner=FakeRunner(_unit_text(work, exec_start=heal), challenge_for=[]), cf_get=_cf_get({})
    )
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]


def test_dns_only_is_forwarded_and_the_owners_local_bin_is_on_the_path(work: Path) -> None:
    unit = _unit_text(work).replace("Environment=PATH=/usr/bin:/bin", "Environment=HOME=/home/o PATH=/usr/bin:/bin")
    runner = FakeRunner(unit, challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit(
        "u.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(dns_target="203.0.113.10", dns_only=("mail.example.com",)),
    )
    run = next(c for c in runner.calls if any(a.endswith("dns-sync") for a in c))
    assert run[-4:] == ["--target", "203.0.113.10", "--dns-only", "mail.example.com"]
    assert "--setenv=PATH=/home/o/.local/bin:/usr/bin:/bin" in run


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf"])
def test_cli_rejects_a_bad_timeout(timeout: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["--unit", "u.service", "--timeout", timeout]) == 2


def test_cli_dns_only_needs_dns_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["--unit", "u.service", "--dns-only", "x.example.com"]) == 2


def test_escaped_trailing_backslash_does_not_continue_an_env_line() -> None:
    assert ctu.parse_env_file("A=/srv/a\\\\\nB=/srv/b\n") == {"A": "/srv/a\\", "B": "/srv/b"}
    assert ctu.parse_env_file("A=/srv/a\\\nb\n") == {"A": "/srv/ab"}


@pytest.mark.parametrize(
    "exec_start",
    [
        "{w}/scripts/catalog-heal --services-json /srv/other.json",
        "{w}/scripts/catalog-heal --certbot-domains-file /srv/d",
        "{w}/scripts/catalog-heal --cloudflare-cred /srv/c.ini",
        "/usr/bin/env CLOUDFLARE_CREDENTIALS=/srv/c.ini {w}/scripts/catalog-heal",
    ],
)
def test_other_input_overrides_in_execstart_are_refused(work: Path, exec_start: str) -> None:
    unit = _unit_text(work, exec_start=exec_start.format(w=work))
    results = ctv.verify_unit("h.service", runner=FakeRunner(unit, challenge_for=[]), cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]


def test_percent_escapes_and_environment_backslashes_are_refused(work: Path) -> None:
    for extra in ("Environment=X=%%\n", "Environment=CLOUDFLARE_CREDENTIALS=/srv/old\\x2eini\n"):
        unit = _unit_text(work) + extra
        results = ctv.verify_unit("h.service", runner=FakeRunner(unit, challenge_for=[]), cf_get=_cf_get({}))
        assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)], extra


def test_trailing_slash_paths_and_result_lines_with_spaces(work: Path) -> None:
    unit = _unit_text(work).replace("Environment=PATH=", "Environment=CLOUDFLARE_CREDENTIALS=/srv/dir/ PATH=")
    results = ctv.verify_unit("u.service", runner=FakeRunner(unit, challenge_for=[]), cf_get=_cf_get({}))
    assert any(r.check == "credentials" and r.status == ctv.STATUS_FAIL for r in results)
    line = ctv.Result("u.service", "domains", "/srv/a b\nc%d", ctv.STATUS_FAIL, "x").format()
    assert "\n" not in line and "subject=/srv/a%20b%0Ac%25d " in line


def test_an_unset_path_stays_unset_for_dns_sync(work: Path) -> None:
    unit = _unit_text(work).replace("PATH=/usr/bin:/bin", "").replace("Environment=HOME=/h", "Environment=HOME=/h")
    runner = FakeRunner(unit, challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit(
        "u.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(dns_target="203.0.113.10"),
    )
    run = next((c for c in runner.calls if any(a.endswith("dns-sync") for a in c)), [])
    assert not any(a.startswith("--setenv=PATH=") for a in run)


def test_cli_makes_a_relative_dns_declared_absolute(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.chdir(tmp_path)
    seen: list[ctv.VerifyOptions] = []
    monkeypatch.setattr(cli, "verify_units", lambda units, runner, options: seen.append(options) or [])
    cli.main(["--unit", "u.service", "--dns-declared", "dns/external.yml"])
    assert seen[0].dns_declared == str(tmp_path / "dns" / "external.yml")
