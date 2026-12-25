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
