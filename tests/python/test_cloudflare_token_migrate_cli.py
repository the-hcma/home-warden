"""TEMPORARY (home-warden#273): --confirm-revoked and the CLI of cloudflare_token_migrate; delete with it."""
# ruff: noqa: F401, F811

from __future__ import annotations

import io
import os
import stat
import urllib.error
from pathlib import Path
from typing import Any, NoReturn

import pytest
from cloudflare_token_migrate_fakes import GROUPS, NEW_TOKEN, OLD_KEY, FakeCf, _http_error, _migrate, creds

from app import cloudflare_token_migrate as ctm
from app import cloudflare_token_migrate_cli as cli


def test_confirm_revoked_reports_but_keeps_the_backup(creds: Path) -> None:
    cf = FakeCf()
    _migrate(creds, apply=True, cf=cf)
    backup = ctm._backup_path(creds)
    with pytest.raises(ctm.MigrationError, match="STILL WORKS"):
        ctm.confirm_revoked(creds, cf=cf)
    cf.key_alive = False
    assert "rejected" in ctm.confirm_revoked(creds, cf=cf)
    assert backup.exists()


def test_confirm_revoked_does_not_call_a_5xx_dead(creds: Path) -> None:
    ctm._backup_path(creds).write_text(creds.read_text())

    def flaky(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> NoReturn:
        raise _http_error(503)

    with pytest.raises(ctm.MigrationError, match="could not tell"):
        ctm.confirm_revoked(creds, cf=flaky)
    assert ctm._backup_path(creds).exists()


def test_confirm_revoked_reports_a_damaged_backup(creds: Path) -> None:
    ctm._backup_path(creds).write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(ctm.MigrationError, match="not a readable credentials file"):
        ctm.confirm_revoked(creds, cf=FakeCf())


def test_cli_preview_skips_the_host_guard_but_apply_and_confirm_require_it(
    creds: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    guarded: list[str] = []
    monkeypatch.setattr(cli, "enforce_host_guard", lambda caller: guarded.append(caller) or False)
    monkeypatch.setattr(cli, "migrate", lambda *a, **k: ["plan"])
    assert cli.main(["--credentials", str(creds)]) == 0 and guarded == []
    assert cli.main(["--credentials", str(creds), "--apply"]) == 2
    assert cli.main(["--credentials", str(creds), "--confirm-revoked"]) == 2
    assert guarded == ["cloudflare-token-migrate", "cloudflare-token-migrate"]
    assert capsys.readouterr().out.strip() == "plan"


def test_cli_exit_codes_and_option_mapping(
    creds: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "enforce_host_guard", lambda caller: True)
    seen: dict[str, Any] = {}

    def fake(credentials: Path, *, apply: bool, options: ctm.MigrateOptions) -> list[str]:
        seen.update(apply=apply, options=options)
        raise ctm.MigrationError("boom")

    monkeypatch.setattr(cli, "migrate", fake)
    argv = ["--credentials", str(creds), "--apply", "--zone", "example.com", "--token-name", "t"]
    assert cli.main(argv) == 1
    assert (
        seen["apply"] is True and seen["options"].only_zones == ("example.com",) and seen["options"].token_name == "t"
    )
    assert "boom" in capsys.readouterr().err
