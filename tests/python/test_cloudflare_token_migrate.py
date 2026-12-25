"""TEMPORARY (home-warden#273): apply, backup and file handling of cloudflare_token_migrate; delete with it."""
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


def test_dry_run_changes_nothing(creds: Path) -> None:
    cf = FakeCf()
    before = creds.read_text()
    lines = _migrate(creds, apply=False, cf=cf)
    assert creds.read_text() == before
    assert not ctm._backup_path(creds).exists()
    assert all(method == "GET" for method, _ in cf.calls)
    assert any("dry run" in line for line in lines) and any("zone example.net" in line for line in lines)


def test_apply_swaps_file_and_keeps_backup(creds: Path) -> None:
    cf = FakeCf()
    lines = _migrate(creds, apply=True, cf=cf, only_zones=["example.com", "example.org"])
    body = cf.bodies[0]["policies"][0]
    assert sorted(body["resources"]) == [f"{ctm.ZONE_SCOPE}.id-example.com", f"{ctm.ZONE_SCOPE}.id-example.org"]
    assert [g["id"] for g in body["permission_groups"]] == ["g-read", "g-dns"]  # zone-scoped groups only
    assert f"dns_cloudflare_api_token = {NEW_TOKEN}" in creds.read_text()
    assert OLD_KEY not in creds.read_text()
    backup = ctm._backup_path(creds)
    assert OLD_KEY in backup.read_text()
    assert stat.S_IMODE(creds.stat().st_mode) == 0o600 and stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert not any(NEW_TOKEN in line or OLD_KEY in line for line in lines)
    assert ctm.cloudflare_credential_kind(creds) == "token"


def test_unverified_token_is_deleted_and_file_untouched(creds: Path) -> None:
    cf = FakeCf(token_status="disabled")
    before = creds.read_text()
    with pytest.raises(ctm.MigrationError, match="deleted again"):
        _migrate(creds, apply=True, cf=cf)
    assert ("DELETE", "/user/tokens/tok-1") in cf.calls
    assert creds.read_text() == before and not ctm._backup_path(creds).exists()


def test_token_missing_a_zone_is_rejected(creds: Path) -> None:
    cf = FakeCf(token_zones=("example.com",))
    with pytest.raises(ctm.MigrationError, match="does not see every zone"):
        _migrate(creds, apply=True, cf=cf, only_zones=["example.com", "example.org"])
    assert creds.read_text().count(OLD_KEY) == 1


def test_write_failure_deletes_token(creds: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(ctm, "_swap_files", boom)
    cf = FakeCf()
    with pytest.raises(ctm.MigrationError, match="could not write"):
        _migrate(creds, apply=True, cf=cf)
    assert ("DELETE", "/user/tokens/tok-1") in cf.calls


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (f"dns_cloudflare_api_token = {NEW_TOKEN}\n", "already holds a scoped token"),
        (
            f"dns_cloudflare_api_token = {NEW_TOKEN}\n"
            f"dns_cloudflare_email = a@example.com\ndns_cloudflare_api_key = {OLD_KEY}\n",
            "next to the global key",
        ),
    ],
)
def test_refuses_files_that_are_not_global_key_only(creds: Path, content: str, message: str) -> None:
    creds.write_text(content)
    with pytest.raises(ctm.MigrationError, match=message):
        _migrate(creds, apply=True, cf=FakeCf())


def test_never_overwrites_a_backup(creds: Path) -> None:
    ctm._backup_path(creds).write_text("old")
    with pytest.raises(ctm.MigrationError, match="refusing to overwrite"):
        _migrate(creds, apply=True, cf=FakeCf())


def test_symlinked_credentials_are_resolved(creds: Path, tmp_path: Path) -> None:
    link_dir = tmp_path / "worktree"
    link_dir.mkdir()
    link = link_dir / "cloudflare.ini"
    link.symlink_to(creds)
    _migrate(link, apply=True, cf=FakeCf())
    assert not link.is_symlink() or link.resolve() == creds.resolve()
    assert link.is_symlink() and NEW_TOKEN in creds.read_text()
    assert ctm._backup_path(creds).exists()


def test_stale_temp_file_with_loose_mode_is_not_reused(creds: Path) -> None:
    temp = creds.with_name(creds.name + ".new")
    temp.write_text("stale")
    temp.chmod(0o644)
    _migrate(creds, apply=True, cf=FakeCf())
    assert stat.S_IMODE(creds.stat().st_mode) == 0o600 and not temp.exists()


def test_backup_is_removed_when_the_new_file_cannot_be_written(creds: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_open = os.open

    def failing(path: str | Path, flags: int, mode: int = 0o777) -> int:
        if str(path).endswith(".new"):
            raise OSError(13, "Permission denied")
        return real_open(path, flags, mode)

    monkeypatch.setattr(ctm.os, "open", failing)
    with pytest.raises(ctm.MigrationError, match="could not write"):
        _migrate(creds, apply=True, cf=FakeCf())
    assert not ctm._backup_path(creds).exists()
    assert OLD_KEY in creds.read_text()
