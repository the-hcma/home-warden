"""TEMPORARY (home-warden#273): zones, permission groups and the bootstrap token; delete with the script."""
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


def test_unknown_zone_and_missing_permission_group(creds: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ctm.MigrationError, match="no zone named nope.example"):
        _migrate(creds, apply=False, cf=FakeCf(), only_zones=["nope.example"])
    monkeypatch.setattr(ctm, "PERMISSIONS", ("Zone Read", "No Such Group"))
    with pytest.raises(ctm.MigrationError, match="exactly one zone permission group"):
        _migrate(creds, apply=False, cf=FakeCf())


def test_partial_zone_inventory_is_rejected() -> None:
    def cf(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        return {"result": [], "result_info": {"total_pages": ctm.MAX_ZONE_PAGES + 1}}

    with pytest.raises(ctm.MigrationError, match="more zone pages than the"):
        ctm._zones(cf, {})


def test_zone_listing_reads_every_page() -> None:
    def cf(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        page = int(url.rsplit("page=", 1)[1])
        return {"result": [{"name": f"z{page}.example.com", "id": f"id{page}"}], "result_info": {"total_pages": 3}}

    assert ctm._zone_names(cf, {}) == {"z1.example.com", "z2.example.com", "z3.example.com"}


def test_bootstrap_token_is_used_for_token_calls_only(creds: Path, tmp_path: Path) -> None:
    boot = tmp_path / "boot"
    boot.write_text("fake-bootstrap-token\n")
    boot.chmod(0o600)
    seen: list[tuple[str, str, str]] = []
    inner = FakeCf()

    def cf(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        seen.append((method, url.removeprefix(ctm.CF_API_BASE), "bearer" if "Authorization" in headers else "key"))
        return inner(method, url, headers, data, retries)

    _migrate(creds, apply=True, cf=cf, bootstrap_token_file=boot)
    assert ("GET", "/user/tokens/permission_groups", "bearer") in seen
    assert ("POST", "/user/tokens", "bearer") in seen
    assert ("GET", "/zones?per_page=50&page=1", "key") in seen


def test_bootstrap_token_file_must_be_private_and_single(tmp_path: Path) -> None:
    boot = tmp_path / "boot"
    boot.write_text("a b\n")
    boot.chmod(0o644)
    with pytest.raises(ctm.MigrationError, match="readable by others"):
        ctm._bootstrap_headers(boot)
    boot.chmod(0o600)
    with pytest.raises(ctm.MigrationError, match="exactly one token"):
        ctm._bootstrap_headers(boot)


def test_refusal_hints_at_bootstrap_token(creds: Path) -> None:
    inner = FakeCf()

    def refuse(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        if url.endswith("/permission_groups"):  # a token endpoint: this is where the global key may be refused
            raise _http_error(403)
        return inner(method, url, headers, data, retries)

    with pytest.raises(ctm.MigrationError, match="--bootstrap-token-file"):
        _migrate(creds, apply=False, cf=refuse)
