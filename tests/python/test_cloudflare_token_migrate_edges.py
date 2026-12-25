"""TEMPORARY (home-warden#273): malformed replies, races and edge cases of cloudflare_token_migrate; delete with it."""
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


def test_apply_without_zones_is_refused_unless_all_zones(creds: Path) -> None:
    cf = FakeCf()
    with pytest.raises(ctm.MigrationError, match="--zone"):
        _migrate(creds, apply=True, cf=cf, all_zones=False)
    assert not any(method == "POST" for method, _ in cf.calls)


class OddCf(FakeCf):
    """A FakeCf whose create answer or zone list is shaped wrongly."""

    def __init__(self, *, create: Any = None, create_error: int = 0, zones: Any = None) -> None:
        super().__init__()
        self.create, self.create_error, self.zones = create, create_error, zones

    def __call__(
        self, method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3
    ) -> dict:
        if method == "POST" and self.create_error:
            raise _http_error(self.create_error)
        if method == "POST" and self.create is not None:
            return self.create
        if method == "GET" and "/zones?" in url and self.zones is not None:
            page = int(url.rsplit("page=", 1)[1])
            return self.zones(page, headers.get("Authorization") == f"Bearer {NEW_TOKEN}")
        return super().__call__(method, url, headers, data, retries)


def test_malformed_create_answer_points_at_a_stray_token(creds: Path) -> None:
    before = creds.read_text()
    with pytest.raises(ctm.MigrationError, match="stray"):
        _migrate(creds, apply=True, cf=OddCf(create={"result": ["unexpected"]}))
    assert creds.read_text() == before


def test_a_5xx_to_the_create_is_a_possible_stray_token_and_a_4xx_a_refusal(creds: Path) -> None:
    with pytest.raises(ctm.MigrationError, match="may still have made it"):
        _migrate(creds, apply=True, cf=OddCf(create_error=502))
    with pytest.raises(ctm.MigrationError, match="refused to create"):
        _migrate(creds, apply=True, cf=OddCf(create_error=403))


def test_two_zones_with_one_name_are_refused(creds: Path) -> None:
    zones = lambda page, bearer: {  # noqa: E731
        "result": [{"name": "example.com", "id": "a"}, {"name": "example.com", "id": "b"}],
        "result_info": {"total_pages": 1},
    }
    with pytest.raises(ctm.MigrationError, match="two zones are named example.com"):
        _migrate(creds, apply=False, cf=OddCf(zones=zones))


def test_zone_listing_without_a_page_count_reads_until_a_short_page(creds: Path) -> None:
    full = [{"name": f"z{i}.example.com", "id": f"id{i}"} for i in range(ctm.ZONES_PER_PAGE)]
    last = [{"name": "last.example.com", "id": "idl"}]
    zones = lambda page, bearer: {"result": full if page == 1 else last}  # noqa: E731
    lines = _migrate(creds, apply=False, cf=OddCf(zones=zones))
    assert any("zone last.example.com" in line for line in lines)


def test_a_file_replaced_during_the_run_is_not_overwritten(creds: Path) -> None:
    class Racy(FakeCf):
        def __call__(
            self, method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3
        ) -> dict:
            if method == "POST":
                creds.write_text("dns_cloudflare_api_token = fake-newer-token-not-a-secret\n")
            return super().__call__(method, url, headers, data, retries)

    cf = Racy()
    with pytest.raises(ctm.MigrationError, match="changed while the migration ran"):
        _migrate(creds, apply=True, cf=cf)
    assert "fake-newer-token" in creds.read_text() and not ctm._backup_path(creds).exists()
    assert ("DELETE", "/user/tokens/tok-1") in cf.calls


def test_a_failed_swap_leaves_another_runs_temp_file(creds: Path) -> None:
    ctm._backup_path(creds).write_text("another run's backup")
    temp = creds.with_name(creds.name + ".new")
    temp.write_text("another run's staged file")
    with pytest.raises(OSError):
        ctm._swap_files(creds, ctm._backup_path(creds), NEW_TOKEN, creds.read_bytes())
    assert temp.read_text() == "another run's staged file"


def test_notify_reports_the_token_id_before_the_swap(creds: Path) -> None:
    said: list[str] = []
    _migrate(creds, apply=True, cf=FakeCf(), notify=said.append)
    assert said and "tok-1" in said[0] and NEW_TOKEN not in said[0]


def test_a_failed_zone_listing_is_not_blamed_on_the_global_key_for_tokens(creds: Path) -> None:
    def zones(page: int, bearer: bool) -> dict:
        raise _http_error(429)

    with pytest.raises(ctm.MigrationError) as info:
        _migrate(creds, apply=False, cf=OddCf(zones=zones))
    assert "listing the zones failed (HTTP 429)" in str(info.value)
    assert "bootstrap" not in str(info.value)


def test_a_408_to_the_create_is_a_possible_stray_token(creds: Path) -> None:
    with pytest.raises(ctm.MigrationError, match="may still have made it"):
        _migrate(creds, apply=True, cf=OddCf(create_error=408))


def test_backup_is_removed_even_when_the_temp_cleanup_fails(creds: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_unlink = Path.unlink
    temp = creds.with_name(creds.name + ".new")

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if self == temp and temp.exists():
            raise PermissionError(13, "denied")
        real_unlink(self, missing_ok=missing_ok)

    def boom(src: object, dst: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "unlink", unlink)
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        ctm._swap_files(creds, ctm._backup_path(creds), NEW_TOKEN, creds.read_bytes())
    assert not ctm._backup_path(creds).exists()


def test_cli_reminds_to_retire_the_bootstrap_token(
    creds: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    boot = tmp_path / "boot.token"
    boot.write_text("fake-bootstrap-token-not-a-secret\\n")
    boot.chmod(0o600)
    monkeypatch.setattr(cli, "migrate", lambda *a, **k: ["ok"])
    assert cli.main(["--credentials", str(creds), "--bootstrap-token-file", str(boot)]) == 0
    assert "revoke the 'API Tokens Write' token" in capsys.readouterr().err


def test_network_errors_become_migration_errors(creds: Path) -> None:
    def down(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> NoReturn:
        raise TimeoutError

    with pytest.raises(ctm.MigrationError, match="nothing was changed"):
        _migrate(creds, apply=False, cf=down)

    inner = FakeCf()

    def drop_post(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        if method == "POST":
            raise TimeoutError
        return inner(method, url, headers, data, retries)

    with pytest.raises(ctm.MigrationError, match="stray"):
        _migrate(creds, apply=True, cf=drop_post)
    assert not ctm._backup_path(creds).exists()


def test_new_token_with_a_malformed_zone_listing_is_deleted(creds: Path) -> None:
    inner = FakeCf()

    def cf(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        if headers.get("Authorization") == f"Bearer {NEW_TOKEN}" and "/zones" in url:
            return {"result": [{"id": "no-name"}]}
        return inner(method, url, headers, data, retries)

    with pytest.raises(ctm.MigrationError, match="deleted again"):
        _migrate(creds, apply=True, cf=cf)
    assert ("DELETE", "/user/tokens/tok-1") in inner.calls
    assert OLD_KEY in creds.read_text()


def test_unparseable_create_response_points_at_a_stray_token(creds: Path) -> None:
    inner = FakeCf()

    def cf(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        if method == "POST":
            raise ValueError("not json")
        return inner(method, url, headers, data, retries)

    with pytest.raises(ctm.MigrationError, match="stray"):
        _migrate(creds, apply=True, cf=cf)
    assert OLD_KEY in creds.read_text() and not ctm._backup_path(creds).exists()


def test_malformed_replies_are_migration_errors_everywhere(creds: Path) -> None:
    inner = FakeCf()

    def garbled_zones(
        method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3
    ) -> dict:
        if "/zones" in url:
            return {"result": [{"id": "no-name"}]}
        return inner(method, url, headers, data, retries)

    with pytest.raises(ctm.MigrationError, match="nothing was changed"):
        _migrate(creds, apply=False, cf=garbled_zones)

    def bad_delete(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        if method == "DELETE":
            raise ValueError("not json")
        if headers.get("Authorization") == f"Bearer {NEW_TOKEN}" and url.endswith("/user/tokens/verify"):
            return {"result": {"status": "disabled"}}
        return inner(method, url, headers, data, retries)

    with pytest.raises(ctm.MigrationError, match="could not be deleted"):
        _migrate(creds, apply=True, cf=bad_delete)


def test_replies_of_the_wrong_shape_and_non_json_confirm(creds: Path) -> None:
    def shaped_wrong(
        method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3
    ) -> dict:
        return {"result": "a string, not a list", "result_info": ["not", "a", "dict"]}

    with pytest.raises(ctm.MigrationError, match="nothing was changed"):
        _migrate(creds, apply=False, cf=shaped_wrong)

    ctm._backup_path(creds).write_text(creds.read_text())

    def not_json(
        method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3
    ) -> NoReturn:
        raise ValueError("not json")

    with pytest.raises(ctm.MigrationError, match="could not tell"):
        ctm.confirm_revoked(creds, cf=not_json)


def test_a_bootstrap_file_that_is_not_utf8_is_a_migration_error(tmp_path: Path) -> None:
    boot = tmp_path / "boot.token"
    boot.write_bytes("fake-bootstrap-token".encode("utf-16"))
    boot.chmod(0o600)
    with pytest.raises(ctm.MigrationError, match="not a UTF-8 text file"):
        ctm._bootstrap_headers(boot)


def test_a_file_replaced_just_before_the_swap_is_kept_and_nothing_is_left_behind(
    creds: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = creds.read_bytes()
    temp = creds.with_name(creds.name + ".new")
    real_chown = os.chown

    def chown_then_operator_edits(path: object, uid: int, gid: int) -> None:
        real_chown(path, uid, gid)  # type: ignore[arg-type]
        if Path(str(path)) == temp:
            creds.write_text("# the operator's newer file\n")

    monkeypatch.setattr(os, "chown", chown_then_operator_edits)
    with pytest.raises(ctm.FileChanged):
        ctm._swap_files(creds, ctm._backup_path(creds), NEW_TOKEN, expected)
    assert creds.read_text() == "# the operator's newer file\n"
    assert not temp.exists() and not ctm._backup_path(creds).exists()


def test_a_truncated_reply_while_verifying_the_new_token_deletes_it(creds: Path) -> None:
    import http.client

    inner = FakeCf()

    def cf(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        if url.endswith("/user/tokens/verify") and NEW_TOKEN in headers.get("Authorization", ""):
            raise http.client.IncompleteRead(b"partial")
        return inner(method, url, headers, data, retries)

    with pytest.raises(ctm.MigrationError):
        _migrate(creds, apply=True, cf=cf)
    assert ("DELETE", "/user/tokens/tok-1") in inner.calls
    assert OLD_KEY in creds.read_text()
