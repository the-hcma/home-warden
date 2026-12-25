"""TEMPORARY (home-warden#273): tests for cloudflare_token_migrate; delete with it. Cloudflare is stubbed."""

from __future__ import annotations

import io
import os
import stat
import urllib.error
from pathlib import Path
from typing import Any, NoReturn

import pytest

from app import cloudflare_token_migrate as ctm
from app import cloudflare_token_migrate_cli as cli

NEW_TOKEN = "fake-new-token-not-a-secret-0123456789"  # obvious fakes only
OLD_KEY = "fake-global-key-not-a-secret-abcdef"
GROUPS = [
    {"id": "g-read", "name": "Zone Read", "scopes": [ctm.ZONE_SCOPE]},
    {"id": "g-dns", "name": "DNS Write", "scopes": [ctm.ZONE_SCOPE]},
    {"id": "g-other", "name": "DNS Write", "scopes": ["com.cloudflare.api.account"]},
]


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://example.invalid", code, "err", {}, io.BytesIO(b""))  # type: ignore[arg-type]


class FakeCf:
    def __init__(
        self,
        *,
        token_status: str = "active",
        token_zones: tuple[str, ...] = ("example.com", "example.org", "example.net"),
    ) -> None:
        self.calls: list[tuple[str, str]] = []
        self.bodies: list[dict] = []
        self.token_status = token_status
        self.token_zones = token_zones
        self.key_alive = True

    def __call__(
        self, method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3
    ) -> dict:
        self.calls.append((method, url.removeprefix(ctm.CF_API_BASE)))
        bearer = headers.get("Authorization") == f"Bearer {NEW_TOKEN}"
        if method == "POST":
            assert retries == 1  # a create is never retried
            assert data is not None
            self.bodies.append(data)
            return {"result": {"id": "tok-1", "value": NEW_TOKEN}}
        if method == "DELETE":
            return {"result": {"id": "tok-1"}}
        if url.endswith("/user"):
            if not self.key_alive:
                raise _http_error(403)
            return {"result": {}}
        if url.endswith("/user/tokens/verify"):
            return {"result": {"status": self.token_status}}
        if url.endswith("/permission_groups"):
            return {"result": GROUPS}
        names = self.token_zones if bearer else ("example.com", "example.org", "example.net")
        return {"result": [{"name": n, "id": f"id-{n}"} for n in names], "result_info": {"total_pages": 1}}


def _migrate(credentials: Path, *, apply: bool, cf: ctm.Cf | None = None, **kwargs: Any) -> list[str]:
    if "only_zones" in kwargs:
        kwargs["only_zones"] = tuple(kwargs["only_zones"])
    kwargs.setdefault("all_zones", True)  # an unqualified --apply is refused on its own test
    return ctm.migrate(credentials, apply=apply, options=ctm.MigrateOptions(cf=cf, **kwargs))


@pytest.fixture
def creds(tmp_path: Path) -> Path:
    path = tmp_path / "cloudflare.ini"
    path.write_text(f"dns_cloudflare_email = op@example.com\ndns_cloudflare_api_key = {OLD_KEY}\n")
    path.chmod(0o600)
    return path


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


def test_unknown_zone_and_missing_permission_group(creds: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ctm.MigrationError, match="no zone named nope.example"):
        _migrate(creds, apply=False, cf=FakeCf(), only_zones=["nope.example"])
    monkeypatch.setattr(ctm, "PERMISSIONS", ("Zone Read", "No Such Group"))
    with pytest.raises(ctm.MigrationError, match="exactly one zone permission group"):
        _migrate(creds, apply=False, cf=FakeCf())


def test_confirm_revoked_reports_but_keeps_the_backup(creds: Path) -> None:
    cf = FakeCf()
    _migrate(creds, apply=True, cf=cf)
    backup = ctm._backup_path(creds)
    with pytest.raises(ctm.MigrationError, match="STILL WORKS"):
        ctm.confirm_revoked(creds, cf=cf)
    cf.key_alive = False
    assert "rejected" in ctm.confirm_revoked(creds, cf=cf)
    assert backup.exists()


def test_symlinked_credentials_are_resolved(creds: Path, tmp_path: Path) -> None:
    link_dir = tmp_path / "worktree"
    link_dir.mkdir()
    link = link_dir / "cloudflare.ini"
    link.symlink_to(creds)
    _migrate(link, apply=True, cf=FakeCf())
    assert not link.is_symlink() or link.resolve() == creds.resolve()
    assert link.is_symlink() and NEW_TOKEN in creds.read_text()
    assert ctm._backup_path(creds).exists()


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


def test_partial_zone_inventory_is_rejected() -> None:
    def cf(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> dict:
        return {"result": [], "result_info": {"total_pages": ctm.MAX_ZONE_PAGES + 1}}

    with pytest.raises(ctm.MigrationError, match="more zone pages than the"):
        ctm._zones(cf, {})


def test_confirm_revoked_does_not_call_a_5xx_dead(creds: Path) -> None:
    ctm._backup_path(creds).write_text(creds.read_text())

    def flaky(method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3) -> NoReturn:
        raise _http_error(503)

    with pytest.raises(ctm.MigrationError, match="could not tell"):
        ctm.confirm_revoked(creds, cf=flaky)
    assert ctm._backup_path(creds).exists()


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


def test_confirm_revoked_reports_a_damaged_backup(creds: Path) -> None:
    ctm._backup_path(creds).write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(ctm.MigrationError, match="not a readable credentials file"):
        ctm.confirm_revoked(creds, cf=FakeCf())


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
