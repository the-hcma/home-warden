"""TEMPORARY (home-warden#273): mint a scoped Cloudflare token with the global API key and swap `cloudflare.ini` over.

Delete this module, its CLI, `scripts/cloudflare-token-migrate` and its tests once the global key is rolled and every
host is on the token; `scripts/cloudflare-token-verify` (#317) stays.

Cloudflare's docs show Bearer tokens on the token endpoints and do not say the global key (`X-Auth-Email` +
`X-Auth-Key`) is accepted there. If it is, the migration needs no dashboard visit except rolling the key at the end
(Cloudflare has no API for that); if it is not, `--bootstrap-token-file` supplies one token with `API Tokens Write`:

1. Read `conf/cloudflare.ini` (it must hold the global key, alone).
2. List the zones the key sees (or only `--zone`) and the permission groups `Zone Read` and `DNS Write`
   (the dashboard's Zone:Zone:Read and Zone:DNS:Edit).
3. Preview that plan. With `--apply`, create the token (one POST, never retried: it is not idempotent), verify it is
   active and can list the zones, and only then write the new file: the old file is kept as `<file>.global-key.bak`
   (mode 0600, never overwritten), the new one is written atomically with the old owner and mode 0600. If the new file
   cannot be written, the token just created is deleted again.
4. `--confirm-revoked`, after the key was rolled in the dashboard: asks Cloudflare whether the old key (from the
   backup) is still accepted. It never deletes the backup: a 4xx is only a rejection, not proof of why.

The token value is never printed or logged; only its id and name are.
"""

from __future__ import annotations

import http.client
import os
import urllib.error
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.catalog_checks import (
    CF_API_BASE,
    _cf_request,  # pyright: ignore[reportPrivateUsage]
    cloudflare_credential_kind,
    parse_cloudflare_credentials,
)
from app.cloudflare_token_verify import MAX_ZONE_PAGES

REQUEST_TIMEOUT = 408
SERVER_ERROR = 500
ZONES_PER_PAGE = 50

BACKUP_SUFFIX = ".global-key.bak"
Cf = Callable[..., dict[str, Any]]
# What a call can raise that is not an HTTP status: no connection, a timeout, a truncated reply (IncompleteRead), or a
# reply that is not the JSON shape Cloudflare documents (json.loads, a zone entry without a name, a result that is not
# a list).
CALL_FAILURES = (
    http.client.HTTPException,
    urllib.error.URLError,
    TimeoutError,
    OSError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
)
DEFAULT_TOKEN_NAME = "home-warden-dns"
PERMISSIONS = ("Zone Read", "DNS Write")
ZONE_SCOPE = "com.cloudflare.api.account.zone"


class MigrationError(Exception):
    """A failure with a message that is safe to print (never contains a credential)."""


@dataclass(frozen=True)
class Plan:
    permission_ids: dict[str, str]
    token_name: str
    zones: dict[str, str]  # name -> id


@dataclass(frozen=True)
class MigrateOptions:
    bootstrap_token_file: Path | None = None
    all_zones: bool = False
    cf: Cf | None = None
    notify: Callable[[str], None] | None = None
    only_zones: tuple[str, ...] = ()
    timeout: float = 5.0
    token_name: str = DEFAULT_TOKEN_NAME


def confirm_revoked(credentials: Path, *, cf: Cf | None = None, timeout: float = 5.0) -> str:
    """Ask Cloudflare whether the old global key (kept in the backup) is still accepted. Returns a one-line report
    when it is rejected (the backup is left for the operator to delete); raises MigrationError when the key still
    works or cannot be judged."""
    call = cf or _default_cf(timeout)
    credentials = credentials.resolve()
    backup = _backup_path(credentials)
    if not backup.is_file():
        raise MigrationError(f"{backup} not found: nothing to confirm (was the migration applied here?)")
    try:
        headers = parse_cloudflare_credentials(backup)
    except ValueError as exc:
        raise MigrationError(f"{backup} is not a readable credentials file: {exc}") from exc
    if headers is None or "X-Auth-Key" not in headers:
        raise MigrationError(f"{backup} does not hold the global key")
    try:
        # /user, not /user/tokens/verify: that endpoint takes a Bearer token only, so it would answer 4xx to a live key.
        call("GET", f"{CF_API_BASE}/user", headers)
    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401, 403):
            return (
                f"the old global key was rejected (HTTP {exc.code}); that is expected once it is rolled. "
                f"Delete {backup} when you are satisfied"
            )
        raise MigrationError(f"could not tell whether the old key is dead: HTTP {exc.code}") from exc
    except CALL_FAILURES as exc:
        raise MigrationError(f"could not tell whether the old key is dead: {type(exc).__name__}") from exc
    raise MigrationError("the old global key STILL WORKS: roll it in the dashboard (My Profile > API Tokens)")


def create_plan(
    headers: dict[str, str],
    cf: Cf,
    only_zones: list[str],
    token_name: str,
    *,
    token_admin_headers: dict[str, str] | None = None,
) -> Plan:
    """Read-only: the zones (listed with `headers`) and permission groups (listed with `token_admin_headers`, else
    `headers`) the token would be made from."""
    try:
        zones = _zones(cf, headers)
    except urllib.error.HTTPError as exc:  # not the token endpoints: a bootstrap token would not help
        raise MigrationError(
            f"listing the zones failed (HTTP {exc.code}): check the key, the rate limit or retry"
        ) from exc
    if only_zones:
        missing = sorted(set(only_zones) - set(zones))
        if missing:
            raise MigrationError(f"the global key sees no zone named {', '.join(missing)}")
        zones = {name: zones[name] for name in only_zones}
    if not zones:
        raise MigrationError("the global key sees no zone")

    groups = (
        cf("GET", f"{CF_API_BASE}/user/tokens/permission_groups", token_admin_headers or headers).get("result") or []
    )
    permission_ids: dict[str, str] = {}
    for wanted in PERMISSIONS:
        matches = [g for g in groups if g.get("name") == wanted and ZONE_SCOPE in (g.get("scopes") or [])]
        if len(matches) != 1:
            raise MigrationError(f"expected exactly one zone permission group named {wanted!r}, found {len(matches)}")
        permission_ids[wanted] = matches[0]["id"]
    return Plan(permission_ids=permission_ids, token_name=token_name, zones=zones)


def migrate(credentials: Path, *, apply: bool, options: MigrateOptions | None = None) -> list[str]:
    """Preview (or with `apply`, perform) the migration; returns the report lines. Raises MigrationError."""
    opts = options or MigrateOptions()
    call = opts.cf or _default_cf(opts.timeout)
    # Follow a symlink (a linked worktree's conf/cloudflare.ini points at the primary clone's file): the real file is
    # the one the units read, and os.replace would otherwise swap the link itself.
    credentials = credentials.resolve()
    headers = _global_key_headers(credentials)
    original = credentials.read_bytes()  # what authorized this run: the swap refuses to replace anything else
    backup = _backup_path(credentials)
    if backup.exists():
        raise MigrationError(f"{backup} already exists: refusing to overwrite it (run --confirm-revoked or move it)")

    bootstrap = opts.bootstrap_token_file is not None
    admin_headers = _bootstrap_headers(opts.bootstrap_token_file) if opts.bootstrap_token_file else headers
    plan = _plan(apply, opts, call, headers, admin_headers)
    lines = [
        f"plan: create token {plan.token_name!r} with {' + '.join(PERMISSIONS)} on {len(plan.zones)} zone(s):",
        *[f"  zone {name}" for name in sorted(plan.zones)],
        f"plan: keep the old file as {backup} (0600), write the token to {credentials}",
    ]
    if not apply:
        return [*lines, "dry run: nothing was changed; re-run with --apply"]

    token, token_id = _create_token(call, plan, admin_headers, bootstrap)
    if opts.notify:
        opts.notify(
            f"created token {token_id}; if this run stops before it finishes, delete that token in the dashboard"
        )

    def discard(reason: str) -> MigrationError:
        try:
            call("DELETE", f"{CF_API_BASE}/user/tokens/{token_id}", admin_headers)
        except CALL_FAILURES:
            return MigrationError(
                f"{reason}; the new token {token_id} could not be deleted: delete it in the dashboard"
            )
        return MigrationError(f"{reason}; the new token {token_id} was deleted again, nothing changed")

    problem = _verify_new_token(call, token, plan)
    if problem:
        raise discard(problem)
    try:
        _swap_files(credentials, backup, token, original)
    except FileChanged as exc:
        raise discard(str(exc)) from exc
    except OSError as exc:
        raise discard(f"could not write the credentials file ({exc.strerror})") from exc
    return [
        *lines,
        f"created token {token_id} ({plan.token_name!r}) and verified it sees every zone",
        f"wrote {credentials} (token only); the old global key is in {backup}",
        "next: sudo scripts/cloudflare-token-verify --unit <each unit>; copy the new file to other hosts;",
        "      then roll the global key in the dashboard and run --confirm-revoked",
    ]


def _plan(apply: bool, opts: MigrateOptions, call: Cf, headers: dict[str, str], admin_headers: dict[str, str]) -> Plan:
    """The plan, after the checks that stop a run before anything is created."""
    if apply and not opts.only_zones and not opts.all_zones:
        raise MigrationError(
            "--apply needs --zone (once per zone in use) or --all-zones: without one the token would get DNS Write "
            "on every zone the global key sees, including any this host does not manage"
        )
    try:
        return create_plan(headers, call, list(opts.only_zones), opts.token_name, token_admin_headers=admin_headers)
    except urllib.error.HTTPError as exc:
        raise MigrationError(_refusal(exc.code, admin_headers is not headers)) from exc
    except CALL_FAILURES as exc:
        raise MigrationError(f"could not use Cloudflare's answer ({type(exc).__name__}); nothing was changed") from exc


def _backup_path(credentials: Path) -> Path:
    return credentials.with_name(credentials.name + BACKUP_SUFFIX)


def _bootstrap_headers(path: Path) -> dict[str, str]:
    """Bearer headers from a file holding one token with `API Tokens Write` (made once in the dashboard), for when
    Cloudflare does not take the global key on the token endpoints. Mode 0600 and one line, so a token is never read
    from a file others can read."""
    try:
        mode = path.stat().st_mode
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MigrationError(f"cannot read the bootstrap token file {path}: {exc.strerror}") from exc
    except ValueError as exc:  # not UTF-8 (a UTF-16 file, say); the message would quote file content, so it is dropped
        raise MigrationError(f"the bootstrap token file {path} is not a UTF-8 text file") from exc
    if mode & 0o077:
        raise MigrationError(f"{path} is readable by others: chmod 600 it")
    token = text.strip()
    if not token or len(text.split()) != 1:
        raise MigrationError(f"{path} must hold exactly one token")
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _create_token(call: Cf, plan: Plan, admin_headers: dict[str, str], bootstrap: bool) -> tuple[str, str]:
    """The one POST that makes the token (never retried: it is not idempotent); returns (value, id)."""
    body = {
        "name": plan.token_name,
        "policies": [
            {
                "effect": "allow",
                "resources": {f"{ZONE_SCOPE}.{zone_id}": "*" for zone_id in plan.zones.values()},
                "permission_groups": [{"id": plan.permission_ids[name]} for name in PERMISSIONS],
            }
        ],
    }
    stray = f"check the dashboard (My Profile > API Tokens) for a stray {plan.token_name!r} token"
    try:
        created = call("POST", f"{CF_API_BASE}/user/tokens", admin_headers, data=body, retries=1)
        result = created["result"]
        token, token_id = result["value"], result["id"]
    except urllib.error.HTTPError as exc:
        if exc.code >= SERVER_ERROR or exc.code == REQUEST_TIMEOUT:  # a gateway can fail after the token was made
            raise MigrationError(
                f"HTTP {exc.code} to the token create; Cloudflare may still have made it: {stray}"
            ) from exc
        raise MigrationError(f"Cloudflare refused to create the token: {_refusal(exc.code, bootstrap)}") from exc
    except CALL_FAILURES as exc:
        raise MigrationError(
            f"no usable answer to the token create ({type(exc).__name__}); Cloudflare may still have made it: {stray}"
        ) from exc
    if not isinstance(token, str) or not isinstance(token_id, str) or not token or not token_id:
        raise MigrationError(f"Cloudflare created no usable token; {stray}")
    return token, token_id


def _default_cf(timeout: float) -> Cf:
    def call(
        method: str, url: str, headers: dict[str, str], data: dict[str, Any] | None = None, retries: int = 3
    ) -> dict[str, Any]:
        return _cf_request(url, headers, timeout, retries, method=method, data=data)

    return call


def _global_key_headers(credentials: Path) -> dict[str, str]:
    """The global-key auth headers of a credentials file that holds the global key alone."""
    try:
        kind = cloudflare_credential_kind(credentials)
        headers = parse_cloudflare_credentials(credentials)
    except ValueError as exc:
        raise MigrationError(str(exc)) from exc
    if kind is None or headers is None:
        raise MigrationError(f"{credentials} does not exist")
    if kind == "token":
        raise MigrationError(f"{credentials} already holds a scoped token alone: nothing to migrate")
    if kind == "mixed":
        raise MigrationError(f"{credentials} holds a token next to the global key: remove one by hand first")
    return headers


def _refusal(code: int, bootstrap: bool) -> str:
    hint = (
        ""
        if bootstrap
        else (
            "; Cloudflare's docs show Bearer tokens on the token endpoints, so the global key may not be accepted: "
            "make one token with 'API Tokens Write' in the dashboard, put it in a 0600 file and pass "
            "--bootstrap-token-file"
        )
    )
    return f"HTTP {code}{hint}"


class FileChanged(Exception):
    """The credentials file is not the one this run read and planned from."""


def _swap_files(credentials: Path, backup: Path, token: str, expected: bytes) -> None:
    """Keep the old file as the backup, then replace the credentials file atomically (same owner, mode 0600). Only
    when it still holds what this run read: a newer file put there meanwhile is not overwritten with a token minted
    from the earlier key."""
    stat = credentials.stat()
    old = credentials.read_bytes()
    if old != expected:
        raise FileChanged(f"{credentials} changed while the migration ran; nothing was replaced, run it again")
    temp = credentials.with_name(credentials.name + ".new")
    made_backup = made_temp = False
    try:
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        made_backup = True
        with os.fdopen(fd, "wb") as handle:
            handle.write(old)
        os.chown(backup, stat.st_uid, stat.st_gid)
        temp.unlink(missing_ok=True)  # a stale one from an earlier run; O_EXCL below never reuses its mode or target
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        made_temp = True
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(
                "# Scoped Cloudflare API token (Zone:Zone:Read, Zone:DNS:Edit); see conf/cloudflare.ini.example\n"
            )
            handle.write(f"dns_cloudflare_api_token = {token}\n")
        os.chown(temp, stat.st_uid, stat.st_gid)
        if credentials.read_bytes() != expected:  # re-checked at the last moment: writing the two files took time
            raise FileChanged(f"{credentials} changed while the migration ran; nothing was replaced, run it again")
        os.replace(temp, credentials)
    except (OSError, FileChanged):
        try:
            if made_temp:  # never remove a file another run made
                temp.unlink(missing_ok=True)
        finally:
            if made_backup:  # tried even when the temp cleanup failed, or a later run is blocked by it
                backup.unlink(missing_ok=True)
        raise


def _verify_new_token(call: Cf, token: str, plan: Plan) -> str:
    """Empty when the new token is active and sees every planned zone, else why not."""
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    try:
        status = (call("GET", f"{CF_API_BASE}/user/tokens/verify", headers).get("result") or {}).get("status")
        seen = _zone_names(call, headers)
    except (*CALL_FAILURES, MigrationError) as exc:
        return f"the new token failed verification ({type(exc).__name__})"
    if status != "active" or not set(plan.zones) <= seen:
        return "the new token is not active or does not see every zone"
    return ""


def _zone_names(cf: Cf, headers: dict[str, str]) -> set[str]:
    return set(_zones(cf, headers))


def _zones(cf: Cf, headers: dict[str, str]) -> dict[str, str]:
    """Every zone the credentials see, name -> id, across all pages (Cloudflare pages at 50)."""
    zones: dict[str, str] = {}
    for page in range(1, MAX_ZONE_PAGES + 1):
        data = cf("GET", f"{CF_API_BASE}/zones?per_page={ZONES_PER_PAGE}&page={page}", headers)
        listed = data.get("result") or []
        for zone in listed:
            if zones.get(zone["name"], zone["id"]) != zone["id"]:
                raise MigrationError(f"two zones are named {zone['name']}: scope them by hand, this tool cannot")
            zones[zone["name"]] = zone["id"]
        total = (data.get("result_info") or {}).get("total_pages")
        if total is None:  # the count is optional: a full page means there may be more
            if len(listed) < ZONES_PER_PAGE:
                break
        elif page >= int(total):
            break
        if page == MAX_ZONE_PAGES:
            raise MigrationError(
                f"more zone pages than the {MAX_ZONE_PAGES} this tool reads (a partial list would under-scope it)"
            )
    return zones
