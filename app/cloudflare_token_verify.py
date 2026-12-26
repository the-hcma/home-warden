"""Prove that a scheduled unit really works with a scoped Cloudflare API token (#317, follow-up to #273).

A clean `cert-renewer --dry-run` does not show that a DNS-01 challenge ran in a zone, and a manual check can pass while
a consumer is still on the old global key. This module checks one systemd unit at a time and prints one parseable line
per check:

    RESULT unit=<unit> check=<check> subject=<subject> status=<ok|fail|not-proven> detail=<text>

and `verify_units` returns every line, so the caller exits non-zero unless all of them are `ok`.

What it does for a unit (read from `systemctl cat`, never sourced through a shell):

- reads `User=`, `Group=`, `WorkingDirectory=`, every `Environment=` and every `EnvironmentFile=` the way systemd does
  (an env file wins over `Environment=`), and finds the credentials file that unit would use;
- fails unless that file holds a scoped token alone (not the global key, and not a token next to it);
- with that token, asks Cloudflare whether the token is active, which zones it sees, and reads the DNS records of each
  (a read per zone, in the unit's own file, not the invoking user's);
- runs `cert-renewer --dry-run` as a transient *system* unit with the owner's uid and gid, the unit's
  `WorkingDirectory=` and its environment (only an exact allowlist of non-secret settings, so nothing secret from
  an env file reaches `ps`), with its own scratch directory, and requires a `dns-01 challenge for <domain>` line in
  certbot's log for each domain, because a clean exit alone can mean the challenge was skipped (a lineage with no
  renewal config is skipped, and a staging run may reuse a still-valid authorization);
- optionally runs `dns-sync --dry-run` the same way (the mode is the operator's: `--target` or `--declared`, not read
  from the unit), bounded in time but without the certbot run's write limits.

Never prints the token or any credentials file content. Every Cloudflare call has an explicit timeout; there are no
retries beyond `_cf_request`'s bounded ones for reads. Needs root (systemd-run), like the units it mirrors.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.catalog_checks import (
    CF_API_BASE,
    _cf_request,  # pyright: ignore[reportPrivateUsage]
    cloudflare_credential_kind,
    load_served_catalog,
    parse_cloudflare_credentials,
)
from app.cloudflare_token_logs import challenge_logged
from app.cloudflare_token_run import (  # noqa: F401  (ENV_ALLOWED is part of this module's surface)
    ENV_ALLOWED,
    Account,
    Runner,
    as_account,
    run_bounded,
)
from app.cloudflare_token_run import ids as _ids
from app.cloudflare_token_run import systemd_run_prefix as _systemd_run_prefix
from app.cloudflare_token_unit import STATUS_FAIL, UnitSpec, load_environment, logical_lines, parse_unit

CERT_RENEWER_TIMEOUT_S = 1800.0
DNS_SYNC_TIMEOUT_S = 300.0
MAX_ZONE_PAGES = 20
STATUS_NOT_PROVEN = "not-proven"
STATUS_OK = "ok"

CfGet = Callable[[str, dict[str, str]], dict[str, Any]]


@dataclass(frozen=True)
class Result:
    unit: str
    check: str
    subject: str
    status: str
    detail: str = ""

    def format(self) -> str:
        detail = " ".join(self.detail.split())
        # unit and subject can be paths: whitespace, control characters and `%` are percent-encoded (reverse with
        # urllib.parse.unquote) so one result is always one line of space-separated fields
        unit, subject = (quote(field, safe="/:@+=,._~-") for field in (self.unit, self.subject))
        return f"RESULT unit={unit} check={self.check} subject={subject} status={self.status} detail={detail}"


@dataclass(frozen=True)
class VerifyOptions:
    catalog_path: Path | None = None
    dns_declared: str = ""
    dns_target: str = ""
    dns_only: tuple[str, ...] = ()
    extra_domains: tuple[str, ...] = ()
    timeout: float = 5.0


def verify_unit(
    unit: str,
    *,
    runner: Runner,
    cf_get: CfGet | None = None,
    options: VerifyOptions | None = None,
) -> list[Result]:
    """Every check for one unit; see the module docstring. `runner` runs a command with a timeout (systemctl,
    systemd-run); `cf_get(url, headers)` reads Cloudflare."""
    opts = options or VerifyOptions()
    results: list[Result] = []

    def add(check: str, subject: str, status: str, detail: str = "") -> None:
        results.append(Result(unit, check, subject, status, detail))

    def get(url: str, headers: dict[str, str]) -> dict[str, Any]:
        if cf_get is not None:
            return cf_get(url, headers)
        return _cf_request(url, headers, opts.timeout, 3)

    spec = _read_unit(unit, runner, add)
    if spec is None:
        return results
    env = load_environment(spec, add)
    if env is None:
        return results
    working_dir = Path(spec.working_directory)
    account = _account(unit, spec, opts, add)
    if account is None:
        return results
    with as_account(account):  # the credentials path is the unit's own choice: read it with the unit's rights
        headers = _token_headers(env, working_dir, add)
    if headers is None:
        return results
    zone_names = _verify_zones(unit, headers, get, add)
    _verify_runs(unit, spec, env, working_dir, opts, account, zone_names, runner, add)
    return results


def _account(
    unit: str, spec: UnitSpec, opts: VerifyOptions, add: Callable[[str, str, str, str], None]
) -> Account | None:
    try:
        return _ids(spec)
    except (KeyError, OverflowError) as exc:
        add("dns-01", unit, STATUS_FAIL, f"unknown account or group {exc}")
        if opts.dns_target or opts.dns_declared:
            add("dns-sync", unit, STATUS_FAIL, f"unknown account or group {exc}")
        return None


def _verify_runs(
    unit: str,
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    opts: VerifyOptions,
    account: Account,
    zone_names: list[str],
    runner: Runner,
    add: Callable[[str, str, str, str], None],
) -> None:
    domains = _unit_domains(spec, env, working_dir, opts, account, add)
    for domain in domains:
        if _zone_for(domain, zone_names) is None:
            add("zone", domain, STATUS_FAIL, "no zone the token can see contains this name")
    if domains:
        _verify_certbot(spec, env, working_dir, domains, account, runner, add)
    else:
        add("dns-01", unit, STATUS_NOT_PROVEN, "no domains to check")
    if opts.dns_target or opts.dns_declared:
        _verify_dns_sync(spec, env, working_dir, opts, account, runner, add)


def verify_units(units: list[str], *, runner: Runner, options: VerifyOptions | None = None) -> list[Result]:
    out: list[Result] = []
    for unit in units:
        out.extend(verify_unit(unit, runner=runner, options=options))
    return out


def _certbot_command(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    scratch: Path,
    domains_file: Path,
    uid: int,
    gid: int,
    domain: str,
    unit_name: str,
) -> list[str]:
    home = env.get("HOME")
    conf = env.get("CONF_DIR") or (str(Path(home) / "conf" / "home-warden") if home else "")  # cert-renewer's default
    return [
        *_systemd_run_prefix(
            spec,
            env,
            working_dir,
            uid,
            gid,
            unit_name=unit_name,
            max_runtime=CERT_RENEWER_TIMEOUT_S,
            read_write=(*((Path(conf),) if conf else ()), scratch),
        ),
        "/usr/bin/env",
        f"SCRATCH_DIR={scratch}",
        f"CERTBOT_DOMAINS_FILE={domains_file}",
        "CERT_RENEWER_RELINK_CONF=0",
        "HOME_WARDEN_RELOAD=0",
        str(working_dir / "scripts" / "cert-renewer"),
        "--dry-run",
        "--only",
        domain,
    ]


def _describe(exc: Exception) -> str:
    code = getattr(exc, "code", None)
    return f"HTTP {code}" if code else type(exc).__name__


def _read_unit(unit: str, runner: Runner, add: Callable[[str, str, str, str], None]) -> UnitSpec | None:
    cat = runner(["systemctl", "cat", unit], 30.0)
    if cat.returncode != 0:
        add("unit", unit, STATUS_FAIL, f"systemctl cat exited {cat.returncode}")
        return None
    reload_state = runner(["systemctl", "show", "--property=NeedDaemonReload", "--value", unit], 30.0)
    answer = reload_state.stdout.strip() if reload_state.returncode == 0 else ""
    if answer != "no":
        why = "changed on disk since the last daemon-reload" if answer == "yes" else "could not be established"
        add("unit", unit, STATUS_FAIL, f"whether the running manager matches the unit files {why} (NeedDaemonReload)")
        return None
    text = "\n".join(logical_lines(cat.stdout, joiner=" "))
    if "%" in text:
        add("unit", unit, STATUS_FAIL, "the unit uses systemd specifiers (%x, %%), which this check does not expand")
        return None
    if re.search(r"^Environment\s*=.*\\", text, re.M):
        add("unit", unit, STATUS_FAIL, "Environment= uses a backslash escape, which this check does not decode")
        return None
    if re.search(r"^(UnsetEnvironment|PassEnvironment)\s*=", text, re.M):
        add("unit", unit, STATUS_FAIL, "UnsetEnvironment=/PassEnvironment= change the environment in ways not mirrored")
        return None
    spec = parse_unit(unit, cat.stdout)
    if not spec.user or not spec.working_directory:
        add("unit", unit, STATUS_FAIL, "the unit needs User= and WorkingDirectory= to be mirrored")
        return None
    if any(_overrides_inputs(line) for line in spec.exec_start):
        add("unit", unit, STATUS_FAIL, "ExecStart= overrides the credentials, catalog or domains file: not mirrored")
        return None
    if spec.working_directory.startswith("~"):
        add("unit", unit, STATUS_FAIL, "WorkingDirectory=~ is not resolved by this check; name the directory")
        return None
    return spec


_INPUT_OPTIONS = ("--cloudflare-credentials", "--services-json", "--certbot-domains-file")
_INPUT_VARIABLES = ("CLOUDFLARE_CREDENTIALS=", "SERVICES_JSON_PATH=", "CERTBOT_DOMAINS_FILE=")


def _overrides_inputs(line: str) -> bool:
    """An ExecStart= line that moves the credentials, catalog or domains file: one of those options, in full or as an
    unambiguous argparse abbreviation, or a command-local variable (`env NAME=...`)."""
    tokens = line.split()
    options = [t.split("=", 1)[0] for t in tokens if t.startswith("--") and len(t) > 2]
    return any(o.startswith(t) for t in options for o in _INPUT_OPTIONS) or any(
        t.startswith(v) for t in tokens for v in _INPUT_VARIABLES
    )


def _token_headers(
    env: dict[str, str], working_dir: Path, add: Callable[[str, str, str, str], None]
) -> dict[str, str] | None:
    """The auth headers of the credentials file the unit would use, only when it holds a scoped token alone."""
    raw = env.get("CLOUDFLARE_CREDENTIALS") or "conf/cloudflare.ini"
    if raw.endswith("/"):  # cert-renewer's regular-file test refuses it; Path would drop the slash
        add("credentials", raw, STATUS_FAIL, "names a directory (trailing slash), which cert-renewer refuses")
        return None
    credentials = Path(raw)
    if not credentials.is_absolute():
        credentials = working_dir / credentials
    try:
        kind = cloudflare_credential_kind(credentials)
    except (ValueError, OSError) as exc:  # the unit's own account may not be able to read the file
        add("credentials", str(credentials), STATUS_FAIL, getattr(exc, "strerror", None) or str(exc))
        return None
    if kind != "token":
        detail = "file is missing" if kind is None else f"file holds {kind}, not a scoped token alone"
        add("credentials", str(credentials), STATUS_FAIL, detail)
        return None
    add("credentials", str(credentials), STATUS_OK, "a scoped token alone")
    return parse_cloudflare_credentials(credentials)


def _catalog_names(catalog: Path, env: dict[str, str], add: Callable[[str, str, str, str], None]) -> list[str]:
    """The names `catalog-heal` works on: the served catalog, which adds the web UI's `fqdn` from the unit's own
    config.toml (its XDG_CONFIG_HOME, else its HOME), never the verifier's."""
    xdg = env.get("XDG_CONFIG_HOME")
    home = env.get("HOME")
    base = Path(xdg) if xdg else Path(home) / ".config" if home else None
    config = base / "home-warden" / "config.toml" if base is not None else Path("/nonexistent/config.toml")
    try:
        services = load_served_catalog(catalog, config).get("services", [])
    except (OSError, ValueError) as exc:
        add("domains", str(catalog), STATUS_FAIL, f"catalog unreadable: {exc}")
        return []
    names = [service.get("server_name") for service in services]
    return [name for name in names if isinstance(name, str) and name]


def _catalogs_to_read(spec: UnitSpec, env: dict[str, str], working_dir: Path, opts: VerifyOptions) -> list[Path]:
    """The catalogs whose names `catalog-heal` works on: for a catalog-heal unit its SERVICES_JSON_PATH (relative to
    the unit's WorkingDirectory=) or its default under the unit's HOME, which it requires (a missing one is then
    reported as unreadable, not skipped), plus `--catalog` when given."""
    paths: list[Path] = []
    if any("catalog-heal" in line for line in spec.exec_start):
        configured = env.get("SERVICES_JSON_PATH")
        home = env.get("HOME")
        if configured:
            path = Path(configured)
            paths.append(path if path.is_absolute() else working_dir / path)
        elif home:
            paths.append(Path(home) / ".config" / "home-warden" / "services.json")
    if opts.catalog_path is not None:
        paths.append(opts.catalog_path)
    return paths


def _domains_file_names(
    env: dict[str, str], working_dir: Path, account: Account, add: Callable[[str, str, str, str], None]
) -> list[str]:
    """The names `cert-renewer` reads from its domains file: a line is skipped only when it starts with `#` (a
    trailing comment stays part of the name, as it does for the script), the rest is trimmed. The path comes from
    the unit's own environment, so the file is read with the account's rights, not root's."""
    raw = env.get("CERTBOT_DOMAINS_FILE") or "conf/certbot-domains"
    if raw.endswith("/"):  # cert-renewer's regular-file test refuses it; Path would drop the slash
        add("domains", raw, STATUS_FAIL, "names a directory (trailing slash), which cert-renewer refuses")
        return []
    path = Path(raw)
    if not path.is_absolute():
        path = working_dir / path
    try:
        with as_account(account):
            lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        add("domains", str(path), STATUS_FAIL, f"unreadable: {getattr(exc, 'strerror', None) or 'not valid UTF-8'}")
        return []
    stripped = (line.strip() for line in lines if not line.lstrip().startswith("#"))
    return [line for line in stripped if line]


def _unit_domains(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    opts: VerifyOptions,
    account: Account,
    add: Callable[[str, str, str, str], None],
) -> list[str]:
    domains = _domains_file_names(env, working_dir, account, add)
    with as_account(account):
        for catalog in _catalogs_to_read(spec, env, working_dir, opts):
            domains.extend(_catalog_names(catalog, env, add))
    domains.extend(opts.extra_domains)
    return list(dict.fromkeys(domains))


def _verify_certbot(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    domains: list[str],
    account: Account,
    runner: Runner,
    add: Callable[[str, str, str, str], None],
) -> None:
    uid, gid = account.uid, account.gid
    # One run per domain, each with its own scratch directory: certbot rotates its log with --max-log-backups 14, so a
    # single run over many domains would delete the first domains' challenge lines before they are read.
    for domain in domains:
        scratch: Path | None = None
        keep_scratch = False
        try:
            scratch = Path(tempfile.mkdtemp(prefix="cloudflare-token-verify-"))
            # Prepare everything while the directory is still root-only (mkdtemp makes it 0700), hand the file over by
            # descriptor, and the directory last: nothing the unit's account can reach is ever followed by path.
            domains_file = scratch / "certbot-domains"
            _write_new(domains_file, "\n".join(domains) + "\n", uid, gid)
            os.chown(scratch, uid, gid, follow_symlinks=False)
            unit_name = scratch.name
            command = _certbot_command(spec, env, working_dir, scratch, domains_file, uid, gid, domain, unit_name)
            proc, stopped = run_bounded(runner, command, CERT_RENEWER_TIMEOUT_S, unit_name)
            if not stopped:
                keep_scratch = True
                add("dns-01", domain, STATUS_FAIL, f"timed out and {unit_name} could not be stopped; kept {scratch}")
                continue
            if proc.returncode != 0:
                add("dns-01", domain, STATUS_FAIL, f"cert-renewer --dry-run exited {proc.returncode}")
            elif _logged_as(account, scratch / "logs" / "certbot", domain):
                add("dns-01", domain, STATUS_OK, "a dns-01 challenge ran in this run")
            else:
                add("dns-01", domain, STATUS_NOT_PROVEN, "clean exit but no dns-01 challenge line for this name")
        except OSError as exc:
            add("dns-01", domain, STATUS_FAIL, f"could not prepare the run: {exc.strerror}")
        finally:
            if scratch is not None and not keep_scratch:
                shutil.rmtree(scratch, ignore_errors=True)


def _logged_as(account: Account, log_dir: Path, domain: str) -> bool:
    with as_account(account):
        return challenge_logged(log_dir, domain)


def _verify_dns_sync(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    opts: VerifyOptions,
    account: Account,
    runner: Runner,
    add: Callable[[str, str, str, str], None],
) -> None:
    uid, gid = account.uid, account.gid
    mode = (
        ["--declared", opts.dns_declared, "--require-committed"]
        if opts.dns_declared
        else ["--target", opts.dns_target, *(arg for name in opts.dns_only for arg in ("--dns-only", name))]
    )
    # dns-sync needs uv, which a per-user install keeps in the owner's ~/.local/bin; the unit's own PATH may not list it
    home = env.get("HOME")
    run_env = dict(env)
    if home and env.get("PATH"):  # an unset PATH stays unset (systemd's default), never an empty one
        run_env["PATH"] = f"{home}/.local/bin:{env['PATH']}"
    unit_name = f"cloudflare-token-verify-dns-{uuid.uuid4().hex[:12]}"
    command = [
        *_systemd_run_prefix(spec, run_env, working_dir, uid, gid, unit_name=unit_name, max_runtime=DNS_SYNC_TIMEOUT_S),
        str(working_dir / "scripts" / "dns-sync"),
        "--dry-run",
        *mode,
    ]
    proc, stopped = run_bounded(runner, command, DNS_SYNC_TIMEOUT_S, unit_name)
    subject = "declared" if opts.dns_declared else "target"
    if not stopped:
        add("dns-sync", subject, STATUS_FAIL, f"timed out and {unit_name} could not be stopped")
    elif proc.returncode == 0:
        add("dns-sync", subject, STATUS_OK, "dns-sync --dry-run passed")
    else:
        add("dns-sync", subject, STATUS_FAIL, f"dns-sync --dry-run exited {proc.returncode}")


def _verify_zones(
    unit: str,
    headers: dict[str, str],
    get: CfGet,
    add: Callable[[str, str, str, str], None],
) -> list[str]:
    try:
        status = (get(f"{CF_API_BASE}/user/tokens/verify", headers).get("result") or {}).get("status")
    except Exception as exc:  # noqa: BLE001  # any transport or HTTP failure is a failed check, never a crash
        add(
            "token",
            unit,
            STATUS_FAIL,
            f"token verify failed: {_describe(exc)} (only user API tokens are verified here, not account-owned ones)",
        )
        return []
    if status != "active":
        add("token", unit, STATUS_FAIL, f"token status is {status!r}")
        return []
    add("token", unit, STATUS_OK, "token is active")
    try:
        zones = _list_zones(headers, get)
    except Exception as exc:  # noqa: BLE001  # as above
        add("zones", unit, STATUS_FAIL, f"zone list failed: {_describe(exc)}")
        return []
    if not zones:
        add("zones", unit, STATUS_FAIL, "the token sees no zone (Zone:Zone:Read on the zones in use is missing)")
        return []
    for name, zone_id in sorted(zones.items()):
        try:
            get(f"{CF_API_BASE}/zones/{zone_id}/dns_records?per_page=1", headers)
        except Exception as exc:  # noqa: BLE001  # as above
            add("dns-read", name, STATUS_FAIL, f"DNS records not readable: {_describe(exc)}")
        else:
            add("dns-read", name, STATUS_OK, "zone and DNS records readable")
    return sorted(zones)


def _list_zones(headers: dict[str, str], get: CfGet) -> dict[str, str]:
    """Every zone the token sees, name -> id, across all pages; more pages than MAX_ZONE_PAGES is an error."""
    zones: dict[str, str] = {}
    for page in range(1, MAX_ZONE_PAGES + 1):
        data = get(f"{CF_API_BASE}/zones?per_page=50&page={page}", headers)
        for zone in data.get("result") or []:
            zones[zone["name"]] = zone["id"]
        if page >= int((data.get("result_info") or {}).get("total_pages") or 1):
            return zones
    raise RuntimeError(f"more than {MAX_ZONE_PAGES} pages of zones")


def _write_new(path: Path, text: str, uid: int, gid: int) -> None:
    """Create `path` (mode 0600, never an existing file) with `text`, owned by `uid:gid` (set on the open descriptor,
    so a path swapped in afterwards is never followed)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        os.fchown(handle.fileno(), uid, gid)
        handle.write(text)


def _zone_for(domain: str, zone_names: list[str]) -> str | None:
    """The longest zone name that equals `domain` or is a parent of it."""
    base = domain.removeprefix("*.").lower()
    best: str | None = None
    for zone in zone_names:
        if base == zone or base.endswith("." + zone):
            if best is None or len(zone) > len(best):
                best = zone
    return best
