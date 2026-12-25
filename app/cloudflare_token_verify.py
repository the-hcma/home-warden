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
- optionally runs `dns-sync --dry-run` the same way, in the mode that unit uses (`--target` or `--declared`).

Never prints the token or any credentials file content. Every Cloudflare call has an explicit timeout; there are no
retries beyond `_cf_request`'s bounded ones for reads. Needs root (systemd-run), like the units it mirrors.
"""

from __future__ import annotations

import grp
import os
import pwd
import re
import shutil
import subprocess  # nosec B404 -- only the type of the injected runner is used here
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.catalog_checks import (
    CF_API_BASE,
    _cf_request,  # pyright: ignore[reportPrivateUsage]
    cloudflare_credential_kind,
    load_served_catalog,
    parse_cloudflare_credentials,
)
from app.cloudflare_token_unit import STATUS_FAIL, UnitSpec, load_environment, parse_unit

CERT_RENEWER_TIMEOUT_S = 1800.0
STOP_TIMEOUT_S = 60.0
TIMED_OUT = 124
DNS_SYNC_TIMEOUT_S = 300.0
ENV_ALLOWED = frozenset(
    {
        "CATALOG_HEALTH_MAX_RETRIES",
        "CATALOG_HEALTH_TIMEOUT_SEC",
        "CERTBOT",
        "CERTBOT_CONFIG_DIR",
        "CERTBOT_ELLIPTIC_CURVE",
        "CERTBOT_EMAIL",
        "CERTBOT_KEY_TYPE",
        "CERTBOT_RSA_KEY_SIZE",
        "CERTBOT_TIMEOUT_SEC",
        "CLOUDFLARE_CREDENTIALS",
        "CONF_DIR",
        "DECLARED_DNS_FILE",
        "DNS_CLOUDFLARE_PROPAGATION_SECONDS",
        "DNS_SYNC_ANSWER_DELAY_S",
        "DNS_SYNC_ANSWER_TRIES",
        "DNS_SYNC_TARGET",
        "HOME",
        "PATH",
        "SERVICES_JSON_PATH",
        "SERVICE_GROUP",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
    }
)
MAX_ZONE_PAGES = 20
STATUS_NOT_PROVEN = "not-proven"
STATUS_OK = "ok"

Runner = Callable[[list[str], float], "subprocess.CompletedProcess[str]"]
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
        return f"RESULT unit={self.unit} check={self.check} subject={self.subject} status={self.status} detail={detail}"


@dataclass(frozen=True)
class VerifyOptions:
    catalog_path: Path | None = None
    dns_declared: str = ""
    dns_target: str = ""
    extra_domains: tuple[str, ...] = ()
    timeout: float = 5.0


def challenge_logged(log_dir: Path, domain: str) -> bool:
    """True when a certbot log under `log_dir` records a dns-01 challenge for `domain` (a wildcard is logged under its
    base name)."""
    base = domain.removeprefix("*.")
    pattern = re.compile(rf"dns-01 challenge for {re.escape(base)}(?!\S)")
    if not log_dir.is_dir():
        return False
    for path in sorted(log_dir.iterdir()):
        if not path.is_file():
            continue
        try:
            if pattern.search(path.read_text(encoding="utf-8", errors="replace")):
                return True
        except OSError:
            continue
    return False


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
    headers = _token_headers(env, working_dir, add)
    if headers is None:
        return results

    zone_names = _verify_zones(unit, headers, get, add)
    domains = _unit_domains(spec, env, working_dir, opts, add)
    for domain in domains:
        if _zone_for(domain, zone_names) is None:
            add("zone", domain, STATUS_FAIL, "no zone the token can see contains this name")
    if domains:
        _verify_certbot(unit, spec, env, working_dir, domains, runner, add)
    else:
        add("dns-01", unit, STATUS_NOT_PROVEN, "no domains to check")
    if opts.dns_target or opts.dns_declared:
        _verify_dns_sync(unit, spec, env, working_dir, opts, runner, add)
    return results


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
    conf_dir = Path(env.get("CONF_DIR") or working_dir / "conf")
    return [
        *_systemd_run_prefix(
            spec,
            env,
            working_dir,
            uid,
            gid,
            unit_name=unit_name,
            max_runtime=CERT_RENEWER_TIMEOUT_S,
            read_write=(conf_dir, scratch),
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


def _ids(spec: UnitSpec) -> tuple[int, int]:
    """The uid and gid the unit runs as; `User=` and `Group=` may be names or numbers. A number with no account entry
    has no primary group to default to, so it needs an explicit `Group=` (KeyError otherwise)."""
    entry: pwd.struct_passwd | None
    if spec.user.isdecimal():
        uid = int(spec.user)
        try:
            entry = pwd.getpwuid(uid)
        except KeyError:
            entry = None
    else:
        entry = pwd.getpwnam(spec.user)
        uid = entry.pw_uid
    if spec.group:
        return uid, int(spec.group) if spec.group.isdecimal() else grp.getgrnam(spec.group).gr_gid
    if entry is None:
        raise KeyError(f"{spec.user} (a number with no account entry needs Group=)")
    return uid, entry.pw_gid


def _read_unit(unit: str, runner: Runner, add: Callable[[str, str, str, str], None]) -> UnitSpec | None:
    cat = runner(["systemctl", "cat", unit], 30.0)
    if cat.returncode != 0:
        add("unit", unit, STATUS_FAIL, f"systemctl cat exited {cat.returncode}")
        return None
    spec = parse_unit(unit, cat.stdout)
    if not spec.user or not spec.working_directory:
        add("unit", unit, STATUS_FAIL, "the unit needs User= and WorkingDirectory= to be mirrored")
        return None
    return spec


def _systemd_run_prefix(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    uid: int,
    gid: int,
    *,
    unit_name: str = "",
    max_runtime: float = 0.0,
    read_write: tuple[Path, ...] = (),
) -> list[str]:
    """`systemd-run` with the unit's identity and environment. `unit_name` and `max_runtime` bound a run so systemd
    itself stops it at the deadline even when this client is killed; `read_write` applies the certbot unit's
    `ProtectSystem=full` + `ReadWritePaths=` so the run cannot write where the scheduled one cannot."""
    prefix = [
        "systemd-run",
        "--quiet",
        "--wait",
        "--collect",
        "--pipe",
        "--no-ask-password",
        f"--uid={uid}",
        f"--gid={gid}",
        f"--working-directory={working_dir}",
    ]
    if unit_name:
        prefix.append(f"--unit={unit_name}")
    if max_runtime:
        prefix.append(f"--property=RuntimeMaxSec={int(max_runtime)}")
    if read_write:
        prefix += ["--property=ProtectSystem=full", "--property=NoNewPrivileges=true"]
        prefix.append("--property=ReadWritePaths=" + " ".join(str(path) for path in read_write))
    for key in sorted(env):
        if key in ENV_ALLOWED:
            prefix.append(f"--setenv={key}={env[key]}")
    return prefix


def _token_headers(
    env: dict[str, str], working_dir: Path, add: Callable[[str, str, str, str], None]
) -> dict[str, str] | None:
    """The auth headers of the credentials file the unit would use, only when it holds a scoped token alone."""
    credentials = Path(env.get("CLOUDFLARE_CREDENTIALS") or "conf/cloudflare.ini")
    if not credentials.is_absolute():
        credentials = working_dir / credentials
    try:
        kind = cloudflare_credential_kind(credentials)
    except ValueError as exc:
        add("credentials", str(credentials), STATUS_FAIL, str(exc))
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


def _catalog_to_read(spec: UnitSpec, env: dict[str, str], working_dir: Path, opts: VerifyOptions) -> Path | None:
    """The catalog whose names `catalog-heal` works on: `--catalog`, else (for a catalog-heal unit) its
    SERVICES_JSON_PATH (relative to the unit's WorkingDirectory=) or its default under the unit's HOME. A default
    that does not exist means no catalog, not a failure."""
    if opts.catalog_path is not None:
        return opts.catalog_path
    if not any("catalog-heal" in line for line in spec.exec_start):
        return None
    configured = env.get("SERVICES_JSON_PATH")
    if configured:
        path = Path(configured)
        return path if path.is_absolute() else working_dir / path
    home = env.get("HOME")
    default = Path(home) / ".config" / "home-warden" / "services.json" if home else None
    return default if default is not None and default.is_file() else None


def _domains_file_names(env: dict[str, str], working_dir: Path, add: Callable[[str, str, str, str], None]) -> list[str]:
    path = Path(env.get("CERTBOT_DOMAINS_FILE") or "conf/certbot-domains")
    if not path.is_absolute():
        path = working_dir / path
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        add("domains", str(path), STATUS_FAIL, f"unreadable: {getattr(exc, 'strerror', None) or 'not valid UTF-8'}")
        return []
    stripped = (line.split("#", 1)[0].strip() for line in lines)
    return [line for line in stripped if line]


def _unit_domains(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    opts: VerifyOptions,
    add: Callable[[str, str, str, str], None],
) -> list[str]:
    domains = _domains_file_names(env, working_dir, add)
    catalog = _catalog_to_read(spec, env, working_dir, opts)
    if catalog is not None:
        domains.extend(_catalog_names(catalog, env, add))
    domains.extend(opts.extra_domains)
    return list(dict.fromkeys(domains))


def _verify_certbot(
    unit: str,
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    domains: list[str],
    runner: Runner,
    add: Callable[[str, str, str, str], None],
) -> None:
    try:
        uid, gid = _ids(spec)
    except KeyError as exc:
        add("dns-01", unit, STATUS_FAIL, f"unknown account or group {exc}")
        return
    # One run per domain, each with its own scratch directory: certbot rotates its log with --max-log-backups 14, so a
    # single run over many domains would delete the first domains' challenge lines before they are read.
    for domain in domains:
        scratch = Path(tempfile.mkdtemp(prefix="cloudflare-token-verify-"))
        try:
            # Prepare everything while the directory is still root-only (mkdtemp makes it 0700), hand the file over by
            # descriptor, and the directory last: nothing the unit's account can reach is ever followed by path.
            domains_file = scratch / "certbot-domains"
            _write_new(domains_file, "\n".join(domains) + "\n", uid, gid)
            os.chown(scratch, uid, gid, follow_symlinks=False)
            unit_name = scratch.name
            command = _certbot_command(spec, env, working_dir, scratch, domains_file, uid, gid, domain, unit_name)
            proc = runner(command, CERT_RENEWER_TIMEOUT_S)
            if proc.returncode == TIMED_OUT:
                # The client timed out, not necessarily the transient unit: stop it before the scratch is removed.
                runner(["systemctl", "stop", f"{unit_name}.service"], STOP_TIMEOUT_S)
            if proc.returncode != 0:
                add("dns-01", domain, STATUS_FAIL, f"cert-renewer --dry-run exited {proc.returncode}")
            elif challenge_logged(scratch / "logs" / "certbot", domain):
                add("dns-01", domain, STATUS_OK, "a dns-01 challenge ran in this run")
            else:
                add("dns-01", domain, STATUS_NOT_PROVEN, "clean exit but no dns-01 challenge line for this name")
        except OSError as exc:
            add("dns-01", domain, STATUS_FAIL, f"could not prepare the run: {exc.strerror}")
        finally:
            shutil.rmtree(scratch, ignore_errors=True)


def _verify_dns_sync(
    unit: str,
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    opts: VerifyOptions,
    runner: Runner,
    add: Callable[[str, str, str, str], None],
) -> None:
    try:
        uid, gid = _ids(spec)
    except KeyError as exc:
        add("dns-sync", unit, STATUS_FAIL, f"unknown account or group {exc}")
        return
    mode = (
        ["--declared", opts.dns_declared, "--require-committed"] if opts.dns_declared else ["--target", opts.dns_target]
    )
    command = [
        *_systemd_run_prefix(spec, env, working_dir, uid, gid),
        str(working_dir / "scripts" / "dns-sync"),
        "--dry-run",
        *mode,
    ]
    proc = runner(command, DNS_SYNC_TIMEOUT_S)
    subject = "declared" if opts.dns_declared else "target"
    if proc.returncode == 0:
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
        add("token", unit, STATUS_FAIL, f"token verify failed: {_describe(exc)}")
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
