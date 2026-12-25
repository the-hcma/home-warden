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

import glob
import grp
import os
import pwd
import re
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.catalog_checks import (
    CF_API_BASE,
    _cf_request,  # pyright: ignore[reportPrivateUsage]
    cloudflare_credential_kind,
    load_catalog,
    parse_cloudflare_credentials,
)

CERT_RENEWER_TIMEOUT_S = 1800.0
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
STATUS_FAIL = "fail"
STATUS_NOT_PROVEN = "not-proven"
STATUS_OK = "ok"

Runner = Callable[[list[str], float], "subprocess.CompletedProcess[str]"]
CfGet = Callable[[str, dict[str, str]], dict]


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


@dataclass
class UnitSpec:
    name: str
    user: str = ""
    group: str = ""
    working_directory: str = ""
    environment: dict[str, str] = field(default_factory=dict)
    env_files: list[str] = field(default_factory=list)
    exec_start: list[str] = field(default_factory=list)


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


def effective_environment(spec: UnitSpec, env_file_values: dict[str, str]) -> dict[str, str]:
    """`Environment=` first, then the env files over it: systemd lets `EnvironmentFile=` win."""
    merged = dict(spec.environment)
    merged.update(env_file_values)
    return merged


def parse_env_file(text: str) -> dict[str, str]:
    """A systemd EnvironmentFile: `KEY=value` lines, `#` and `;` comments, one matching pair of quotes stripped. Never
    shell-evaluated, because a shell reads quotes, `$` and `;` differently."""
    values: dict[str, str] = {}
    for raw in text.replace("\\\n", "").splitlines():  # systemd joins a line that ends in a backslash
        line = raw.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        else:
            value = re.sub(r"\\(.)", r"\1", value)  # unquoted: a backslash escapes the next character
        values[key.strip()] = value
    return values


def parse_unit(name: str, text: str) -> UnitSpec:
    """Read the settings a mirror needs out of `systemctl cat` output (the unit file and its drop-ins, in order; an
    empty assignment resets a list, as in systemd)."""
    spec = UnitSpec(name=name)
    for raw in text.replace("\\\n", " ").splitlines():  # a line that ends in a backslash continues
        line = raw.strip()
        if not line or line[0] in "#;[" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if key == "User":
            spec.user = value
        elif key == "Group":
            spec.group = value
        elif key == "WorkingDirectory":
            spec.working_directory = value.removeprefix("-")
        elif key == "Environment":
            if not value:
                spec.environment.clear()
                continue
            try:
                words = shlex.split(value)
            except ValueError:
                continue
            for word in words:
                if "=" in word:
                    k, _, v = word.partition("=")
                    spec.environment[k] = v
        elif key == "EnvironmentFile":
            if not value:
                spec.env_files.clear()
            else:
                spec.env_files.append(value)
        elif key == "ExecStart":
            if not value:
                spec.exec_start.clear()
            else:
                spec.exec_start.append(value)
    return spec


def verify_unit(
    unit: str,
    *,
    runner: Runner,
    cf_get: CfGet | None = None,
    extra_domains: list[str] | None = None,
    catalog_path: Path | None = None,
    dns_target: str = "",
    dns_declared: str = "",
    timeout: float = 5.0,
) -> list[Result]:
    """Every check for one unit; see the module docstring. `runner` runs a command with a timeout (systemctl,
    systemd-run); `cf_get(url, headers)` reads Cloudflare."""
    results: list[Result] = []

    def add(check: str, subject: str, status: str, detail: str = "") -> None:
        results.append(Result(unit, check, subject, status, detail))

    def get(url: str, headers: dict[str, str]) -> dict:
        if cf_get is not None:
            return cf_get(url, headers)
        return _cf_request(url, headers, timeout, 3)

    cat = runner(["systemctl", "cat", unit], 30.0)
    if cat.returncode != 0:
        add("unit", unit, STATUS_FAIL, f"systemctl cat exited {cat.returncode}")
        return results
    spec = parse_unit(unit, cat.stdout)
    if not spec.user or not spec.working_directory:
        add("unit", unit, STATUS_FAIL, "the unit needs User= and WorkingDirectory= to be mirrored")
        return results

    env_values: dict[str, str] = {}
    for env_file in spec.env_files:
        optional = env_file.startswith("-")
        pattern = env_file.removeprefix("-")
        # systemd expands wildcards in EnvironmentFile= (sorted); a pattern that matches nothing is skipped.
        paths = [Path(m) for m in sorted(glob.glob(pattern))] if glob.has_magic(pattern) else [Path(pattern)]
        if not paths and not optional:
            add("env-file", pattern, STATUS_FAIL, "a required EnvironmentFile= pattern matches no file")
            return results
        for path in paths:
            try:
                env_values.update(parse_env_file(path.read_text(encoding="utf-8")))
            except OSError as exc:
                if not optional:
                    add("env-file", str(path), STATUS_FAIL, f"unreadable: {exc.strerror}")
                    return results
    env = effective_environment(spec, env_values)
    if not env.get("HOME"):
        try:
            env["HOME"] = pwd.getpwnam(spec.user).pw_dir  # what systemd supplies for User= when HOME is not set
        except KeyError:
            pass

    working_dir = Path(spec.working_directory)
    credentials = Path(env.get("CLOUDFLARE_CREDENTIALS") or "conf/cloudflare.ini")
    if not credentials.is_absolute():
        credentials = working_dir / credentials
    try:
        kind = cloudflare_credential_kind(credentials)
    except ValueError as exc:
        add("credentials", str(credentials), STATUS_FAIL, str(exc))
        return results
    if kind != "token":
        detail = "file is missing" if kind is None else f"file holds {kind}, not a scoped token alone"
        add("credentials", str(credentials), STATUS_FAIL, detail)
        return results
    add("credentials", str(credentials), STATUS_OK, "a scoped token alone")

    headers = parse_cloudflare_credentials(credentials)
    if headers is None:
        add("credentials", str(credentials), STATUS_FAIL, "file is missing")
        return results

    zone_names = _verify_zones(unit, headers, get, add)

    domains = _unit_domains(spec, env, working_dir, extra_domains or [], catalog_path, add)
    for domain in domains:
        if _zone_for(domain, zone_names) is None:
            add("zone", domain, STATUS_FAIL, "no zone the token can see contains this name")

    if domains:
        _verify_certbot(unit, spec, env, working_dir, domains, runner, add)
    else:
        add("dns-01", unit, STATUS_NOT_PROVEN, "no domains to check")
    if dns_target or dns_declared:
        _verify_dns_sync(unit, spec, env, working_dir, dns_target, dns_declared, runner, add)
    return results


def verify_units(units: list[str], **kwargs) -> list[Result]:
    out: list[Result] = []
    for unit in units:
        out.extend(verify_unit(unit, **kwargs))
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
) -> list[str]:
    return [
        *_systemd_run_prefix(spec, env, working_dir, uid, gid),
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
    uid = pwd.getpwnam(spec.user).pw_uid
    gid = grp.getgrnam(spec.group).gr_gid if spec.group else pwd.getpwnam(spec.user).pw_gid
    return uid, gid


def _systemd_run_prefix(spec: UnitSpec, env: dict[str, str], working_dir: Path, uid: int, gid: int) -> list[str]:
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
    for key in sorted(env):
        if key in ENV_ALLOWED:
            prefix.append(f"--setenv={key}={env[key]}")
    return prefix


def _unit_domains(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    extra: list[str],
    catalog_path: Path | None,
    add: Callable[[str, str, str, str], None],
) -> list[str]:
    domains: list[str] = []
    domains_file = Path(env.get("CERTBOT_DOMAINS_FILE") or "conf/certbot-domains")
    if not domains_file.is_absolute():
        domains_file = working_dir / domains_file
    try:
        for raw in domains_file.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                domains.append(line)
    except OSError as exc:
        add("domains", str(domains_file), STATUS_FAIL, f"unreadable: {exc.strerror}")
    heals = any("catalog-heal" in line for line in spec.exec_start)
    catalog = catalog_path
    if catalog is None and heals:
        # catalog-heal's own default is ~/.config/home-warden/services.json (HOME from the unit); a relative value
        # resolves from the unit's WorkingDirectory=. A default that does not exist means no catalog, not a failure.
        configured = env.get("SERVICES_JSON_PATH")
        if configured:
            catalog = Path(configured)
            if not catalog.is_absolute():
                catalog = working_dir / catalog
        else:
            default = Path(env.get("HOME", "")) / ".config" / "home-warden" / "services.json"
            catalog = default if env.get("HOME") and default.is_file() else None
    if catalog is not None:
        try:
            for service in load_catalog(catalog).get("services", []):
                name = service.get("server_name")
                if isinstance(name, str) and name:
                    domains.append(name)
        except (OSError, ValueError) as exc:
            add("domains", str(catalog), STATUS_FAIL, f"catalog unreadable: {exc}")
    domains.extend(extra)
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
            os.chown(scratch, uid, gid)
            domains_file = scratch / "certbot-domains"
            domains_file.write_text("\n".join(domains) + "\n", encoding="utf-8")
            os.chown(domains_file, uid, gid)
            command = _certbot_command(spec, env, working_dir, scratch, domains_file, uid, gid, domain)
            proc = runner(command, CERT_RENEWER_TIMEOUT_S)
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
    target: str,
    declared: str,
    runner: Runner,
    add: Callable[[str, str, str, str], None],
) -> None:
    try:
        uid, gid = _ids(spec)
    except KeyError as exc:
        add("dns-sync", unit, STATUS_FAIL, f"unknown account or group {exc}")
        return
    mode = ["--declared", declared, "--require-committed"] if declared else ["--target", target]
    command = [
        *_systemd_run_prefix(spec, env, working_dir, uid, gid),
        str(working_dir / "scripts" / "dns-sync"),
        "--dry-run",
        *mode,
    ]
    proc = runner(command, DNS_SYNC_TIMEOUT_S)
    subject = "declared" if declared else "target"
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
        verified = get(f"{CF_API_BASE}/user/tokens/verify", headers)
    except Exception as exc:  # noqa: BLE001  # any transport or HTTP failure is a failed check, never a crash
        add("token", unit, STATUS_FAIL, f"token verify failed: {_describe(exc)}")
        return []
    status = (verified.get("result") or {}).get("status")
    if status != "active":
        add("token", unit, STATUS_FAIL, f"token status is {status!r}")
        return []
    add("token", unit, STATUS_OK, "token is active")

    zones: dict[str, str] = {}
    for page in range(1, MAX_ZONE_PAGES + 1):
        try:
            data = get(f"{CF_API_BASE}/zones?per_page=50&page={page}", headers)
        except Exception as exc:  # noqa: BLE001  # as above
            add("zones", unit, STATUS_FAIL, f"zone list failed: {_describe(exc)}")
            return list(zones)
        for zone in data.get("result") or []:
            zones[zone["name"]] = zone["id"]
        if page >= int((data.get("result_info") or {}).get("total_pages") or 1):
            break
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


def _zone_for(domain: str, zone_names: list[str]) -> str | None:
    """The longest zone name that equals `domain` or is a parent of it."""
    base = domain.removeprefix("*.").lower()
    best: str | None = None
    for zone in zone_names:
        if base == zone or base.endswith("." + zone):
            if best is None or len(zone) > len(best):
                best = zone
    return best
