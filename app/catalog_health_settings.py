"""Env-driven settings + host-guard bridge shared by the CLI and the API route.

Mirrors scripts/cert-checker and scripts/cert-renewer's env var names so an
operator only has to learn one convention.
"""

from __future__ import annotations

import math
import os
import subprocess
from enum import StrEnum
from pathlib import Path

from app.infra_alert_config import load_infra_alert_to

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALLED_HOST_GUARD = Path("/usr/local/libexec/home-warden/host-guard")


def served_nginx_conf() -> Path | None:
    """The nginx config the front door serves, for the coverage check (#335).

    `HOME_NGINX_CONF` when set; an empty value counts as unset. A set path that is not a file is an error
    (the caller pointed at a config and it is not there). A path that cannot be read is an error too.
    Otherwise `~/home/nginx/conf/nginx.conf`, else the former `~/home/nginx/server/nginx.conf`, else None
    when neither file exists — the check is then skipped.
    """
    override = os.environ.get("HOME_NGINX_CONF")
    if override:
        path = Path(override)
        if not nginx_conf_readable(path):
            raise FileNotFoundError(f"HOME_NGINX_CONF does not exist: {path}")
        return path
    current = Path.home() / "home" / "nginx" / "conf" / "nginx.conf"
    former = Path.home() / "home" / "nginx" / "server" / "nginx.conf"
    if nginx_conf_readable(current):
        return current
    if nginx_conf_readable(former):
        return former
    return None


def services_json_path() -> Path:
    return Path(os.environ.get("SERVICES_JSON_PATH", str(Path.home() / ".config" / "home-warden" / "services.json")))


def cert_renewer_path() -> Path:
    return Path(os.environ.get("CERT_RENEWER", str(REPO_ROOT / "scripts" / "cert-renewer")))


def certbot_domains_path() -> Path:
    """Mirrors scripts/cert-renewer's own CERTBOT_DOMAINS_FILE default --
    see #110's registration flow, which appends a newly-registered
    service's server_name here before invoking that script unchanged.
    """
    # An empty value counts as unset, as it does for cert-renewer (`${CERTBOT_DOMAINS_FILE:-default}`).
    return Path(os.environ.get("CERTBOT_DOMAINS_FILE") or str(REPO_ROOT / "conf" / "certbot-domains"))


def certs_live_dir() -> Path:
    """Where certbot's lineages are: `CERTS_LIVE_DIR` when set, else `$CERTBOT_CONFIG_DIR/live` (the directory
    cert-renewer's certbot writes to, which an operator may move on its own), else `$CONF_DIR/certs/live`."""
    explicit = os.environ.get("CERTS_LIVE_DIR")
    if explicit:
        return Path(explicit)
    certbot_config_dir = os.environ.get("CERTBOT_CONFIG_DIR")
    if certbot_config_dir:
        return Path(certbot_config_dir) / "live"
    conf_dir = Path(os.environ.get("CONF_DIR") or str(Path.home() / "conf" / "home-warden"))
    return conf_dir / "certs" / "live"


def cloudflare_credentials_path() -> Path:
    # An empty value counts as unset, as it does for cert-renewer (`${CLOUDFLARE_CREDENTIALS:-default}`), because
    # Path("") is "." and would be rejected as a directory.
    return Path(os.environ.get("CLOUDFLARE_CREDENTIALS") or str(REPO_ROOT / "conf" / "cloudflare.ini"))


def raw_path_override_problems() -> dict[str, str]:
    """Problems with the raw CLOUDFLARE_CREDENTIALS and CERTBOT_DOMAINS_FILE settings that a `Path` hides, keyed by the
    preflight check they belong to. A value ending in `/` names a directory to the shell test cert-renewer applies, so
    the scheduled renewer rejects it, while `Path` drops the slash and names a regular file, so a check on the Path
    would pass."""
    problems: dict[str, str] = {}
    for variable, check in (
        ("CLOUDFLARE_CREDENTIALS", "cloudflare-credentials"),
        ("CERTBOT_DOMAINS_FILE", "certbot-domains"),
    ):
        raw = os.environ.get(variable)
        if raw and raw.endswith("/"):
            problems[check] = (
                f"{variable} ends in '/', so cert-renewer reads it as a directory and rejects it: "
                "remove the trailing slash"
            )
    return problems


def dns_sync_target() -> str | None:
    """The IP/hostname every synced DNS record should point at -- no
    default, since every service shares this one value (home-warden fronts
    every public service from the one host); missing means the operator
    hasn't configured it yet, not a stale/wrong guess.
    """
    return os.environ.get("DNS_SYNC_TARGET")


def dynamic_dns_alert_resend_seconds() -> float:
    """How often an ongoing dynamic-DNS failure re-alerts (`DYNAMIC_DNS_RESEND_SEC`, default 6 hours)."""
    raw = os.environ.get("DYNAMIC_DNS_RESEND_SEC", str(6 * 3600))
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"DYNAMIC_DNS_RESEND_SEC must be a finite number of seconds, got {raw!r}") from exc
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"DYNAMIC_DNS_RESEND_SEC must be finite and >= 0, got {raw!r}")
    return value


def local_pdns_port() -> int:
    """Port the local PowerDNS authoritative server listens on (#108's
    render_pdns_conf emits local-port=853) -- overridable for local dev/CI
    against a differently-configured instance.
    """
    return int(os.environ.get("LOCAL_PDNS_PORT", "853"))


def nginx_conf_readable(path: Path) -> bool:
    """True when `path` is a regular file. A path that is not there is False.

    An OS error, such as a directory on the way that is not searchable, raises ValueError.
    Treating that as "missing" would skip coverage, and letting it propagate aborts the heal timer
    before it renews a certificate or sends the alert.
    """
    try:
        return path.is_file()
    except OSError as e:
        raise ValueError(f"cannot read {path}: {e}") from e


def pdns_zones_yaml_path() -> Path:
    """Mirrors scripts/setup-service's PDNS_ZONES_YAML resolution (#108)
    -- the configuration repository's dns/zones.yml checkout path the local PowerDNS
    zone reads. Same env var name and default (~/home/dns/zones.yml) as
    that script's own opt-in resolution, so one env var configures both.
    """
    return Path(os.environ.get("PDNS_ZONES_YAML", str(Path.home() / "home" / "dns" / "zones.yml")))


def alert_days() -> int:
    return int(os.environ.get("ALERT_DAYS", "10"))


def client_ca_alert_days() -> int:
    """Days before the client CA expires to start alerting (#160): long
    enough to run a CA rotation, which means re-enrolling every device."""
    return int(os.environ.get("CLIENT_CA_ALERT_DAYS", "60"))


def client_crl_alert_days() -> int:
    """Days before the published client CRL expires to start alerting
    (#160). The refresh timer re-signs it daily, so an alert means the timer
    has been failing for several days (tiny-pki 1.0 signs CRLs for 7)."""
    return int(os.environ.get("CLIENT_CRL_ALERT_DAYS", "3"))


def client_pki_store() -> Path:
    """Mirrors scripts/client-pki's own HOME_WARDEN_PKI_STORE default."""
    return Path(os.environ.get("HOME_WARDEN_PKI_STORE", str(REPO_ROOT / "conf" / "pki")))


def timeout_seconds() -> float:
    return float(os.environ.get("CATALOG_HEALTH_TIMEOUT_SEC", "5"))


def max_retries() -> int:
    return int(os.environ.get("CATALOG_HEALTH_MAX_RETRIES", "3"))


def scratch_dir() -> Path:
    """Mirrors scripts/healthcheck's own SCRATCH_DIR resolution (and
    app.catalog_crud's _default_preview_conf_path) -- one env var, one
    default, for every home-warden component that keeps local runtime
    state.
    """
    return Path(os.environ.get("SCRATCH_DIR", str(Path.home() / "scratch" / "home-warden")))


def heal_state_path() -> Path:
    """Per (service, dimension) flap-protection + alert-resend state for
    app.catalog_heal (#57) -- same KEY=VALUE-state-file *concept* as
    scripts/healthcheck's healthcheck.state, JSON here since this side is
    already Python.
    """
    return Path(os.environ.get("CATALOG_HEAL_STATE_FILE", str(scratch_dir() / "catalog-heal.state.json")))


def heal_cooldown_seconds() -> float:
    """Minimum time between real (--apply) heal attempts for the same
    service+dimension -- see .cursor/rules/remote-timeouts-retries.mdc's
    "never blindly re-issues a certificate" -- 1h default gives DNS-01
    propagation and a transient Cloudflare/Let's Encrypt hiccup time to
    clear before this tool tries again on its own.
    """
    return float(os.environ.get("CATALOG_HEAL_COOLDOWN_SEC", "3600"))


def heal_attempt_window_seconds() -> float:
    """Rolling window `heal_max_attempts_per_window` is counted over."""
    return float(os.environ.get("CATALOG_HEAL_WINDOW_SEC", "86400"))


def heal_max_attempts_per_window() -> int:
    """Hard cap on real heal attempts per service+dimension per window --
    the budget backstop so a persistently broken check can't burn Let's
    Encrypt's issuance rate limit or hammer the Cloudflare API.
    """
    return int(os.environ.get("CATALOG_HEAL_MAX_ATTEMPTS", "3"))


def heal_alert_resend_seconds() -> float:
    """How often an ongoing (not newly-transitioned) failure re-alerts --
    mirrors scripts/healthcheck's HEALTHCHECK_RESEND_SEC."""
    return float(os.environ.get("CATALOG_HEAL_RESEND_SEC", str(6 * 3600)))


def heal_alert_to() -> str | None:
    """Operator address catalog-heal emails on failure/recovery -- no
    default (unlike SMTP host/from, which come from the operator-saved
    [smtp] config.toml table), since a wrong guess here would silently
    alert nobody or the wrong person.

    When the env var is unset, also reads `CATALOG_HEAL_ALERT_TO` from
    `~/.config/home-warden-catalog-heal.env` (via `$HOME/.config`, matching the
    unit templates' `EnvironmentFile=-@@HOME_DIR@@/.config/...`, not
    `$XDG_CONFIG_HOME`, which can differ) so units that must not EnvironmentFile
    that file (dynamic DNS: a SCRATCH_DIR there would override the setup-generated
    state path) still share the recipient.
    """
    value = os.environ.get("CATALOG_HEAL_ALERT_TO")
    if value:
        return value
    # Match the unit templates' EnvironmentFile=-@@HOME_DIR@@/.config/... (not $XDG_CONFIG_HOME, which can differ).
    return _env_file_value(Path.home() / ".config" / "home-warden-catalog-heal.env", "CATALOG_HEAL_ALERT_TO")


class _EnvFileState(StrEnum):
    """States of systemd's EnvironmentFile parser (`parse_env_file_internal` in systemd v257)."""

    COMMENT = "comment"
    COMMENT_ESCAPE = "comment_escape"
    DOUBLE_QUOTE = "double_quote"
    DOUBLE_QUOTE_ESCAPE = "double_quote_escape"
    KEY = "key"
    PRE_KEY = "pre_key"
    PRE_VALUE = "pre_value"
    SINGLE_QUOTE = "single_quote"
    VALUE = "value"
    VALUE_ESCAPE = "value_escape"


# Characters systemd unescapes inside double quotes (`SHELL_NEED_ESCAPE` in systemd v257).
_SHELL_NEED_ESCAPE = '"\\`$'


def _env_file_value(path: Path, key: str) -> str | None:
    """The value of `key` in a systemd EnvironmentFile, or None when absent or unreadable.

    Later assignments win. Whitespace around `=` is allowed. Quoting matches systemd v257: a
    single-quoted value is literal, a double-quoted value drops a backslash only before `"`, `\\`,
    a backtick or `$`, and an escaped newline is discarded. A blank value is None.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        # An unreadable or non-UTF-8 file is the same as missing: the caller falls back to no
        # recipient rather than aborting the job that only needs the address optionally.
        return None
    return _systemd_env_file_value(text, key)


def _systemd_env_file_value(text: str, key: str) -> str | None:
    """The last assignment of `key`, parsed the way systemd v257 reads an EnvironmentFile."""
    comment = "#;"
    newline = "\n\r"
    whitespace = " \t\n\r"
    state = _EnvFileState.PRE_KEY
    key_chars: list[str] = []
    value_chars: list[str] | None = None
    last_key_ws: int | None = None
    last_value_ws: int | None = None
    found: str | None = None

    def finish(chomp_value: bool) -> None:
        nonlocal found, key_chars, value_chars, last_key_ws, last_value_ws
        name = "".join(key_chars)
        if last_key_ws is not None:
            name = name[:last_key_ws]
        if name == key:
            if value_chars is None:
                found = None
            else:
                value = "".join(value_chars)
                if chomp_value and last_value_ws is not None:
                    value = value[:last_value_ws]
                found = value or None
        key_chars = []
        value_chars = None
        last_key_ws = None
        last_value_ws = None

    def append_value(char: str, *, escaped: bool = False) -> None:
        nonlocal value_chars, last_value_ws
        if value_chars is None:
            value_chars = []
        # An escaped character is significant, including whitespace. systemd does not treat it as
        # the trailing whitespace an unquoted value would otherwise drop.
        if escaped or char not in whitespace:
            last_value_ws = None
        elif last_value_ws is None:
            last_value_ws = len(value_chars)
        value_chars.append(char)

    for char in text:
        if state is _EnvFileState.PRE_KEY:
            if char in comment:
                state = _EnvFileState.COMMENT
            elif char not in whitespace:
                state = _EnvFileState.KEY
                last_key_ws = None
                key_chars.append(char)
        elif state is _EnvFileState.KEY:
            if char in newline:
                state = _EnvFileState.PRE_KEY
                key_chars = []
                last_key_ws = None
            elif char == "=":
                state = _EnvFileState.PRE_VALUE
                last_value_ws = None
            else:
                if char not in whitespace:
                    last_key_ws = None
                elif last_key_ws is None:
                    last_key_ws = len(key_chars)
                key_chars.append(char)
        elif state is _EnvFileState.PRE_VALUE:
            if char in newline:
                state = _EnvFileState.PRE_KEY
                finish(chomp_value=False)
            elif char == "'":
                state = _EnvFileState.SINGLE_QUOTE
            elif char == '"':
                state = _EnvFileState.DOUBLE_QUOTE
            elif char == "\\":
                state = _EnvFileState.VALUE_ESCAPE
            elif char not in whitespace:
                state = _EnvFileState.VALUE
                append_value(char)
        elif state is _EnvFileState.VALUE:
            if char in newline:
                state = _EnvFileState.PRE_KEY
                finish(chomp_value=True)
            elif char == "\\":
                state = _EnvFileState.VALUE_ESCAPE
                last_value_ws = None
            else:
                append_value(char)
        elif state is _EnvFileState.VALUE_ESCAPE:
            state = _EnvFileState.VALUE
            if char not in newline:
                append_value(char, escaped=True)
        elif state is _EnvFileState.SINGLE_QUOTE:
            if char == "'":
                state = _EnvFileState.PRE_VALUE
            else:
                append_value(char)
        elif state is _EnvFileState.DOUBLE_QUOTE:
            if char == '"':
                state = _EnvFileState.PRE_VALUE
            elif char == "\\":
                state = _EnvFileState.DOUBLE_QUOTE_ESCAPE
            else:
                append_value(char)
        elif state is _EnvFileState.DOUBLE_QUOTE_ESCAPE:
            state = _EnvFileState.DOUBLE_QUOTE
            if char in _SHELL_NEED_ESCAPE:
                append_value(char, escaped=True)
            elif char != "\n":
                append_value("\\", escaped=True)
                append_value(char, escaped=True)
        elif state is _EnvFileState.COMMENT:
            if char == "\\":
                state = _EnvFileState.COMMENT_ESCAPE
            elif char in newline:
                state = _EnvFileState.PRE_KEY
        elif char in newline:
            state = _EnvFileState.PRE_KEY
        else:
            state = _EnvFileState.COMMENT

    if state in {
        _EnvFileState.DOUBLE_QUOTE,
        _EnvFileState.DOUBLE_QUOTE_ESCAPE,
        _EnvFileState.PRE_VALUE,
        _EnvFileState.SINGLE_QUOTE,
        _EnvFileState.VALUE,
        _EnvFileState.VALUE_ESCAPE,
    }:
        finish(chomp_value=state is _EnvFileState.VALUE)
    return found


def home_repo_dir() -> Path:
    """The served-config repository's checkout, where the infrastructure services are declared (#276):
    `HOME_REPO_DIR`, else `~/home`. An empty value counts as unset."""
    return Path(os.environ.get("HOME_REPO_DIR") or str(Path.home() / "home"))


def infra_alert_env_override() -> str | None:
    """Non-empty `INFRA_HEALTH_ALERT_TO` from this process, else from the timer's env file.

    The web unit does not load `~/.config/home-warden-infra-health.env`, because that file also sets probe
    timeouts. Settings and a manual check still read this one key, the same way `heal_alert_to` reads the
    catalog-heal file, and a blank value falls through.
    """
    env = (os.environ.get("INFRA_HEALTH_ALERT_TO") or "").strip()
    if env:
        return env
    file_value = _env_file_value(
        Path.home() / ".config" / "home-warden-infra-health.env",
        "INFRA_HEALTH_ALERT_TO",
    )
    return (file_value or "").strip() or None


def infra_alert_resend_seconds() -> float:
    """How often an ongoing infrastructure failure re-alerts (`INFRA_HEALTH_RESEND_SEC`, default 6 hours)."""
    return float(os.environ.get("INFRA_HEALTH_RESEND_SEC", str(6 * 3600)))


def infra_alert_to() -> str | None:
    """Operator address the infrastructure check emails; no default, as for `heal_alert_to`.

    A non-empty process value or the timer env file wins, so a host that already set that variable keeps it.
    A blank value falls through to `[infra_health] alert_to` in `config.toml`, which Settings can change
    without editing the unit environment.
    """
    override = infra_alert_env_override()
    if override:
        return override
    return load_infra_alert_to()


def wardenette_reports_dir() -> Path:
    """Where the newest report of each host's home-wardenette is kept (`WARDENETTE_REPORTS_DIR`, #383)."""
    return Path(os.environ.get("WARDENETTE_REPORTS_DIR") or str(scratch_dir() / "wardenette-reports"))


def infra_state_path() -> Path:
    """Per-service alert state of `infra-health-check` (`INFRA_HEALTH_STATE_FILE`)."""
    return Path(os.environ.get("INFRA_HEALTH_STATE_FILE", str(scratch_dir() / "infra-health.state.json")))


def enforce_host_guard(caller: str) -> bool:
    """Refuse to act anywhere but the host pinned by
    `scripts/setup-service --confirm-host` -- shells out to the existing
    Bash scripts/lib/host-guard so the pin logic has one source of truth
    instead of a second, Python-side reimplementation that could drift.
    """
    if os.environ.get("HOME_WARDEN_SKIP_HOST_GUARD") == "1":
        return True
    host_guard = (
        INSTALLED_HOST_GUARD if INSTALLED_HOST_GUARD.is_file() else REPO_ROOT / "scripts" / "lib" / "host-guard"
    )
    proc = subprocess.run(
        ["bash", "-c", f'source "{host_guard}" && hw_host_guard_enforce "{caller}"'],
        timeout=5,
        check=False,
    )
    return proc.returncode == 0
