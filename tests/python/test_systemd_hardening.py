"""Every shipped etc/systemd/*.service template meets the github-repo-lint hardening baseline (#225)."""

from __future__ import annotations

import re
from pathlib import Path

# PAM login needs setgid unix_chkpwd; NoNewPrivileges= would break every login.
PAM_WEB_UI = "home-warden.service"
REPO = Path(__file__).resolve().parents[2]
UNITS_DIR = REPO / "etc" / "systemd"


def test_every_service_template_is_hardened_or_exempt() -> None:
    units = sorted(UNITS_DIR.glob("*.service"))
    assert units, f"no *.service under {UNITS_DIR}"
    for path in units:
        text = path.read_text()
        name = path.name
        directives = _service_directives(text)
        if name == PAM_WEB_UI:
            assert "NoNewPrivileges" not in directives, f"{name}: must omit NoNewPrivileges= for PAM unix_chkpwd"
            assert not _mails_via_sendmail(text), f"{name}: must not use the sendmail exempt marker"
            continue
        if _mails_via_sendmail(text):
            assert not _TRUE.match(directives.get("NoNewPrivileges", "")), (
                f"{name}: mails-via-sendmail units must not set NoNewPrivileges=true"
            )
            raf = directives.get("RestrictAddressFamilies", "")
            assert not raf or raf == "~", (
                f"{name}: mails-via-sendmail units must not set RestrictAddressFamilies= ({raf!r})"
            )
            continue
        assert _TRUE.match(directives.get("NoNewPrivileges", "")), (
            f"{name}: missing NoNewPrivileges=true (or a mails-via-sendmail comment)"
        )
        assert _has_sandbox(directives), f"{name}: NoNewPrivileges=true but no sandboxing directive"


def test_hardened_oneshots_use_the_baseline_set() -> None:
    """The #225 oneshots share ProtectSystem=full + PrivateTmp (not nginx's strict bind mount)."""
    # Every hardened oneshot needs AF_INET/AF_INET6: nginx -t resolves upstreams,
    # uv run may fetch after a lockfile bump, and the others talk to the network.
    expected_families = {"af_unix", "af_inet", "af_inet6"}
    for name in (
        "home-warden-catalog-heal.service",
        "home-warden-certbot.service",
        "home-warden-client-pki-crl.service",
        "home-warden-dynamic-dns.service",
        "home-warden-infra-health.service",
        "home-warden-pdns-reload.service",
        "home-warden-reload.service",
    ):
        directives = _service_directives((UNITS_DIR / name).read_text())
        assert directives.get("NoNewPrivileges") == "true", name
        assert directives.get("PrivateTmp") == "true", name
        assert directives.get("ProtectSystem") == "full", name
        families = set(directives.get("RestrictAddressFamilies", "").split())
        assert families == expected_families, f"{name}: {families} != {expected_families}"
        # ProtectSystem=full makes /etc read-only; SCRATCH_DIR (state/logs) must stay writable.
        # Each path is its own double-quoted word so a value with spaces is not split by systemd.
        rw = directives.get("ReadWritePaths", "")
        assert '"@@scratch_dir@@"' in rw, name
        if name in (
            "home-warden-catalog-heal.service",
            "home-warden-certbot.service",
        ):
            assert '"@@conf_dir@@"' in rw, name
        if name == "home-warden-client-pki-crl.service":
            assert '"@@client_pki_store@@"' in rw, name


def test_sendmail_units_carry_the_exempt_marker() -> None:
    for name in ("home-warden-declared-dns.service", "home-warden-healthcheck.service"):
        text = (UNITS_DIR / name).read_text()
        assert _mails_via_sendmail(text), f"{name}: expected a mails-via-sendmail comment"


_PRIVATE_TMP = re.compile(r"^(true|yes|y|t|on|1|disconnected)$", re.I)
_PROTECT_HOME = re.compile(r"^(true|yes|y|t|on|1|read-only|tmpfs)$", re.I)
_PROTECT_SYSTEM = re.compile(r"^(true|yes|y|t|on|1|full|strict)$", re.I)
_TRUE = re.compile(r"^(true|yes|y|t|on|1)$", re.I)


def _has_sandbox(directives: dict[str, str]) -> bool:
    if _PROTECT_SYSTEM.match(directives.get("ProtectSystem", "")):
        return True
    if _PROTECT_HOME.match(directives.get("ProtectHome", "")):
        return True
    if _PRIVATE_TMP.match(directives.get("PrivateTmp", "")):
        return True
    raf = directives.get("RestrictAddressFamilies", "")
    if raf and raf != "~":
        return True
    if "CapabilityBoundingSet" in directives and directives["CapabilityBoundingSet"] != "~":
        return True
    return False


def _mails_via_sendmail(text: str) -> bool:
    for raw in text.splitlines():
        line = raw.strip()
        if (line.startswith("#") or line.startswith(";")) and "mails-via-sendmail" in line.lower():
            return True
    return False


def _service_directives(text: str) -> dict[str, str]:
    """Last-wins [Service] key=value map (comment lines ignored; case folded values)."""
    values: dict[str, str] = {}
    in_service = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("["):
            in_service = line.startswith("[Service]")
            continue
        if not in_service or "=" not in line:
            continue
        key, _, val = line.partition("=")
        values[key.strip()] = val.strip().lower()
    return values
