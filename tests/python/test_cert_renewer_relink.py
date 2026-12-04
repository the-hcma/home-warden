"""scripts/cert-renewer runs scripts/link-runtime-conf first, unless CERT_RENEWER_RELINK_CONF=0.

cutover-preflight turns the relink off for its staging run so that certbot reads exactly the credentials and domains
files the preflight checked, not a symlink to another checkout's copy. The real script runs from a copy of scripts/
with a stub link-runtime-conf that leaves a marker, against a stub certbot, in --dry-run.
"""

import os
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def test_the_relink_is_skipped_when_it_is_turned_off(tmp_path: Path) -> None:
    result = _run(tmp_path, relink="0")
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "relinked").exists()


def test_the_relink_runs_by_default(tmp_path: Path) -> None:
    result = _run(tmp_path, relink=None)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "relinked").exists()


def test_the_relink_runs_for_any_value_but_zero(tmp_path: Path) -> None:
    result = _run(tmp_path, relink="1")
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "relinked").exists()


def _run(tmp_path: Path, *, relink: str | None) -> subprocess.CompletedProcess[str]:
    scripts = tmp_path / "checkout" / "scripts"
    shutil.copytree(REPO / "scripts", scripts)
    stub = scripts / "link-runtime-conf"
    stub.write_text(f'#!/usr/bin/env bash\ntouch "{tmp_path / "relinked"}"\n')
    stub.chmod(0o755)
    certbot = tmp_path / "certbot"
    certbot.write_text("#!/usr/bin/env bash\nexit 0\n")
    certbot.chmod(0o755)
    domains = tmp_path / "certbot-domains"
    domains.write_text("app.example.com\n")
    credentials = tmp_path / "cloudflare.ini"
    credentials.write_text("dns_cloudflare_api_token=placeholder\n")
    env = {
        **os.environ,
        "CERTBOT": str(certbot),
        "CERTBOT_CONFIG_DIR": str(tmp_path / "conf" / "certs"),  # the renewer prefers an exported one over CONF_DIR
        "CERTBOT_DOMAINS_FILE": str(domains),
        "CLOUDFLARE_CREDENTIALS": str(credentials),
        "CONF_DIR": str(tmp_path / "conf"),
        "HOME_WARDEN_RELOAD": "0",
        "HOME_WARDEN_SKIP_HOST_GUARD": "1",
        "SCRATCH_DIR": str(tmp_path / "scratch"),
        # A non-empty group, because an empty one makes the renewer ask the host's systemd for the nginx unit's
        # group, and a fixed timeout, because an exported CERTBOT_TIMEOUT_SEC (0 is a usage error) would otherwise
        # reach the script.
        "SERVICE_GROUP": "home-warden-test-group",
        "CERTBOT_TIMEOUT_SEC": "60",
    }
    env.pop("CERT_RENEWER_RELINK_CONF", None)
    if relink is not None:
        env["CERT_RENEWER_RELINK_CONF"] = relink
    return subprocess.run(
        [str(scripts / "cert-renewer"), "--dry-run"],
        capture_output=True,
        env=env,
        text=True,
        timeout=90,
    )
