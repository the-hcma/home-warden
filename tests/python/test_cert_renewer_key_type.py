"""scripts/cert-renewer always tells certbot which key to make, so certbot's own default (P-256) never decides (#324).

Runs the real script against a stub certbot that records its arguments, in --dry-run so it never touches cert
permissions or reloads nginx.
"""

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CERT_RENEWER = REPO / "scripts" / "cert-renewer"


def test_a_new_certificate_is_asked_for_as_ecdsa_p384_by_default(tmp_path: Path) -> None:
    result = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    args = _certbot_args(tmp_path)
    assert args.startswith("certonly ")
    assert "--key-type ecdsa --elliptic-curve secp384r1" in args
    assert "key=--key-type ecdsa --elliptic-curve secp384r1" in result.stdout


def test_a_renewal_passes_the_key_type_too(tmp_path: Path) -> None:
    lineage = tmp_path / "conf" / "certs"
    (lineage / "live" / "app.example.com").mkdir(parents=True)
    (lineage / "live" / "app.example.com" / "fullchain.pem").write_text("cert")
    (lineage / "renewal").mkdir()
    (lineage / "renewal" / "app.example.com.conf").write_text("# certbot renewal profile\n")

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    args = _certbot_args(tmp_path)
    assert args.startswith("renew ")
    assert "--key-type ecdsa --elliptic-curve secp384r1" in args


def test_rsa_is_asked_for_at_3072_bits_by_default(tmp_path: Path) -> None:
    result = _run(tmp_path, CERTBOT_KEY_TYPE="rsa")
    assert result.returncode == 0, result.stderr
    args = _certbot_args(tmp_path)
    assert "--key-type rsa --rsa-key-size 3072" in args
    assert "--elliptic-curve" not in args


def test_rsa_size_can_be_raised(tmp_path: Path) -> None:
    result = _run(tmp_path, CERTBOT_KEY_TYPE="rsa", CERTBOT_RSA_KEY_SIZE="4096")
    assert result.returncode == 0, result.stderr
    assert "--rsa-key-size 4096" in _certbot_args(tmp_path)


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"CERTBOT_ELLIPTIC_CURVE": "secp256r1"}, "CERTBOT_ELLIPTIC_CURVE must be secp384r1"),
        ({"CERTBOT_KEY_TYPE": "ed25519"}, "CERTBOT_KEY_TYPE must be ecdsa or rsa"),
        ({"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "2048"}, "CERTBOT_RSA_KEY_SIZE must be 3072 to 4096"),
        ({"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "8192"}, "CERTBOT_RSA_KEY_SIZE must be 3072 to 4096"),
        ({"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "abc"}, "CERTBOT_RSA_KEY_SIZE must be 3072 to 4096"),
    ],
    ids=["p256", "ed25519", "rsa-2048", "rsa-8192", "rsa-garbage"],
)
def test_a_disallowed_key_setting_is_a_usage_error_and_certbot_never_runs(
    tmp_path: Path, env: dict[str, str], message: str
) -> None:
    result = _run(tmp_path, **env)
    assert result.returncode == 2
    assert message in result.stderr
    assert not (tmp_path / "args").exists()


def _certbot_args(tmp_path: Path) -> str:
    return (tmp_path / "args").read_text()


def _run(tmp_path: Path, **extra_env: str) -> subprocess.CompletedProcess[str]:
    certbot = tmp_path / "certbot"
    certbot.write_text('#!/usr/bin/env bash\necho "$@" >"$(dirname "$0")/args"\n')
    certbot.chmod(0o755)
    domains = tmp_path / "certbot-domains"
    domains.write_text("app.example.com\n")
    credentials = tmp_path / "cloudflare.ini"
    credentials.write_text("dns_cloudflare_api_token=placeholder\n")
    env = {
        **os.environ,
        "CERTBOT": str(certbot),
        "CERTBOT_DOMAINS_FILE": str(domains),
        "CLOUDFLARE_CREDENTIALS": str(credentials),
        "CONF_DIR": str(tmp_path / "conf"),
        "HOME_WARDEN_RELOAD": "0",
        "HOME_WARDEN_SKIP_HOST_GUARD": "1",
        "SCRATCH_DIR": str(tmp_path / "scratch"),
        "SERVICE_GROUP": "",
    }
    for name in ("CERTBOT_ELLIPTIC_CURVE", "CERTBOT_KEY_TYPE", "CERTBOT_RSA_KEY_SIZE"):
        env.pop(name, None)
    env.update(extra_env)
    return subprocess.run([str(CERT_RENEWER), "--dry-run"], capture_output=True, env=env, text=True, timeout=90)
