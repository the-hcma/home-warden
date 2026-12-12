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
    result = _run(tmp_path, env={"CERTBOT_KEY_TYPE": "rsa"})
    assert result.returncode == 0, result.stderr
    args = _certbot_args(tmp_path)
    assert "--key-type rsa --rsa-key-size 3072" in args
    assert "--elliptic-curve" not in args


def test_rsa_size_can_be_raised(tmp_path: Path) -> None:
    result = _run(tmp_path, env={"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "4096"})
    assert result.returncode == 0, result.stderr
    assert "--rsa-key-size 4096" in _certbot_args(tmp_path)


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"CERTBOT_ELLIPTIC_CURVE": "secp256r1"}, "CERTBOT_ELLIPTIC_CURVE must be secp384r1"),
        ({"CERTBOT_KEY_TYPE": "ed25519"}, "CERTBOT_KEY_TYPE must be ecdsa or rsa"),
        ({"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "2048"}, "CERTBOT_RSA_KEY_SIZE must be 3072 or 4096"),
        ({"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "8192"}, "CERTBOT_RSA_KEY_SIZE must be 3072 or 4096"),
        ({"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "3584"}, "CERTBOT_RSA_KEY_SIZE must be 3072 or 4096"),
        ({"CERTBOT_KEY_TYPE": "rsa", "CERTBOT_RSA_KEY_SIZE": "abc"}, "CERTBOT_RSA_KEY_SIZE must be 3072 or 4096"),
    ],
    ids=["p256", "ed25519", "rsa-2048", "rsa-8192", "rsa-3584", "rsa-garbage"],
)
def test_a_disallowed_key_setting_is_a_usage_error_and_certbot_never_runs(
    tmp_path: Path, env: dict[str, str], message: str
) -> None:
    result = _run(tmp_path, env=env)
    assert result.returncode == 2
    assert message in result.stderr
    assert not (tmp_path / "args").exists()


def _existing_lineage(tmp_path: Path, domain: str) -> None:
    certs = tmp_path / "conf" / "certs"
    (certs / "live" / domain).mkdir(parents=True)
    (certs / "live" / domain / "fullchain.pem").write_text("cert")
    (certs / "renewal").mkdir(exist_ok=True)
    (certs / "renewal" / f"{domain}.conf").write_text("# certbot renewal profile\n")


def test_force_renewal_re_issues_an_existing_lineage_with_the_configured_key(tmp_path: Path) -> None:
    _existing_lineage(tmp_path, "app.example.com")
    result = _run(tmp_path, args=("--dry-run", "--force-renewal"))
    assert result.returncode == 0, result.stderr
    args = _certbot_args(tmp_path)
    assert args.startswith("renew ") and "--force-renewal" in args
    assert "--key-type ecdsa --elliptic-curve secp384r1" in args


def test_a_plain_renewal_does_not_force_anything(tmp_path: Path) -> None:
    _existing_lineage(tmp_path, "app.example.com")
    assert _run(tmp_path).returncode == 0
    assert "--force-renewal" not in _certbot_args(tmp_path)


def test_only_limits_the_run_to_one_listed_domain(tmp_path: Path) -> None:
    (tmp_path / "certbot-domains").write_text("app.example.com\nother.example.com\n")
    result = _run(tmp_path, args=("--dry-run", "--only", "other.example.com"), keep_domains=True)
    assert result.returncode == 0, result.stderr
    calls = _certbot_args(tmp_path).splitlines()
    assert len(calls) == 1, calls  # the stub appends, so a second domain would be a second line
    assert "other.example.com" in calls[0] and "app.example.com" not in calls[0]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--only",), "--only needs a domain"),
        (("--only", "--dry-run"), "--only needs a domain"),
        (("--dry-run", "--only", "unlisted.example.com"), "--only unlisted.example.com: not listed in"),
    ],
    ids=["no-value", "flag-as-value", "unlisted"],
)
def test_only_needs_a_listed_domain_and_certbot_never_runs_otherwise(
    tmp_path: Path, args: tuple[str, ...], message: str
) -> None:
    result = _run(tmp_path, args=args)
    assert result.returncode == 2
    assert message in result.stderr  # refused for this reason, not an unrelated usage error
    assert not (tmp_path / "args").exists()


def _certbot_args(tmp_path: Path) -> str:
    return (tmp_path / "args").read_text()


def _run(
    tmp_path: Path,
    *,
    args: tuple[str, ...] = ("--dry-run",),
    keep_domains: bool = False,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    certbot = tmp_path / "certbot"
    certbot.write_text('#!/usr/bin/env bash\necho "$@" >>"$(dirname "$0")/args"\n')
    certbot.chmod(0o755)
    domains = tmp_path / "certbot-domains"
    if not keep_domains:
        domains.write_text("app.example.com\n")
    credentials = tmp_path / "cloudflare.ini"
    credentials.write_text("dns_cloudflare_api_token=placeholder\n")
    run_env = {
        **os.environ,
        "CERTBOT": str(certbot),
        "CERTBOT_DOMAINS_FILE": str(domains),
        "CLOUDFLARE_CREDENTIALS": str(credentials),
        "CONF_DIR": str(tmp_path / "conf"),
        "CERTBOT_CONFIG_DIR": str(tmp_path / "conf" / "certs"),
        "HOME_WARDEN_RELOAD": "0",
        "HOME_WARDEN_SKIP_HOST_GUARD": "1",
        "SCRATCH_DIR": str(tmp_path / "scratch"),
        "SERVICE_GROUP": "",
    }
    for name in ("CERTBOT_ELLIPTIC_CURVE", "CERTBOT_KEY_TYPE", "CERTBOT_RSA_KEY_SIZE"):
        run_env.pop(name, None)
    run_env.update(env or {})
    return subprocess.run([str(CERT_RENEWER), *args], capture_output=True, env=run_env, text=True, timeout=90)
