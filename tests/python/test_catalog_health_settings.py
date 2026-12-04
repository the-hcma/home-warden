"""Tests for app.catalog_health_settings, in particular the host-guard
bridge -- every consumer test patches `enforce_host_guard` at its call
site, so this module is the only place that actually exercises the real
subprocess/shell bridge to scripts/lib/host-guard.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from app.catalog_health_settings import (
    certbot_domains_path,
    certs_live_dir,
    cloudflare_credentials_path,
    enforce_host_guard,
    raw_path_override_problems,
)


def test_enforce_host_guard_skip_env_short_circuits(monkeypatch) -> None:
    monkeypatch.setenv("HOME_WARDEN_SKIP_HOST_GUARD", "1")
    assert enforce_host_guard("test") is True


def test_enforce_host_guard_fail_closed_with_no_pin(monkeypatch, tmp_path: Path) -> None:
    # No pin files under $HOME/.config -- host-guard must fail closed
    # (refuse), matching scripts/lib/host-guard's documented behavior.
    monkeypatch.delenv("HOME_WARDEN_SKIP_HOST_GUARD", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".config").mkdir()
    assert enforce_host_guard("test") is False


def test_enforce_host_guard_succeeds_with_matching_pin(monkeypatch, tmp_path: Path) -> None:
    # A pin file naming *this* host must let the real bridge succeed --
    # otherwise both fail-closed tests could pass even if
    # hw_host_guard_enforce/hw_matches_pinned_host silently always
    # returned false (the "success" path would never actually be
    # exercised). Queries the real short hostname the same way
    # scripts/lib/host-guard itself does, rather than hardcoding it.
    monkeypatch.delenv("HOME_WARDEN_SKIP_HOST_GUARD", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    config_dir = tmp_path / ".config"
    config_dir.mkdir()
    current_host = subprocess.run(
        ["hostname", "-s"], capture_output=True, text=True, timeout=5, check=True
    ).stdout.strip()
    (config_dir / "home-warden-host").write_text(current_host + "\n")
    assert enforce_host_guard("test") is True


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"CERTS_LIVE_DIR": "/live", "CERTBOT_CONFIG_DIR": "/cb", "CONF_DIR": "/conf"}, "/live"),
        ({"CERTBOT_CONFIG_DIR": "/cb", "CONF_DIR": "/conf"}, "/cb/live"),
        ({"CONF_DIR": "/conf"}, "/conf/certs/live"),
        ({"CERTS_LIVE_DIR": "", "CERTBOT_CONFIG_DIR": "", "CONF_DIR": "/conf"}, "/conf/certs/live"),
    ],
    ids=["explicit", "certbot-config-dir", "conf-dir", "empty-values-are-unset"],
)
def test_certs_live_dir_follows_the_directory_certbot_writes_to(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], expected: str
) -> None:
    for name in ("CERTS_LIVE_DIR", "CERTBOT_CONFIG_DIR", "CONF_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    assert certs_live_dir() == Path(expected)


def test_an_empty_cloudflare_credentials_setting_means_the_default_file_not_the_current_directory(monkeypatch) -> None:
    monkeypatch.setenv("CLOUDFLARE_CREDENTIALS", "")
    default = cloudflare_credentials_path()
    assert default.name == "cloudflare.ini" and default != Path(".")
    monkeypatch.delenv("CLOUDFLARE_CREDENTIALS")
    assert cloudflare_credentials_path() == default


def test_a_set_cloudflare_credentials_setting_is_used_as_given(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CLOUDFLARE_CREDENTIALS", str(tmp_path / "elsewhere.ini"))
    assert cloudflare_credentials_path() == tmp_path / "elsewhere.ini"


def test_an_empty_certbot_domains_file_setting_means_the_default_file_not_the_current_directory(monkeypatch) -> None:
    monkeypatch.setenv("CERTBOT_DOMAINS_FILE", "")
    default = certbot_domains_path()
    assert default.name == "certbot-domains" and default != Path(".")
    monkeypatch.delenv("CERTBOT_DOMAINS_FILE")
    assert certbot_domains_path() == default


def test_a_path_override_ending_in_a_slash_is_reported_because_the_renewer_reads_it_as_a_directory(monkeypatch) -> None:
    monkeypatch.setenv("CLOUDFLARE_CREDENTIALS", "/etc/x/cloudflare.ini/")
    monkeypatch.setenv("CERTBOT_DOMAINS_FILE", "/etc/x/certbot-domains/")
    problems = raw_path_override_problems()
    assert set(problems) == {"cloudflare-credentials", "certbot-domains"}
    assert "CLOUDFLARE_CREDENTIALS ends in '/'" in problems["cloudflare-credentials"]
    assert "CERTBOT_DOMAINS_FILE ends in '/'" in problems["certbot-domains"]


def test_unset_empty_and_ordinary_path_overrides_are_not_problems(monkeypatch) -> None:
    monkeypatch.delenv("CLOUDFLARE_CREDENTIALS", raising=False)
    monkeypatch.setenv("CERTBOT_DOMAINS_FILE", "")
    assert raw_path_override_problems() == {}
    monkeypatch.setenv("CLOUDFLARE_CREDENTIALS", "/etc/x/cloudflare.ini")
    monkeypatch.setenv("CERTBOT_DOMAINS_FILE", "/etc/x/certbot-domains")
    assert raw_path_override_problems() == {}
