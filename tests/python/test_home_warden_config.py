"""Tests for app.home_warden_config."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.home_warden_config import (
    BACKEND_LOOPBACK_HOST,
    BACKEND_LOOPBACK_PORT,
    HomeWardenConfig,
    build_web_ui_catalog_service,
    catalog_with_web_ui_service,
    config_path,
    load_config,
)


def test_build_web_ui_catalog_service_returns_none_when_fqdn_unset() -> None:
    assert build_web_ui_catalog_service(HomeWardenConfig()) is None


def test_build_web_ui_catalog_service_returns_proxy_entry_when_fqdn_set() -> None:
    service = build_web_ui_catalog_service(HomeWardenConfig(fqdn="warden.example.com"))
    assert service == {
        "forward_client_ip": True,
        "forward_host_header": True,
        "kind": "proxy",
        "name": "home-warden",
        "report_vhost": True,
        "server_name": "warden.example.com",
        "upstream": {
            "host": BACKEND_LOOPBACK_HOST,
            "path": "/",
            "port": BACKEND_LOOPBACK_PORT,
            "scheme": "http",
        },
    }


def test_web_ui_vhost_requests_a_client_certificate_only_when_both_files_are_set() -> None:
    bare = build_web_ui_catalog_service(HomeWardenConfig(fqdn="warden.example.com"))
    assert bare is not None and "client_cert" not in bare and "forward_client_cert" not in bare
    half = build_web_ui_catalog_service(
        HomeWardenConfig(fqdn="warden.example.com", wardenette_client_ca="/etc/home-warden/client-ca.crt")
    )
    assert half is not None and "client_cert" not in half and "forward_client_cert" not in half
    both = build_web_ui_catalog_service(
        HomeWardenConfig(
            fqdn="warden.example.com",
            wardenette_client_ca="/etc/home-warden/client-ca.crt",
            wardenette_client_crl="/etc/home-warden/client-ca.crl",
        )
    )
    assert both is not None
    assert both["forward_client_cert"] is True
    assert both["client_cert"] == {
        "ca_bundle": "/etc/home-warden/client-ca.crt",
        "crl": "/etc/home-warden/client-ca.crl",
        "mode": "optional",
    }


def test_catalog_with_web_ui_service_appends_the_self_catalog_entry() -> None:
    catalog = {"services": [{"kind": "static", "name": "downloads", "server_name": "downloads.example.com"}]}

    merged = catalog_with_web_ui_service(catalog, HomeWardenConfig(fqdn="warden.example.com"))

    assert [service["name"] for service in merged["services"]] == ["downloads", "home-warden"]
    assert [service["name"] for service in catalog["services"]] == ["downloads"]


def test_catalog_with_web_ui_service_keeps_streams() -> None:
    stream = {"name": "mqtt", "listen_port": 8883, "upstream": {"host": "10.0.0.5", "port": 8883}}

    merged = catalog_with_web_ui_service(
        {"services": [], "streams": [stream]}, HomeWardenConfig(fqdn="warden.example.com")
    )

    assert [service["name"] for service in merged["services"]] == ["home-warden"]
    assert merged["streams"] == [stream]


def test_catalog_with_web_ui_service_rejects_reserved_name_collisions() -> None:
    catalog = {"services": [{"kind": "proxy", "name": "home-warden", "server_name": "app.example.com"}]}

    with pytest.raises(ValueError, match="reserved service name"):
        catalog_with_web_ui_service(catalog, HomeWardenConfig(fqdn="warden.example.com"))


def test_catalog_with_web_ui_service_rejects_reserved_server_name_collisions() -> None:
    catalog = {"services": [{"kind": "proxy", "name": "app", "server_name": "warden.example.com"}]}

    with pytest.raises(ValueError, match="reserved for the web UI"):
        catalog_with_web_ui_service(catalog, HomeWardenConfig(fqdn="warden.example.com"))


def test_config_path_defaults_to_xdg_location(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", "/cfg")
    assert config_path() == Path("/cfg/home-warden/config.toml")


def test_load_config_missing_file_disables_web_ui(tmp_path: Path) -> None:
    assert load_config(tmp_path / "missing.toml") == HomeWardenConfig()


def test_load_config_malformed_toml_disables_web_ui(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text("fqdn = [not valid")
    assert load_config(config_file) == HomeWardenConfig()


def test_load_config_reads_valid_fqdn(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text('fqdn = "warden.example.com"\n')
    assert load_config(config_file) == HomeWardenConfig(fqdn="warden.example.com")


def test_load_config_reads_wardenette_client_certificate_paths(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        'fqdn = "warden.example.com"\n'
        'wardenette_client_ca = "/etc/home-warden/client-ca.crt"\n'
        'wardenette_client_crl = "/etc/home-warden/client-ca.crl"\n'
    )
    loaded = load_config(config_file)
    assert loaded.wardenette_client_ca == "/etc/home-warden/client-ca.crt"
    assert loaded.wardenette_client_crl == "/etc/home-warden/client-ca.crl"


def test_load_config_treats_empty_fqdn_as_disabled(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text('fqdn = "   "\n')
    assert load_config(config_file) == HomeWardenConfig()


@pytest.mark.parametrize(
    ("toml", "expected"),
    [
        ('admin_users = ["operator"]\n', ("operator",)),
        ('admin_users = ["operator", "second", "operator"]\n', ("operator", "second")),
        ("", ()),
        ("admin_users = []\n", ()),
        ('admin_users = "operator"\n', ()),
        ("admin_users = [1]\n", ()),
        ('admin_users = ["operator", ""]\n', ()),
        ('admin_users = ["operator", " second"]\n', ()),
        ('admin_users = ["operator", 5]\n', ()),
    ],
)
def test_admin_users_is_a_list_of_account_names_and_anything_else_means_nobody(
    tmp_path: Path, toml: str, expected: tuple[str, ...]
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(toml)
    assert load_config(path).admin_users == expected


def test_admin_users_is_empty_when_the_configuration_is_missing_or_unreadable(tmp_path: Path) -> None:
    assert load_config(tmp_path / "missing.toml").admin_users == ()
    broken = tmp_path / "broken.toml"
    broken.write_text('admin_users = ["operator"\n')
    assert load_config(broken).admin_users == ()
