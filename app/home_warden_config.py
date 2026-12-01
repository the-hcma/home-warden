"""XDG config loader for home-warden's operator-managed settings (#68)."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

BACKEND_LOOPBACK_HOST = "127.0.0.1"
BACKEND_LOOPBACK_PORT = 8090
CONFIG_FILENAME = "config.toml"
CONFIG_SUBDIR = "home-warden"
LEGACY_WEB_UI_SERVICE_NAME = "home-warden-web-ui"
WEB_UI_SERVICE_NAME = "home-warden"


@dataclass(frozen=True)
class HomeWardenConfig:
    fqdn: str = ""


def build_web_ui_catalog_service(config: HomeWardenConfig) -> dict | None:
    fqdn = config.fqdn.strip()
    if not fqdn:
        return None
    return {
        "forward_client_ip": True,
        "forward_host_header": True,
        "kind": "proxy",
        "name": WEB_UI_SERVICE_NAME,
        "server_name": fqdn,
        "upstream": {
            "host": BACKEND_LOOPBACK_HOST,
            "path": "/",
            "port": BACKEND_LOOPBACK_PORT,
            "scheme": "http",
        },
    }


def catalog_with_web_ui_service(catalog: dict, config: HomeWardenConfig) -> dict:
    web_ui_service = build_web_ui_catalog_service(config)
    if web_ui_service is None:
        return catalog

    services = list(catalog.get("services") or [])
    for service in services:
        if service.get("name") == web_ui_service["name"]:
            raise ValueError(f"catalog already defines reserved service name {web_ui_service['name']!r}")
        if service.get("server_name") == web_ui_service["server_name"]:
            raise ValueError(
                f"catalog already defines server_name {web_ui_service['server_name']!r} reserved for the web UI"
            )

    merged_catalog = dict(catalog)
    merged_catalog["services"] = [*services, web_ui_service]
    return merged_catalog


def config_path(path: Path | None = None) -> Path:
    if path is not None:
        return path
    xdg_config_home = os.environ.get("XDG_CONFIG_HOME")
    base_dir = Path(xdg_config_home) if xdg_config_home else Path.home() / ".config"
    return base_dir / CONFIG_SUBDIR / CONFIG_FILENAME


def load_config(path: Path | None = None) -> HomeWardenConfig:
    resolved_path = config_path(path)
    if not resolved_path.is_file():
        return HomeWardenConfig()
    try:
        with resolved_path.open("rb") as config_file:
            data = tomllib.load(config_file)
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return HomeWardenConfig()
    if not isinstance(data, dict):
        return HomeWardenConfig()
    fqdn = data.get("fqdn", "")
    if not isinstance(fqdn, str):
        return HomeWardenConfig()
    return HomeWardenConfig(fqdn=fqdn.strip())
