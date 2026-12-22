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
WEB_UI_SERVICE_NAME = "home-warden"


@dataclass(frozen=True)
class HomeWardenConfig:
    # The only accounts that may use the web UI, and only after they have cleared PAM. Empty (the default, and what an
    # unreadable or malformed value becomes) means nobody: the UI fails closed until an operator names who may use it.
    admin_users: tuple[str, ...] = ()
    fqdn: str = ""
    # Optional client-certificate files for the generated web-UI vhost. Both must be set before that vhost asks
    # for a certificate; otherwise a reporter cannot verify and the UI stays reachable without one.
    wardenette_client_ca: str = ""
    wardenette_client_crl: str = ""


def build_web_ui_catalog_service(config: HomeWardenConfig) -> dict | None:
    fqdn = config.fqdn.strip()
    if not fqdn:
        return None
    service: dict = {
        "forward_client_ip": True,
        "forward_host_header": True,
        "kind": "proxy",
        "name": WEB_UI_SERVICE_NAME,
        # Only this generated entry may receive the report hop token. A catalog file cannot set the marker.
        "report_vhost": True,
        "server_name": fqdn,
        "upstream": {
            "host": BACKEND_LOOPBACK_HOST,
            "path": "/",
            "port": BACKEND_LOOPBACK_PORT,
            "scheme": "http",
        },
    }
    ca = config.wardenette_client_ca.strip()
    crl = config.wardenette_client_crl.strip()
    if ca and crl:
        # optional: the UI stays reachable without a certificate, and a reporter that presents one can verify.
        # Certificate headers and the report hop token are forwarded only with this client-CA policy, because
        # $ssl_client_verify describes the TLS connection and another vhost may be the one that asked for a cert.
        service["client_cert"] = {"ca_bundle": ca, "crl": crl, "mode": "optional"}
        service["forward_client_cert"] = True
    return service


def catalog_with_web_ui_service(catalog: dict, config: HomeWardenConfig) -> dict:
    services = list(catalog.get("services") or [])
    web_ui_service = build_web_ui_catalog_service(config)
    if web_ui_service is None:
        return catalog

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
    return HomeWardenConfig(
        admin_users=_admin_users(data.get("admin_users")),
        fqdn=fqdn.strip(),
        wardenette_client_ca=_config_path(data.get("wardenette_client_ca")),
        wardenette_client_crl=_config_path(data.get("wardenette_client_crl")),
    )


def _admin_users(value: object) -> tuple[str, ...]:
    """The configured `admin_users`: a list of non-empty account names. Anything else (a string, a number, a list with
    an empty or non-string entry) is a mistake that must not widen access, so it yields no users."""
    if not isinstance(value, list) or not value:
        return ()
    names: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or item != item.strip():
            return ()
        names.append(item)
    return tuple(dict.fromkeys(names))


def _config_path(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()
