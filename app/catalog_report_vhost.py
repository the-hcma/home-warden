"""Which rendered vhost may receive the home-wardenette report hop token."""

from __future__ import annotations

from app.home_warden_config import BACKEND_LOOPBACK_HOST, BACKEND_LOOPBACK_PORT, WEB_UI_SERVICE_NAME

# Host snippet that sets X-Warden-Proxy-Token. A wildcard that matches nothing is accepted by nginx -t, so a host
# without the snippet still loads; the backend then refuses reports because the header stays empty.
WARDENETTE_PROXY_TOKEN_INCLUDE = "/etc/home-warden/wardenette-proxy-token*.conf"

_REGEX_META = frozenset(".^$*+?()[]{}|\\")


def forwards_report_token(service: dict) -> bool:
    """True only for the generated report backend, on loopback port 8090, when it asks for a client certificate."""
    if service.get("report_vhost") is not True:
        return False
    if service.get("name") != WEB_UI_SERVICE_NAME or service.get("forward_client_cert") is not True:
        return False
    client_cert = service.get("client_cert")
    if not isinstance(client_cert, dict) or client_cert.get("mode") not in ("optional", "required"):
        return False
    upstream = service.get("upstream")
    return (
        isinstance(upstream, dict)
        and upstream.get("host") in (BACKEND_LOOPBACK_HOST, "::1")
        and upstream.get("port") == BACKEND_LOOPBACK_PORT
    )


def report_sni_pattern(server_name: str) -> str:
    """Anchored pattern for this vhost's server_name. DNS names are matched without regard to case."""
    escaped = "".join(f"\\{char}" if char in _REGEX_META else char for char in server_name)
    return f"^{escaped}$"
