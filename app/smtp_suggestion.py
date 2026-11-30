"""Suggest an SMTP relay when none is configured: look for `smtp.<domain>` (#292).

The domain comes from the configured `fqdn` (`warden.example.com` -> `example.com`; a longer name also tries each
parent, down to two labels). For each candidate the host must resolve and accept a connection on 25, 587 or 465
and greet with `220`. The probe only connects and reads that greeting: it never authenticates and never sends mail,
and it never saves anything -- the operator still has to send a successful test email before Save.

Every lookup and connect has an explicit timeout and nothing is retried (.agents/rules/remote-timeouts-retries.md).
"""

from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass

from app.catalog_checks import _host_resolves

MAX_CANDIDATE_DOMAINS = 3
PROBE_PORTS = (25, 587, 465)
PROBE_TIMEOUT_SECONDS = 3.0
SMTP_IMPLICIT_TLS_PORT = 465

_HOSTNAME_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class SmtpSuggestion:
    banner: str
    from_address: str
    host: str
    mail_domain: str
    port: int


@dataclass(frozen=True)
class SmtpSuggestionResult:
    reason: str
    suggestion: SmtpSuggestion | None
    tried: tuple[str, ...]


def candidate_domains(fqdn: str) -> list[str]:
    """Domains to look for `smtp.<domain>` under, nearest parent first; empty when `fqdn` gives none."""
    name = fqdn.strip().lower().rstrip(".")
    labels = name.split(".")
    if len(labels) < 2 or not all(_HOSTNAME_LABEL.match(label) for label in labels):
        return []
    if len(labels) == 2:
        return [name]
    parents = [".".join(labels[start:]) for start in range(1, len(labels) - 1)]
    return parents[:MAX_CANDIDATE_DOMAINS]


def suggest_smtp_config(fqdn: str, *, timeout: float = PROBE_TIMEOUT_SECONDS) -> SmtpSuggestionResult:
    domains = candidate_domains(fqdn)
    if not domains:
        return SmtpSuggestionResult(
            reason="No fqdn is set in config.toml, so there is no domain to look for smtp.<domain> under.",
            suggestion=None,
            tried=(),
        )

    tried: list[str] = []
    for domain in domains:
        host = f"smtp.{domain}"
        tried.append(host)
        if _host_resolves(host, timeout) is False:
            continue
        for port in PROBE_PORTS:
            banner = _probe_port(host, port, timeout)
            if banner is not None:
                return SmtpSuggestionResult(
                    reason=f"{host} answered on port {port}: {banner}",
                    suggestion=SmtpSuggestion(
                        banner=banner,
                        from_address=f"home-warden@{domain}",
                        host=host,
                        mail_domain=domain,
                        port=port,
                    ),
                    tried=tuple(tried),
                )
    return SmtpSuggestionResult(
        reason=f"No SMTP server answered at {', '.join(tried)}.",
        suggestion=None,
        tried=tuple(tried),
    )


def _probe_port(host: str, port: int, timeout: float) -> str | None:
    """The server's `220` greeting line, or None when it does not connect or greet within `timeout`."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            if port == SMTP_IMPLICIT_TLS_PORT:
                # A read-only probe of "is a mail server here": an internal relay's certificate is often
                # private, and nothing is sent that a wrong peer could misuse.
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    greeting = tls.recv(512)
            else:
                greeting = raw.recv(512)
    except OSError:
        return None
    line = greeting.decode("utf-8", errors="replace").splitlines()[0].strip() if greeting else ""
    return line if line.startswith("220") else None
