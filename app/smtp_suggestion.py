"""Suggest an SMTP relay when none is configured: look for `smtp.<domain>` (#292, #298).

The domain comes from the configured `fqdn` (`warden.example.com` -> `example.com`; a longer name also tries each
parent, down to the registrable domain from the Public Suffix List, at most MAX_CANDIDATE_DOMAINS of them: the nearest
ones, then the last parent). For each candidate the host must resolve (one bounded lookup, whose addresses are then
connected to directly) and accept a connection on 25, 587 or 465 and greet with `220`. The probe only connects and
reads that greeting: it never authenticates and never sends mail, and it never saves anything -- the operator still
has to send a successful test email before Save.

Every lookup and connect has an explicit timeout and nothing is retried (.agents/rules/remote-timeouts-retries.md).
The Public Suffix List comes from tldextract's bundled snapshot only (`suffix_list_urls=()`): never fetched at runtime.
"""

from __future__ import annotations

import re
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass

import tldextract

MAX_ADDRESSES_PER_HOST = 2


MAX_CANDIDATE_DOMAINS = 3


MAX_REPLY_BYTES = 4096


# RFC 5321 section 4.5.3.1.5 limits each reply line to 512 bytes, CRLF included; a multi-line greeting is bounded
# by this total instead, so a server that sends a long, valid `220-` banner is not cut short.
MAX_REPLY_LINE_BYTES = 512


MIN_STEP_SECONDS = 0.05


PROBE_PORTS = (25, 587, 465)


PROBE_TIMEOUT_SECONDS = 3.0


SMTP_IMPLICIT_TLS_PORT = 465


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


# The whole search, however many candidates, addresses and ports: the settings page waits on it.
TOTAL_TIMEOUT_SECONDS = 10.0


def candidate_domains(fqdn: str) -> list[str]:
    """Domains to look for `smtp.<domain>` under, nearest parent first; empty when `fqdn` gives none."""
    name = fqdn.strip().lower().rstrip(".")
    labels = name.split(".")
    if len(labels) < 2 or not all(_HOSTNAME_LABEL.match(label) for label in labels):
        return []
    if len(labels) == 2:
        return [] if _is_public_suffix(labels) else [name]
    if len(labels) == 3 and _is_public_suffix(labels[1:]):
        return [name]  # example.co.uk is itself the registrable domain
    parents = [".".join(labels[start:]) for start in range(1, len(labels) - 1) if not _is_public_suffix(labels[start:])]
    if len(parents) > MAX_CANDIDATE_DOMAINS:
        # Keep the nearest parents and the last one (usually the registrable domain).
        parents = [*parents[: MAX_CANDIDATE_DOMAINS - 1], parents[-1]]
    return parents


def suggest_smtp_config(
    fqdn: str, *, timeout: float = PROBE_TIMEOUT_SECONDS, total_timeout: float = TOTAL_TIMEOUT_SECONDS
) -> SmtpSuggestionResult:
    """`timeout` bounds each lookup and each connect-and-greet; `total_timeout` bounds the whole search (it can
    be overshot by at most one `timeout`, the step in flight when it runs out)."""
    deadline = time.monotonic() + total_timeout
    domains = candidate_domains(fqdn)
    if not domains:
        reason = (
            f"The fqdn {fqdn.strip()!r} in config.toml has no domain to look for smtp.<domain> under."
            if fqdn.strip()
            else "No fqdn is set in config.toml, so there is no domain to look for smtp.<domain> under."
        )
        return SmtpSuggestionResult(
            reason=reason,
            suggestion=None,
            tried=(),
        )

    tried: list[str] = []
    for domain in domains:
        host = f"smtp.{domain}"
        if _remaining(deadline) <= 0:
            break
        tried.append(host)
        addresses = _resolve_addresses(host, _step(timeout, deadline))
        for port in PROBE_PORTS:
            if _remaining(deadline) <= 0:
                break
            banner = _probe_port(host, addresses, port, _step(timeout, deadline), deadline)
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
    out_of_time = " (stopped early: the search ran out of time)" if _remaining(deadline) <= 0 else ""
    return SmtpSuggestionResult(
        reason=f"No SMTP server answered at {', '.join(tried) or 'any candidate'}{out_of_time}.",
        suggestion=None,
        tried=tuple(tried),
    )


_CONTINUATION_REPLY_LINE = re.compile(rb"^220-[^\r\n]*\Z")


# Offline snapshot only: never fetch the Public Suffix List (remote-timeouts-retries). Bundled with tldextract.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


_FINAL_REPLY_LINE = re.compile(rb"^220(?: [^\r\n]*)?\Z")


_HOSTNAME_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _greeting_banner(reply: bytes) -> str | None:
    """The first line of a complete SMTP greeting (RFC 5321 section 4.2), or None. Every line but the last is
    `220-<text>`; the last is `220` alone or `220 <text>`; every line ends with CRLF. Anything else (a stray prefix,
    a bare LF, an unterminated line, another protocol's reply) is not an SMTP server."""
    if not reply.endswith(b"\r\n"):
        return None
    lines = reply[: -len(b"\r\n")].split(b"\r\n")
    if any(len(line) + len(b"\r\n") > MAX_REPLY_LINE_BYTES for line in lines):
        return None
    if any(not _CONTINUATION_REPLY_LINE.match(line) for line in lines[:-1]):
        return None
    if not _FINAL_REPLY_LINE.match(lines[-1]):
        return None
    return lines[0].decode("utf-8", errors="replace").rstrip()


def _has_final_line(data: bytes) -> bool:
    # Only a CRLF-terminated line counts (RFC 5321 section 4.2): a partial one may still turn into something else.
    return any(_FINAL_REPLY_LINE.match(line) for line in data.split(b"\r\n")[:-1])


def _is_public_suffix(labels: list[str]) -> bool:
    """True when `labels` join to a Public Suffix List entry (or have no suffix at all, e.g. localhost)."""
    return not _EXTRACTOR(".".join(labels)).top_domain_under_public_suffix


def _probe_address(host: str, address: str, port: int, timeout: float) -> str | None:
    """One address: connect, (TLS handshake,) and read the greeting, all within `timeout` in total."""
    end = time.monotonic() + timeout
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            raw.settimeout(max(end - time.monotonic(), MIN_STEP_SECONDS))
            if port == SMTP_IMPLICIT_TLS_PORT:
                # A read-only probe of "is a mail server here": an internal relay's certificate is often
                # private, and nothing is sent that a wrong peer could misuse.
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    reply = _read_reply(tls, end)
            else:
                reply = _read_reply(raw, end)
    except OSError:
        return None
    return _greeting_banner(reply)


def _probe_port(host: str, addresses: list[str], port: int, timeout: float, deadline: float) -> str | None:
    """The first server `220` greeting line across `addresses` (connected to by address, each connect-and-greet
    bounded by `timeout`), or None when none connects and greets in time or the search deadline passes."""
    for address in addresses:
        if _remaining(deadline) <= 0:
            return None
        banner = _probe_address(host, address, port, _step(timeout, deadline))
        if banner is not None:
            return banner
    return None


def _read_reply(sock: socket.socket | ssl.SSLSocket, end: float) -> bytes:
    """The server's greeting, read until its final `220 ` line arrives (a `220-` greeting spans several lines),
    at most MAX_REPLY_BYTES in all and no later than `end`. A drip-fed reply does not get more time than that."""
    data = b""
    while not _has_final_line(data) and len(data) < MAX_REPLY_BYTES:
        left = end - time.monotonic()
        if left <= 0:
            break
        sock.settimeout(left)
        chunk = sock.recv(MAX_REPLY_BYTES - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _remaining(deadline: float) -> float:
    return deadline - time.monotonic()


def _resolve_addresses(host: str, timeout: float) -> list[str]:
    """Up to MAX_ADDRESSES_PER_HOST addresses for `host` from this host's resolver, or [] when it does not
    resolve, the lookup outlasts `timeout`, or `getent` cannot run.

    Asked via `getent ahosts` (the same resolver nginx uses) because `socket.getaddrinfo` takes no timeout, and
    done once: connecting by name would repeat the lookup inside `socket.create_connection`, unbounded.
    """
    try:
        proc = subprocess.run(["getent", "ahosts", host], capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    addresses: list[str] = []
    for line in proc.stdout.splitlines():
        fields = line.split()
        if fields and fields[0] not in addresses:
            addresses.append(fields[0])
    return addresses[:MAX_ADDRESSES_PER_HOST]


def _step(timeout: float, deadline: float) -> float:
    """The bound for one step: `timeout`, cut to what is left of the search, never zero or negative (the
    deadline can pass between the check and the call, and a socket rejects a non-positive timeout)."""
    return max(min(timeout, _remaining(deadline)), MIN_STEP_SECONDS)
