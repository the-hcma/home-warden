"""Display-name From headers and provenance lines for every home-warden mail.

A relay can rewrite the envelope mailbox and still keep a display name. SMTP
senders use ``"Home Warden (<host>)" <from_address>`` unless SMTP settings store
another display name, and ``from_address`` stays the bare envelope sender.
Sendmail senders use the default display name and their own mailbox. Every
alert body ends with a line naming the service, host, and trigger.
"""

from __future__ import annotations

import socket
from email.headerregistry import Address
from email.utils import parseaddr

FROM_DISPLAY_NAME_PREFIX = "Home Warden"
PROVENANCE_PREFIX = "Sent by: Home Warden"


def bare_from_address(value: str) -> str:
    """Return the mailbox from a bare or display-name From value."""
    trimmed = value.strip()
    if trimmed == "":
        raise ValueError("Expected from address, got empty value")
    _parsed_name, parsed_address = parseaddr(trimmed)
    address = parsed_address.strip()
    if address == "" or "@" not in address:
        raise ValueError("Expected a bare from address")
    return address


def default_from_display_name(*, hostname: str | None = None) -> str:
    """Return the default inbox display name, ``Home Warden (<host>)``."""
    return f"{FROM_DISPLAY_NAME_PREFIX} ({short_hostname(hostname)})"


def default_sendmail_from_address(*, hostname: str | None = None) -> str:
    """Return the bare From mailbox used when a sendmail sender has no saved address.

    Uses the kernel hostname and does not call ``socket.getfqdn()``, which can
    block on a resolver lookup with no timeout.
    """
    raw_host = hostname if hostname is not None else socket.gethostname()
    host = raw_host.strip()
    if host == "":
        host = "localhost"
    return f"home-warden@{host}"


def format_from_header(*, display_name: str, from_address: str) -> str:
    """Return a ``From`` header with a display name and a bare mailbox."""
    address = bare_from_address(from_address)
    name = display_name.strip()
    if name == "":
        raise ValueError("Expected from display name, got empty value")
    if has_line_break(name):
        raise ValueError("Expected from display name without line breaks")
    formatted = str(
        Address(
            display_name=name,
            addr_spec=_FROM_HEADER_PLACEHOLDER_ADDRESS,
        )
    )
    suffix = f"<{_FROM_HEADER_PLACEHOLDER_ADDRESS}>"
    if not formatted.endswith(suffix):
        raise ValueError("Expected a formatted from display name")
    return f"{formatted[: -len(suffix)]}<{address}>"


def has_line_break(value: str) -> bool:
    """True when ``value`` contains a character that ``str.splitlines()`` treats as a break."""
    if value == "":
        return False
    return value.splitlines() != [value]


def is_bare_from_address(value: str) -> bool:
    """True when ``value`` is a mailbox with no display name and no angle brackets.

    ``parseaddr`` may rewrite a quoted pair, and it also drops unquoted whitespace,
    so ``alerts@example.com garbage`` would otherwise be saved and later sent as
    ``alerts@example.comgarbage``. A bare mailbox must match the parser output, or
    differ from it only by quoted-pair unescaping. Angle brackets inside a quoted
    local part stay part of the mailbox. Angle-addr forms such as
    ``<alerts@example.com>`` do not match the parser output and are rejected here.
    """
    trimmed = value.strip()
    if trimmed == "" or has_line_break(trimmed):
        return False
    if _has_unquoted_whitespace(trimmed):
        return False
    parsed_name, parsed_address = parseaddr(trimmed)
    if parsed_name != "" or parsed_address == "" or "@" not in parsed_address:
        return False
    return parsed_address == trimmed or parsed_address == _unescape_quoted_pairs(trimmed)


def provenance_footer(*, host: str, subsystem: str, trigger: str) -> str:
    """Return the line that names the service, host, and trigger."""
    host_label = host.strip()
    subsystem_label = subsystem.strip()
    trigger_label = trigger.strip()
    if host_label == "":
        raise ValueError("Expected non-empty host for provenance footer")
    if subsystem_label == "":
        raise ValueError("Expected non-empty subsystem for provenance footer")
    if trigger_label == "":
        raise ValueError("Expected non-empty trigger for provenance footer")
    return f"{PROVENANCE_PREFIX} on {host_label} · {subsystem_label} ({trigger_label})"


def resolve_from_display_name(stored: str | None, *, hostname: str | None = None) -> str:
    """Return the stored display name, or the default when unset."""
    if stored is None:
        return default_from_display_name(hostname=hostname)
    trimmed = stored.strip()
    if trimmed == "":
        return default_from_display_name(hostname=hostname)
    if has_line_break(trimmed):
        raise ValueError("Expected from display name without line breaks")
    return trimmed


def short_hostname(hostname: str | None = None) -> str:
    """Return the first label of ``hostname``, or of this machine's name."""
    raw_host = hostname if hostname is not None else socket.gethostname()
    short_host = raw_host.strip().split(".", 1)[0]
    if short_host == "":
        return "localhost"
    return short_host


def with_provenance(body: str, *, host: str, subsystem: str, trigger: str) -> str:
    """Append the provenance line unless the body already ends with it."""
    footer = provenance_footer(host=host, subsystem=subsystem, trigger=trigger)
    stripped = body.rstrip("\n")
    if stripped.endswith(footer):
        return stripped + "\n"
    if stripped == "":
        return footer + "\n"
    return stripped + "\n\n" + footer + "\n"


_FROM_HEADER_PLACEHOLDER_ADDRESS = "noreply@example.com"


def _has_unquoted_whitespace(value: str) -> bool:
    """True when ``value`` has whitespace outside a quoted local part."""
    in_quotes = False
    escaped = False
    for char in value:
        if escaped:
            escaped = False
            continue
        if in_quotes and char == "\\":
            escaped = True
            continue
        if char == '"':
            in_quotes = not in_quotes
            continue
        if not in_quotes and char.isspace():
            return True
    return False


def _unescape_quoted_pairs(value: str) -> str:
    """Return ``value`` with quoted-pair backslashes removed."""
    unescaped: list[str] = []
    in_quotes = False
    escaped = False
    for char in value:
        if escaped:
            unescaped.append(char)
            escaped = False
            continue
        if in_quotes and char == "\\":
            escaped = True
            continue
        if char == '"':
            in_quotes = not in_quotes
        unescaped.append(char)
    if escaped:
        unescaped.append("\\")
    return "".join(unescaped)
