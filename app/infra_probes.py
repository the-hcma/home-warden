"""Read-only probes of the infrastructure services (#276, phase 1): one answer per service address.

Every probe asks one question of one address with an explicit timeout, never retries, and never changes anything:

- `dns-auth` and `dns-recursor`: one DNS query (through `dig`, one attempt, recursion left on as a client's query
  has it) on port 53 of the address for the A record of a name the zones declare for a nameserver; any A answer
  passes. The two roles differ in where the address is declared (the zones' `ns` records, DHCP's resolver list), not
  in the listener: a PowerDNS authoritative server that listens on loopback only is not reachable from here, so what
  answers on port 53 is whatever the host runs there (usually the recursor in front of it). With no such name
  declared (the zones are unreadable, or name no server the house runs) the address is a `skip` that says so: the
  zones problem is reported on its own and is not charged to the resolvers.
- `ntp`: one SNTP client request on a socket connected to that address (a reply from any other address is never
  seen); the answer must be a synchronised server's, and the offset from this host's clock
  is reported (and fails the probe past `NTP_MAX_OFFSET_SECONDS`).
- `smtp-relay`: connect on port 25 and read the `220` greeting, as the relay search of `app/smtp_suggestion.py` does.
- `dhcp4` / `dhcp6`: not probed from here. Where the daemon runs is not declared, and a live lease probe needs a
  client on the segment, so the result is a `skip` that says so.

An address a probe cannot answer for (no `dig`, nothing listening) is a `fail`, not a `skip`: the service is declared,
so not hearing from it is the signal. A `skip` is only for what this module does not probe at all (DHCP) or has
nothing to probe with (a DNS address when no nameserver name is declared).
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from app.catalog_checks import _resolve_via_authoritative_ns, _unverified
from app.infra_catalog import (
    ROLE_DHCP4,
    ROLE_DHCP6,
    ROLE_DNS_AUTH,
    ROLE_DNS_RECURSOR,
    ROLE_NTP,
    ROLE_SMTP_RELAY,
    InfraCatalog,
    InfraService,
)
from app.smtp_suggestion import _probe_address

NTP_MAX_OFFSET_SECONDS = 1.0
NTP_PORT = 123
SMTP_PORT = 25


@dataclass(frozen=True)
class InfraResult:
    address: str
    detail: str
    role: str
    status: str  # "ok" | "fail" | "skip"


def probe_catalog(catalog: InfraCatalog, *, timeout: float, workers: int = 1) -> list[InfraResult]:
    """One result per service address (one per service for a role that is not probed).

    The services are probed one after another by default (the scheduled pass has a long deadline). With `workers`
    above 1 they are probed concurrently, one service per worker, so a request that must answer within a proxy's
    read timeout takes about the longest service's addresses x `timeout` and not the sum over the catalog. The
    results come back in the catalog's order either way.

    Every DNS server, authoritative or recursive, is asked for the first name the zones declare for a nameserver, so
    a recursor is also shown to reach the authoritative server behind it.
    """
    if timeout <= 0:
        raise ValueError(f"timeout must be positive, got {timeout}")
    if workers < 1:
        raise ValueError(f"workers must be at least 1, got {workers}")
    known_name = next((s.names[0] for s in catalog.services if s.role == ROLE_DNS_AUTH and s.names), None)
    if workers == 1 or len(catalog.services) < 2:
        per_service = [_probe_service(service, known_name, timeout) for service in catalog.services]
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(catalog.services))) as pool:
            per_service = list(pool.map(lambda service: _probe_service(service, known_name, timeout), catalog.services))
    return [result for results in per_service for result in results]


def probe_dns(address: str, name: str, role: str, timeout: float) -> InfraResult:
    """Ask `address` for the A record of `name`; ok when the answer is a list that holds an address."""
    answers = _resolve_via_authoritative_ns(name, "A", address, timeout, tries=1)
    if _unverified(answers):
        return InfraResult(
            address,
            f"no usable answer to an A query for {name} within the probe limit (dig may be missing or have failed)",
            role,
            "fail",
        )
    assert isinstance(answers, list)
    # `dig +short` prints a CNAME target as well as addresses: only an IPv4 address is an A answer.
    addresses = [answer for answer in answers if _is_ipv4(answer)]
    if not addresses:
        return InfraResult(address, f"answered, but with no A record for {name}", role, "fail")
    return InfraResult(address, f"{name} A {', '.join(addresses)}", role, "ok")


def probe_ntp(address: str, timeout: float, *, clock=time.time) -> InfraResult:
    """One SNTP request to `address`: its offset from this host's clock, or why it is not a usable time source."""
    request = b"\x23" + 47 * b"\x00"  # LI 0, version 4, mode 3 (client)
    try:
        with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            # A connected UDP socket receives only from `address`: a reply from another host cannot pass for it.
            sock.connect((address, NTP_PORT))
            sent = clock()
            sock.send(request)
            data = sock.recv(512)
            received = clock()
    except OSError as exc:
        return InfraResult(address, f"no NTP answer: {type(exc).__name__}", ROLE_NTP, "fail")
    if len(data) < 48:
        return InfraResult(address, f"NTP answer of {len(data)} bytes is too short", ROLE_NTP, "fail")
    if data[0] & 7 != 4:  # a unicast reply is in server mode (4); mode 3 is a client's own request echoed back
        return InfraResult(address, f"reply is not in server mode (mode {data[0] & 7})", ROLE_NTP, "fail")
    leap, stratum = data[0] >> 6, data[1]
    if leap == 3 or stratum == 0 or stratum > 15:
        return InfraResult(address, f"not synchronised (leap {leap}, stratum {stratum})", ROLE_NTP, "fail")
    # RFC 4330: offset = ((T2 - T1) + (T3 - T4)) / 2, with T2 the server's receive and T3 its transmit time, so the
    # time the server held the request is not counted as clock offset.
    received_by_server = _ntp_timestamp(data[32:40])
    transmitted_by_server = _ntp_timestamp(data[40:48])
    offset = ((received_by_server - sent) + (transmitted_by_server - received)) / 2
    detail = f"stratum {stratum}, offset {offset:+.3f}s"
    if abs(offset) > NTP_MAX_OFFSET_SECONDS:
        return InfraResult(address, f"{detail} (more than {NTP_MAX_OFFSET_SECONDS:g}s)", ROLE_NTP, "fail")
    return InfraResult(address, detail, ROLE_NTP, "ok")


def probe_smtp(address: str, timeout: float) -> InfraResult:
    """Connect to `address` on port 25 and read the greeting (it never authenticates and never sends mail)."""
    banner = _probe_address(address, address, SMTP_PORT, timeout)
    if banner is None:
        return InfraResult(address, f"no 220 greeting on port {SMTP_PORT}", ROLE_SMTP_RELAY, "fail")
    return InfraResult(address, banner, ROLE_SMTP_RELAY, "ok")


# Seconds from the NTP epoch (1900) to the Unix epoch (1970).
_NTP_EPOCH_OFFSET = 2208988800


def _is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _ntp_timestamp(field: bytes) -> float:
    seconds, fraction = struct.unpack("!II", field)
    return seconds - _NTP_EPOCH_OFFSET + fraction / 2**32


def _probe_service(service: InfraService, known_name: str | None, timeout: float) -> list[InfraResult]:
    if service.role in (ROLE_DHCP4, ROLE_DHCP6):
        return [
            InfraResult(
                "",
                "not probed from here: where the daemon runs is not declared, and a lease probe needs a client",
                service.role,
                "skip",
            )
        ]
    if not service.addresses:
        return [InfraResult("", "declared with no address to ask", service.role, "fail")]
    results: list[InfraResult] = []
    for address in service.addresses:
        if service.role in (ROLE_DNS_AUTH, ROLE_DNS_RECURSOR):
            if known_name is None:
                # Nothing to ask with: the zones that would name a server could not be read (a problem of its own,
                # reported by the catalog) or declare none the house runs. That is not this address failing.
                results.append(
                    InfraResult(address, "not probed: no nameserver name is declared to ask for", service.role, "skip")
                )
                continue
            results.append(probe_dns(address, known_name, service.role, timeout))
        elif service.role == ROLE_NTP:
            results.append(probe_ntp(address, timeout))
        elif service.role == ROLE_SMTP_RELAY:
            results.append(probe_smtp(address, timeout))
    return results
