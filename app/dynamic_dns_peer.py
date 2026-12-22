"""Derive another host's stable IPv6 address for dynamic DNS (#377).

The dynamic DNS job normally publishes the IPv6 address of the host it runs on. A name can instead follow a *peer*
on the same link, for example the host people SSH into from outside, while the job keeps running elsewhere.

A peer is named by its IPv4 address or by its MAC. The address is not read from a neighbor table (that lists
temporary and deprecated addresses too); it is built: this host's current stable global /64 prefix plus the
peer's EUI-64 interface identifier, which is derived from the MAC and so never changes. The result is published
only when the peer answers an ICMPv6 echo at exactly that address (and, when a port is configured, accepts a TCP
connection there). A peer with no answer leaves the existing record alone and explains why in the note.

Everything that touches the system is injectable, so tests run offline: `arp_path`, `nudge`, `probe` and
`port_probe`. The default probe uses an unprivileged ICMPv6 datagram socket (no raw socket, no subprocess, no
netlink), which fits the timer unit's `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ARP_TABLE = Path("/proc/net/arp")
ECHO_ATTEMPTS = 3
MAX_ATTEMPT_TIMEOUT = 2.0

_ARP_COMPLETE = 0x2
_ECHO_REPLY = 129
_ECHO_REQUEST = 128
_MAC = re.compile(r"^[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}$")
_NO_MAC = "00:00:00:00:00:00"
_NUDGE_PORT = 9
_NUDGE_WAIT = 0.5


class PeerProbeError(RuntimeError):
    """The probe could not run at all (for example no unprivileged ICMPv6 socket), as opposed to no answer."""


@dataclass(frozen=True)
class PeerResult:
    address: str
    note: str
    # True when the probe could not run at all (a fault on this host), as opposed to a peer that did not answer.
    failed: bool = False
    # True only when an echo or port probe was attempted. A missing prefix or neighbor is not a silent peer.
    probed: bool = False


def eui64_address(network: ipaddress.IPv6Network, mac: str) -> str:
    """The modified EUI-64 address of `mac` inside a /64 `network`."""
    normalized = normalize_mac(mac)
    if normalized is None:
        raise ValueError(f"{mac!r} is not a MAC address")
    if network.prefixlen != 64:
        raise ValueError(f"an EUI-64 address needs a /64 prefix, not /{network.prefixlen}")
    octets = bytes.fromhex(normalized.replace(":", ""))
    identifier = bytes([octets[0] ^ 0x02]) + octets[1:3] + b"\xff\xfe" + octets[3:]
    return str(ipaddress.IPv6Address(int(network.network_address) | int.from_bytes(identifier, "big")))


def icmp6_echo(address: str, timeout: float, *, attempts: int = ECHO_ATTEMPTS) -> bool:
    """True when `address` answers an ICMPv6 echo request from that same address.

    Raises PeerProbeError when the unprivileged ICMPv6 socket cannot be opened (the kernel's
    `net.ipv4.ping_group_range` does not include this user's group) or an echo cannot be sent at all.
    """
    target = ipaddress.IPv6Address(address)
    wait = min(max(timeout, 0.1), MAX_ATTEMPT_TIMEOUT)
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6)
    except OSError as exc:
        raise PeerProbeError(f"could not open an unprivileged ICMPv6 socket: {exc}") from exc
    with sock:
        # Bound the very first send too, not only the waits for a reply.
        sock.settimeout(wait)
        for sequence in range(attempts):
            packet = struct.pack("!BBHHH", _ECHO_REQUEST, 0, 0, 0, sequence) + b"home-warden"
            try:
                sock.sendto(packet, (str(target), 0, 0, 0))
            except OSError as exc:
                # No route, no interface, a firewall refusing the send: a fault on this host, not a silent peer.
                raise PeerProbeError(f"could not send an ICMPv6 echo to {target}: {exc}") from exc
            deadline = time.monotonic() + wait
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, source = sock.recvfrom(1024)
                except OSError:
                    break
                if data[:1] == bytes([_ECHO_REPLY]) and _same_address(source[0], target):
                    return True
    return False


def normalize_mac(text: str) -> str | None:
    """`aa:bb:cc:dd:ee:ff` from a MAC written with `:` or `-` in either case, else None."""
    candidate = text.strip().lower()
    if _MAC.fullmatch(candidate) is None:
        return None
    return candidate.replace("-", ":")


def parse_peer(text: str) -> tuple[str, str]:
    """`("mac", normalized MAC)` or `("ipv4", address)`. Raises ValueError for anything else."""
    stripped = text.strip()
    mac = normalize_mac(stripped)
    if mac is not None:
        return "mac", mac
    try:
        address = ipaddress.ip_address(stripped)
    except ValueError:
        raise ValueError(f"peer {text!r} must be an IPv4 address or a MAC address") from None
    if (
        not isinstance(address, ipaddress.IPv4Address)
        or address.is_multicast
        or address.is_loopback
        or address.is_unspecified
    ):
        raise ValueError(f"peer {text!r} must be a unicast IPv4 address or a MAC address")
    return "ipv4", str(address)


def resolve_peer_ipv6(
    peer: str,
    *,
    prefixes: tuple[str, ...],
    timeout: float,
    port: int = 0,
    arp_path: Path | None = None,
    nudge: Callable[[str], None] | None = None,
    probe: Callable[[str, float], bool] | None = None,
    port_probe: Callable[[str, int, float], bool] | None = None,
    deadline: float | None = None,
) -> PeerResult:
    """The peer's EUI-64 address in one of this host's stable /64 prefixes, or an empty address and why not.

    `prefixes` are this host's current stable global /64 networks (never deprecated or temporary ones), so an old
    prefix after an ISP renumbering is never tried. The lexicographically first address that answers wins.

    `deadline` is a `time.monotonic()` value: an address not yet tried when it passes is not tried, and the result
    says so as a failure (the run ran out of time, which is not the peer being silent).
    """
    kind, value = parse_peer(peer)
    if not prefixes:
        return PeerResult("", "no stable global IPv6 prefix on this host to derive the peer address from")
    answer = probe or icmp6_echo
    check_port = port_probe or tcp_port_open
    if deadline is not None and time.monotonic() >= deadline:
        return PeerResult("", f"peer {value} was not probed: the time budget for peer probes ran out", failed=True)
    errors: list[str] = []
    try:
        mac = value if kind == "mac" else _mac_for_ipv4(value, arp_path or ARP_TABLE, nudge or _nudge_ipv4)
        if mac is None:
            return PeerResult("", f"the MAC of peer {value} is not known yet (no neighbor entry)")
        candidates = sorted(eui64_address(ipaddress.IPv6Network(prefix), mac) for prefix in prefixes)
        for candidate in candidates:
            if deadline is not None and time.monotonic() >= deadline:
                return PeerResult(
                    "", f"peer {value} was not probed: the time budget for peer probes ran out", failed=True
                )
            try:
                if not answer(candidate, timeout):
                    continue
                if port and not check_port(candidate, port, timeout):
                    continue
            except PeerProbeError as exc:
                # One address failing to probe must not stop the search for another that answers.
                errors.append(str(exc))
                continue
            return PeerResult(candidate, "", probed=True)
    except PeerProbeError as exc:
        return PeerResult("", str(exc), failed=True)
    if errors:
        return PeerResult("", "; ".join(errors), failed=True, probed=True)
    suffix = f" and accept TCP port {port}" if port else ""
    return PeerResult("", f"peer {value} did not answer at {', '.join(candidates)}{suffix}", probed=True)


def tcp_port_open(address: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((address, port), timeout=min(max(timeout, 0.1), MAX_ATTEMPT_TIMEOUT)):
            return True
    except OSError:
        return False


def _mac_for_ipv4(address: str, arp_path: Path, nudge: Callable[[str], None]) -> str | None:
    found = _read_arp(address, arp_path)
    if found is not None:
        return found
    # No neighbor entry yet: send one datagram to make the kernel resolve the address, then look again.
    nudge(address)
    return _read_arp(address, arp_path)


def _nudge_ipv4(address: str) -> None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.sendto(b"\0", (address, _NUDGE_PORT))
    except OSError as exc:
        # No IPv4 route or interface: this host cannot even ask, which is not the peer being silent.
        raise PeerProbeError(f"could not send a neighbor lookup to {address}: {exc}") from exc
    time.sleep(_NUDGE_WAIT)


def _read_arp(address: str, arp_path: Path) -> str | None:
    try:
        lines = arp_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise PeerProbeError(f"could not read the neighbor table {arp_path}: {exc}") from exc
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[0] != address:
            continue
        try:
            flags = int(fields[2], 16)
        except ValueError:
            continue
        mac = normalize_mac(fields[3])
        if flags & _ARP_COMPLETE and mac is not None and mac != _NO_MAC:
            return mac
    return None


def _same_address(text: str, target: ipaddress.IPv6Address) -> bool:
    try:
        return ipaddress.IPv6Address(text.split("%", 1)[0]) == target
    except ValueError:
        return False
