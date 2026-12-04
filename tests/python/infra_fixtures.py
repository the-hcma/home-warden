"""A throwaway served-config repository for the infrastructure tests (documentation names and addresses only)."""

from __future__ import annotations

from pathlib import Path

ZONES = """\
domains:
- domain: lan.example.test
  ttl: 3600
  records:
    dns1.lan.example.test:
    - a:
        content: 192.0.2.10
        ttl: 3600
    dns2.lan.example.test:
    - a:
        content: 192.0.2.20
        ttl: 3600
    lan.example.test:
    - ns:
        content: dns1.lan.example.test.
        ttl: 3600
    - ns:
        content: dns2.lan.example.test.
        ttl: 3600
    ntp.lan.example.test:
    - a:
        content: 192.0.2.10
        ttl: 3600
    - a:
        content: 192.0.2.20
        ttl: 3600
    smtp.lan.example.test:
    - a:
        content: 192.0.2.10
        ttl: 3600
    - a:
        content: 192.0.2.20
        ttl: 3600
"""

DHCP4 = """\
# a comment that mentions option ntp-servers 198.51.100.1;
option ntp-servers 192.0.2.10, 192.0.2.20;
option domain-name-servers 192.0.2.10, 192.0.2.20;
option domain-name "lan.example.test";
"""


def make_home(root: Path, *, zones: str | None = ZONES, dhcp4: str | None = DHCP4, dhcp6: bool = True) -> Path:
    (root / "dns").mkdir(parents=True, exist_ok=True)
    (root / "dhcp").mkdir(parents=True, exist_ok=True)
    if zones is not None:
        (root / "dns" / "zones.yml").write_text(zones)
    if dhcp4 is not None:
        (root / "dhcp" / "dhcpd.conf").write_text(dhcp4)
    if dhcp6:
        (root / "dhcp" / "dhcpd6.conf").write_text("option dhcp6.name-servers 2001:db8::10;\n")
    return root
