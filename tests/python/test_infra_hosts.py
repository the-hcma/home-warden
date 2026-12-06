"""The per-host agreement checks (#276, phase 2): chrony, Postfix relays, VPN pushes and static search lists."""

from __future__ import annotations

from pathlib import Path

from app.infra_hosts import CHECK_CHRONY, CHECK_RELAYS, CHECK_SEARCH, CHECK_VPN, check_hosts
from tests.python.infra_fixtures import make_home

DHCP4 = """\
option domain-name-servers 192.0.2.10, 192.0.2.20;
option domain-search "lan.example.test", "example.test";
subnet 192.0.2.0 netmask 255.255.255.0 { }
"""
DHCP6 = "subnet6 2001:db8:1::/64 { }\n"
CHRONY = "# serve the LAN\nallow 192.0.2.0/24\nallow 2001:db8:1::/64\n"
MAIN_CF = """\
myhostname = HOST.lan.example.test
inet_protocols = ipv4
mynetworks = 127.0.0.0/8, 192.0.2.0/24, 10.104.100.0/24
relayhost = [mail.example.test]:587
"""
VPN = """\
server 10.104.100.0 255.255.255.0
push "dhcp-option DNS 192.0.2.10"
push "dhcp-option DNS 192.0.2.20"
push "dhcp-option DOMAIN-SEARCH lan.example.test"
push "dhcp-option DOMAIN-SEARCH example.test"
"""
RECURSOR = "recursor:\n  allow_from:\n    - 192.0.2.0/24\n    - 10.104.100.0/24\n"
NETPLAN = "network:\n  ethernets:\n    eth0:\n      nameservers:\n        search: [lan.example.test, example.test]\n"


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _home(tmp_path: Path, *, hosts: tuple[str, ...] = ("alpha", "beta")) -> Path:
    make_home(tmp_path, dhcp4=DHCP4)
    (tmp_path / "dhcp" / "dhcpd6.conf").write_text(DHCP6)
    _write(tmp_path, "dns/recursor.yml", RECURSOR)
    _write(tmp_path, "openvpn-clients-servers/server-at-site/a-server.conf", VPN)
    for host in hosts:
        _write(tmp_path, f"hosts/{host}/chrony/home.conf", CHRONY)
        _write(tmp_path, f"hosts/{host}/network/60-search.yaml", NETPLAN)
        _write(tmp_path, f"postfix/{host}/etc/postfix/main.cf", MAIN_CF.replace("HOST", host))
    return tmp_path


def _results(home: Path) -> dict[str, tuple[str, str]]:
    return {r.check: (r.status, r.detail) for r in check_hosts(home)}


def test_every_per_host_check_agrees_when_the_files_agree(tmp_path: Path) -> None:
    results = _results(_home(tmp_path))
    assert {name: status for name, (status, _) in results.items()} == {
        CHECK_CHRONY: "ok",
        CHECK_RELAYS: "ok",
        CHECK_SEARCH: "ok",
        CHECK_VPN: "ok",
    }


def test_every_check_skips_when_the_home_repository_has_no_host_files(tmp_path: Path) -> None:
    results = _results(make_home(tmp_path))
    assert {status for status, _ in results.values()} == {"skip"}


def test_a_host_added_as_a_directory_is_checked_without_any_change(tmp_path: Path) -> None:
    home = _home(tmp_path, hosts=("alpha", "beta", "gamma"))
    _write(home, "hosts/gamma/chrony/home.conf", "allow 203.0.113.0/24\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "gamma" in detail and "203.0.113.0/24" in detail


def test_chrony_must_not_allow_everyone(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", "allow\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "alpha" in detail and "exactly one network" in detail


def test_chrony_must_not_define_sources_or_serve_an_unsynchronised_clock(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", CHRONY + "pool pool.example.test\nlocal stratum 10\norphan\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "'pool'" in detail and "'local'" in detail and "'orphan'" in detail


def test_chrony_that_allows_nothing_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", "# nothing\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "no allow directive" in detail


def test_a_host_address_in_allow_is_not_the_lan(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", "allow 192.0.2.5\n")
    status, _ = _results(home)[CHECK_CHRONY]
    assert status == "fail"


def test_postfix_relays_that_differ_fail(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "postfix/beta/etc/postfix/main.cf", MAIN_CF.replace("HOST", "beta").replace("ipv4", "all"))
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "inet_protocols" in detail


def test_postfix_trusting_public_address_space_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        _write(home, f"postfix/{host}/etc/postfix/main.cf", MAIN_CF.replace("HOST", host).replace("10.104", "172.0"))
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "public address space" in detail


def test_a_retired_hosts_postfix_directory_is_left_alone(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "postfix/old/etc/postfix/main.cf", "mynetworks = 0.0.0.0/0\n")
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail


def test_a_vpn_that_pushes_other_resolvers_or_another_order_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    swapped = VPN.replace("192.0.2.10", "TMP").replace("192.0.2.20", "192.0.2.10").replace("TMP", "192.0.2.20")
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", swapped)
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "pushes resolvers" in detail


def test_a_vpn_search_list_that_differs_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", VPN.replace('example.test"', 'other.test"'))
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "search list" in detail


def test_a_vpn_network_the_recursor_does_not_allow_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "dns/recursor.yml", "recursor:\n  allow_from:\n    - 192.0.2.0/24\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "10.104.100.0/24" in detail and "allow_from" in detail


def test_a_client_configuration_without_a_server_directive_is_not_a_vpn_server(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/client-at-site/client.conf", "client\nremote vpn.example.test 1194\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_a_static_search_list_that_differs_from_dhcp_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/beta/network/60-search.yaml", NETPLAN.replace("example.test]", "other.test]"))
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "beta" in detail
