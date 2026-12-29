"""The per-host agreement checks (#276, phase 2): chrony, Postfix relays, VPN networks and static search lists."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from app.infra_hosts import CHECK_CHRONY, CHECK_RELAYS, CHECK_SEARCH, CHECK_VPN, CHECK_VPN_NETWORKS, check_hosts
from tests.python.infra_fixtures import make_home

DHCP4 = """\
option rfc3442-classless-static-routes code 121 = array of integer 8;
option domain-name-servers 192.0.2.10, 192.0.2.20;
option domain-search "lan.example.test", "example.test";
subnet 192.0.2.0 netmask 255.255.255.0 {
option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;
}
host site-0 {
fixed-address 192.0.2.32;
}
"""
NGINX = """\
server {
    allow 192.0.2.0/24;
    allow 198.51.100.0/24;
    deny all;
}
# allow 203.0.113.0/24;
"""
DHCP6 = "subnet6 2001:db8:1::/64 { }\n"
CHRONY = "# serve the LAN\nallow 192.0.2.0/24\nallow 2001:db8:1::/64\n"
MAIN_CF = """\
myhostname = HOST.lan.example.test
inet_protocols = ipv4
mynetworks = 127.0.0.0/8, 192.0.2.0/24, 198.51.100.0/24
relayhost = [mail.example.test]:587
"""
VPN = """\
server 198.51.100.0 255.255.255.0
push "dhcp-option DNS 192.0.2.10"
push "dhcp-option DNS 192.0.2.20"
push "dhcp-option DOMAIN-SEARCH lan.example.test"
push "dhcp-option DOMAIN-SEARCH example.test"
"""
RECURSOR = "incoming:\n  allow_from:\n    - 192.0.2.0/24\n    - 198.51.100.0/24\n"
NETPLAN = "network:\n  ethernets:\n    eth0:\n      nameservers:\n        search: [lan.example.test, example.test]\n"


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _home(tmp_path: Path, *, hosts: tuple[str, ...] = ("alpha", "beta")) -> Path:
    make_home(tmp_path, dhcp4=DHCP4)
    (tmp_path / "dhcp" / "dhcpd6.conf").write_text(DHCP6)
    _write(tmp_path, "dns/recursor.yml", RECURSOR)
    _write(tmp_path, "nginx/conf/nginx.conf", NGINX)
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
        CHECK_VPN_NETWORKS: "ok",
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
    assert status == "fail" and "inet_protocols is 'ipv4' on alpha but 'all' on beta" in detail


def test_postfix_trusting_public_address_space_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        _write(
            home, f"postfix/{host}/etc/postfix/main.cf", MAIN_CF.replace("HOST", host).replace("198.51.100", "8.8.8")
        )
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
    _write(home, "dns/recursor.yml", "incoming:\n  allow_from:\n    - 192.0.2.0/24\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "198.51.100.0/24" in detail and "allow_from" in detail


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


def test_a_postfix_setting_continued_on_an_indented_line_is_read_whole(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("198.51.100.0/24", "198.51.100.0/24,\n    8.8.8.0/24")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "public address space" in detail


def test_chrony_skips_when_dhcp_cannot_be_read_even_if_the_v6_file_can(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").unlink()
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "skip" and "not readable" in detail


def test_dhcp_resolvers_every_subnet_overrides_are_not_a_conflict(tmp_path: Path) -> None:
    home = _home(tmp_path)
    dhcp = (
        "option domain-name-servers 203.0.113.1;\n"
        'option domain-search "lan.example.test", "example.test";\n'
        "subnet 192.0.2.0 netmask 255.255.255.0 { option domain-name-servers 192.0.2.10, 192.0.2.20; }\n"
    )
    (home / "dhcp" / "dhcpd.conf").write_text(dhcp)
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_subnets_that_get_different_search_lists_fail_instead_of_skipping(tmp_path: Path) -> None:
    home = _home(tmp_path)
    dhcp = (
        'subnet 192.0.2.0 netmask 255.255.255.0 { option domain-search "a.example.test"; }\n'
        'subnet 198.51.100.0 netmask 255.255.255.0 { option domain-search "b.example.test"; }\n'
    )
    (home / "dhcp" / "dhcpd.conf").write_text(dhcp)
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "different search list" in detail


def test_static_search_lists_with_no_dhcp_search_list_fail(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text("subnet 192.0.2.0 netmask 255.255.255.0 { }\n")
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "DHCP hands out none" in detail


def test_a_bridge_or_ipv6_only_vpn_server_is_still_checked(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/v6-server.conf", "server-ipv6 2001:db8:9::/64\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "2001:db8:9::/64" in detail and "pushes resolvers none" in detail
    _write(
        home,
        "openvpn-clients-servers/server-at-site/v6-server.conf",
        "server-bridge 198.51.100.1 255.255.255.0 198.51.100.100 198.51.100.200\n" + VPN.split("\n", 1)[1],
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_an_unreadable_recursor_file_fails_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dns" / "recursor.yml").unlink()
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "allow_from" in detail


def test_a_netplan_file_that_cannot_be_parsed_is_a_failure(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/beta/network/70-bad.yaml", "network: [unclosed\n")
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "70-bad.yaml cannot be read" in detail


def test_chrony_files_with_no_dhcp_subnet_to_compare_with_fail(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text("option domain-name-servers 192.0.2.10;\n")
    (home / "dhcp" / "dhcpd6.conf").write_text("# no subnet6\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "no subnet" in detail


def test_an_unreadable_vpn_server_file_is_a_failure_not_an_absence(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "openvpn-clients-servers" / "server-at-site" / "a-server.conf").write_bytes(b"\xff\xfe\x00 not utf-8")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "cannot be read" in detail


def test_a_subnet_that_gets_no_search_list_while_another_does_is_a_conflict(tmp_path: Path) -> None:
    home = _home(tmp_path)
    dhcp = (
        'subnet 192.0.2.0 netmask 255.255.255.0 { option domain-search "lan.example.test", "example.test"; }\n'
        "subnet 198.51.100.0 netmask 255.255.255.0 { }\n"
    )
    (home / "dhcp" / "dhcpd.conf").write_text(dhcp)
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "different search list" in detail and "none" in detail


def test_a_host_that_sets_its_own_search_list_fails_both_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    dhcp = DHCP4 + 'host odd { hardware ethernet 00:00:5e:00:53:09; option domain-search "other.example.test"; }\n'
    (home / "dhcp" / "dhcpd.conf").write_text(dhcp)
    results = _results(home)
    assert results[CHECK_SEARCH][0] == "fail" and "'host' block sets domain-search" in results[CHECK_SEARCH][1]
    assert results[CHECK_VPN][0] == "fail" and "'host' block sets domain-search" in results[CHECK_VPN][1]


def test_chrony_refclocks_and_directives_that_pull_in_other_files_fail(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home, "hosts/alpha/chrony/home.conf", CHRONY + "refclock SHM 0\nsourcedir /etc/chrony/sources.d\ninclude x\n"
    )
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "'refclock'" in detail and "'sourcedir'" in detail and "'include'" in detail


def test_a_vpn_that_pushes_no_search_list_agrees_with_dhcp_that_hands_out_none(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option domain-name-servers 192.0.2.10, 192.0.2.20;\nsubnet 192.0.2.0 netmask 255.255.255.0 { }\n"
    )
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        "\n".join(v for v in VPN.splitlines() if "SEARCH" not in v),
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_a_relay_whose_main_cf_cannot_be_read_is_a_failure(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "postfix" / "beta" / "etc" / "postfix" / "main.cf").write_bytes(b"\xff\xfe\x00")
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "cannot be read" in detail


def test_a_static_search_list_in_a_yml_file_is_read_too(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/beta/network/70-extra.yml", NETPLAN.replace("example.test]", "other.test]"))
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "70-extra.yml" in detail


def test_a_server_directive_that_is_not_a_network_is_a_failure(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        VPN.replace("198.51.100.0 255.255.255.0", "not-an-address 255.255.255.0"),
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "not a network" in detail


def test_single_quoted_push_parameters_are_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", VPN.replace('"', "'"))
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_a_chrony_deny_directive_is_refused_because_rule_order_is_not_modelled(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", CHRONY + "deny 192.0.2.0/24\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "'deny'" in detail


def test_adjacent_recursor_entries_together_cover_a_vpn_network(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/recursor.yml",
        "incoming:\n  allow_from:\n    - 192.0.2.0/24\n    - 198.51.100.0/25\n    - 198.51.100.128/25\n",
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_a_bridge_servers_explicit_network_is_checked_against_the_recursor(tmp_path: Path) -> None:
    home = _home(tmp_path)
    bridge = "server-bridge 203.0.113.1 255.255.255.0 203.0.113.100 203.0.113.200\n" + VPN.split("\n", 1)[1]
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", bridge)
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "203.0.113.100" in detail


def test_a_negated_recursor_entry_is_not_guessed_at(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "dns/recursor.yml", "incoming:\n  allow_from:\n    - 198.51.100.0/24\n    - '!198.51.100.8/29'\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "allow_from" in detail


def test_only_the_dns_acl_counts_not_the_webservice_one(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/recursor.yml",
        "incoming:\n  allow_from:\n    - 192.0.2.0/24\nwebservice:\n  allow_from:\n    - 198.51.100.0/24\n",
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_recursive_yaml_alias_does_not_abort_the_pass(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/beta/network/70-loop.yaml", "network: &n\n  again: *n\n")
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "70-loop.yaml cannot be read" in detail


def test_chrony_cmdallow_is_held_to_the_same_networks_as_allow(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", CHRONY + "cmdallow 0.0.0.0/0\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "cmdallow" in detail


def test_indented_openvpn_directives_are_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    indented = "\n".join("  " + line for line in VPN.splitlines()) + "\n"
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", indented)
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_a_group_and_subnet_that_list_the_same_resolvers_in_another_order_fail_only_the_vpn_check(
    tmp_path: Path,
) -> None:
    home = _home(tmp_path)
    dhcp = (
        "group {\n  option domain-name-servers 192.0.2.20, 192.0.2.10;\n"
        "  subnet 192.0.2.0 netmask 255.255.255.0 { option domain-name-servers 192.0.2.10, 192.0.2.20; }\n"
        "  host stray { hardware ethernet 00:00:5e:00:53:09; fixed-address 192.0.2.10; }\n}\n"
    )
    (home / "dhcp" / "dhcpd.conf").write_text(dhcp + 'option domain-search "lan.example.test", "example.test";\n')
    from app.infra_agreement import check_agreement

    results = {r.check: r for r in check_agreement(home)}
    assert "domain-name-servers" not in results["resolvers-are-nameservers"].detail
    assert results[CHECK_VPN].status == "fail" and "domain-name-servers" in results[CHECK_VPN].detail


def test_a_domain_search_value_with_an_unquoted_domain_is_a_catalog_failure(tmp_path: Path) -> None:
    from app.infra_agreement import CHECK_READABLE, check_agreement

    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text('option domain-search "lan.example.test", unquoted.example.test;\n')
    results = {r.check: r for r in check_agreement(home)}
    assert results[CHECK_READABLE].status == "fail" and "domain-search" in results[CHECK_READABLE].detail


def test_a_relayhost_given_as_a_parameter_is_compared_resolved(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host, upstream in (("alpha", "[mail.example.test]:587"), ("beta", "[other.example.test]:587")):
        text = MAIN_CF.replace("HOST", host).replace("relayhost = [mail.example.test]:587", "relayhost = $upstream")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text + f"upstream = {upstream}\n")
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "mail.example.test" in detail and "other.example.test" in detail


def test_a_relayhost_parameter_that_is_not_set_is_reported(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("relayhost = [mail.example.test]:587", "relayhost = $upstream")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "not set" in detail


def test_an_invalid_yaml_date_does_not_abort_the_pass(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/beta/network/70-date.yaml", "network:\n  search: [2026-13-40]\n")
    _write(home, "dns/recursor.yml", "incoming:\n  allow_from: [2026-13-40]\n")
    results = _results(home)
    assert results[CHECK_SEARCH][0] in ("fail", "ok") and results[CHECK_VPN][0] == "fail"


def test_server_bridge_at_the_end_of_a_file_is_still_a_server(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for path in (home / "openvpn-clients-servers" / "server-at-site").glob("*.conf"):
        path.unlink()
    _write(home, "openvpn-clients-servers/server-at-site/b-server.conf", "server-bridge")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "server-bridge" in detail


def test_an_openvpn_config_include_is_reported(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", VPN + "config extra.inc\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "config directive" in detail


def test_server_bridge_without_an_explicit_network_is_reported(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", VPN + "server-bridge nogw\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "no client pool" in detail


def test_a_parameter_used_by_another_compared_setting_is_resolved(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host, level in (("alpha", "encrypt"), ("beta", "may")):
        text = MAIN_CF.replace("HOST", host) + f"smtp_tls_security_level = $outbound_tls\noutbound_tls = {level}\n"
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "smtp_tls_security_level" in detail and "encrypt" in detail


def test_the_hosts_own_name_in_a_setting_is_not_a_difference(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host) + "mydestination = $myhostname, localhost\n"
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail


def test_a_duplicate_search_key_is_refused(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "hosts/beta/network/70-dup.yaml",
        "network:\n  search: [other.test]\n  search: [lan.example.test, example.test]\n",
    )
    status, detail = _results(home)[CHECK_SEARCH]
    assert status == "fail" and "70-dup.yaml cannot be read" in detail


def test_chained_yaml_aliases_do_not_make_the_walk_exponential(tmp_path: Path) -> None:
    home = _home(tmp_path)
    lines = ["a0: &a0 [x]"] + [f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]" for i in range(1, 40)]
    _write(home, "hosts/beta/network/70-alias.yaml", "\n".join(lines) + "\n")
    status, _ = _results(home)[CHECK_SEARCH]  # returns at all, within the test timeout
    assert status in ("ok", "fail")


def test_a_double_dash_prefix_on_a_directive_is_accepted(tmp_path: Path) -> None:
    home = _home(tmp_path)
    prefixed = "\n".join("--" + line for line in VPN.splitlines()) + "\n"
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", prefixed)
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_trailing_whitespace_inside_the_push_quotes_is_ignored(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", VPN.replace('.10"', '.10 "'))
    status, detail = _results(home)[CHECK_VPN]
    assert status == "ok", detail


def test_a_mismatched_case_dhcp_option_push_does_not_count(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        "server 198.51.100.0 255.255.255.0\n"
        'push "dhcp-option dns 192.0.2.10"\n'
        'push "dhcp-option DNS 192.0.2.20"\n'
        'push "dhcp-option DOMAIN-SEARCH lan.example.test"\n'
        'push "dhcp-option DOMAIN-SEARCH example.test"\n',
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "resolvers" in detail


def test_a_pushed_dns_option_is_reported_because_it_overrides_dhcp_option(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home, "openvpn-clients-servers/server-at-site/a-server.conf", VPN + 'push "dns server 0 address 192.0.2.99"\n'
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "dns option" in detail


def test_a_server_directive_with_no_network_is_reported(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text("subnet 192.0.2.0 netmask 255.255.255.0 { }\n")
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", "server\n")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "no network" in detail


def test_chrony_that_leaves_out_a_network_dhcp_serves_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", "allow 192.0.2.0/24\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "alpha" in detail and "does not allow 2001:db8:1::/64" in detail


def test_a_relay_that_may_use_ipv6_needs_an_ipv6_lan_prefix(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4\n", "")  # the default is all
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "does not cover 2001:db8:1::/64" in detail


def test_a_dual_stack_relay_with_an_ipv6_lan_prefix_agrees(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        text = text.replace("198.51.100.0/24", "198.51.100.0/24, [2001:db8:1::]/64")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail


def test_an_ipv6_prefix_that_does_not_cover_the_served_network_is_not_enough(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        text = text.replace("198.51.100.0/24", "198.51.100.0/24, [2001:db8:99::]/64")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "2001:db8:1::/64" in detail


def test_inet_protocols_given_as_a_parameter_is_resolved(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = $proto\nproto = all")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "2001:db8:1::/64" in detail


def test_without_a_dhcp_ipv6_network_any_non_loopback_ipv6_prefix_will_do(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd6.conf").write_text("# no subnet6\n")
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            text.replace("198.51.100.0/24", "198.51.100.0/24, [2001:db8:9::]/64"),
        )
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail


def test_without_a_dhcp_ipv6_network_and_no_ipv6_prefix_a_dual_stack_relay_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd6.conf").write_text("# no subnet6\n")
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4\n", "")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "no IPv6 LAN prefix" in detail


def test_inet_protocols_ipv6_turns_the_ipv6_requirement_on(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = ipv6")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "does not cover 2001:db8:1::/64" in detail


def test_adjacent_ipv6_entries_together_cover_the_served_network(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        text = text.replace("198.51.100.0/24", "198.51.100.0/24, [2001:db8:1::]/65, [2001:db8:1:0:8000::]/65")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail


def test_mynetworks_given_as_a_parameter_is_resolved(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        text = text.replace("mynetworks = ", "mynetworks = $trusted\ntrusted = ") + ""
        text = text.replace("198.51.100.0/24", "198.51.100.0/24, [2001:db8:1::]/64")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail


def test_a_chrony_file_whose_only_allow_names_a_foreign_network_is_not_also_called_empty(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/alpha/chrony/home.conf", "allow 203.0.113.0/24\n")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "203.0.113.0/24" in detail and "no allow directive" not in detail


def test_an_unreadable_dhcpd6_conf_is_a_failure_not_an_empty_configuration(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd6.conf").write_bytes(b"\xff\xfe\x00 not utf-8")
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    results = _results(home)
    assert results[CHECK_RELAYS][0] == "fail" and "dhcpd6.conf exists but cannot be read" in results[CHECK_RELAYS][1]
    assert results[CHECK_CHRONY][0] == "fail" and "dhcpd6.conf exists but cannot be read" in results[CHECK_CHRONY][1]


def test_an_unreadable_dhcpd6_conf_does_not_fail_ipv4_only_relays(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd6.conf").write_bytes(b"\xff\xfe\x00 not utf-8")
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail


def test_chrony_with_no_subnet_anywhere_mentions_an_unreadable_dhcpd6_conf(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text("option domain-name-servers 192.0.2.10;\n")
    (home / "dhcp" / "dhcpd6.conf").write_bytes(b"\xff\xfe\x00 not utf-8")
    status, detail = _results(home)[CHECK_CHRONY]
    assert status == "fail" and "no subnet" in detail and "cannot be read" in detail


def test_a_vpn_network_missing_from_one_nginx_allow_list_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        NGINX + "server {\n    allow 192.0.2.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail and "nginx/conf/nginx.conf" in detail


def test_a_vpn_network_missing_from_postfix_or_the_recursor_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "postfix/alpha/etc/postfix/main.cf", MAIN_CF.replace("HOST", "alpha").replace(", 198.51.100.0/24", ""))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "postfix/alpha" in detail and "198.51.100.0/24" in detail
    home = _home(tmp_path / "recursor")
    _write(home, "dns/recursor.yml", "incoming:\n  allow_from:\n    - 192.0.2.0/24\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "allow_from" in detail and "198.51.100.0/24" in detail


def test_vpn_networks_agree_when_no_in_scope_postfix_relay_exists(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        (home / "postfix" / host / "etc" / "postfix" / "main.cf").unlink()
    results = _results(home)
    status, detail = results[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    assert results[CHECK_RELAYS][0] == "skip"
    _write(home, "postfix/old/etc/postfix/main.cf", "mynetworks = 127.0.0.0/8\n")
    results = _results(home)
    status, detail = results[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    assert results[CHECK_RELAYS][0] == "skip"


def test_a_vpn_network_with_no_dhcp_route_or_the_wrong_gateway_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    text = DHCP4.replace("option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n", "")
    (home / "dhcp" / "dhcpd.conf").write_text(text)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "no classless route" in detail and "198.51.100.0/24" in detail
    home = _home(tmp_path / "gateway")
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4.replace("192, 0, 2, 32", "192, 0, 2, 1"))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "not a fixed-address of the VPN host" in detail


SPARE_DHCP = DHCP4 + "host spare {\nfixed-address 192.0.2.40;\n}\n"
SPARE_ROUTE = "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 40;"
SITE_ROUTE = "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;"


def test_a_host_that_keeps_its_vpn_config_under_hosts_is_a_vpn_host(tmp_path: Path) -> None:
    """The primary may move to a host whose configs live in hosts/<host>/openvpn/, with the old host as the backup."""
    home = _home(tmp_path)
    _write(home, "hosts/spare/openvpn/server-vpn-server.conf", VPN)
    _write(home, "hosts/spare/openvpn/krb5-verify.conf", "[libdefaults]\nverify_ap_req_nofail = true\n")
    (home / "dhcp" / "dhcpd.conf").write_text(SPARE_DHCP.replace(SITE_ROUTE, SPARE_ROUTE))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_either_host_that_serves_a_vpn_network_is_an_accepted_route(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/spare/openvpn/server-vpn-server.conf", VPN)
    (home / "dhcp" / "dhcpd.conf").write_text(SPARE_DHCP)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_route_through_a_host_that_does_not_serve_the_network_still_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/spare/openvpn/server-vpn-server.conf", VPN)
    (home / "dhcp" / "dhcpd.conf").write_text(
        SPARE_DHCP.replace(SITE_ROUTE, "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 99;")
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "not a fixed-address of the VPN host" in detail


def test_a_second_host_without_a_dhcp_address_is_reported_by_name(tmp_path: Path) -> None:
    home = _home(tmp_path / "none")
    (home / "openvpn-clients-servers" / "server-at-site" / "a-server.conf").unlink()
    _write(home, "hosts/spare/openvpn/server-vpn-server.conf", VPN)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "no fixed-address for spare" in detail


def test_a_hosts_openvpn_directory_only_counts_for_server_configs(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/spare/openvpn/client-vpn.conf", "client\nremote vpn.example.test 1194\n")
    _write(home, "hosts/spare/openvpn/notes.conf", "server 198.51.101.0 255.255.255.0\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_vpn_network_served_only_from_a_hosts_directory_is_routed_through_that_host(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "openvpn-clients-servers" / "server-at-site" / "a-server.conf").unlink()
    _write(home, "hosts/spare/openvpn/server-vpn-server.conf", VPN)
    (home / "dhcp" / "dhcpd.conf").write_text(SPARE_DHCP.replace(SITE_ROUTE, SPARE_ROUTE))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    (home / "dhcp" / "dhcpd.conf").write_text(SPARE_DHCP)  # the old route, via a host that no longer serves it
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "not a fixed-address of the VPN host" in detail


def test_the_other_vpn_checks_read_a_server_config_under_hosts_too(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/spare/openvpn/server-vpn-server.conf", VPN.replace('example.test"', 'other.test"'))
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "search list" in detail and "hosts/spare/openvpn/server-vpn-server.conf" in detail
    home = _home(tmp_path / "network")
    _write(home, "hosts/spare/openvpn/server-vpn-server.conf", "server 198.51.101.0 255.255.255.0\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.101.0/24" in detail and "hosts/spare/openvpn/server-vpn-server.conf" in detail


def test_a_hidden_host_directory_is_not_a_vpn_host(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/.hidden/openvpn/server-vpn-server.conf", "server 198.51.101.0 255.255.255.0\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_dangling_or_unlistable_hosts_openvpn_path_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "hosts" / "spare").mkdir(parents=True, exist_ok=True)
    (home / "hosts" / "spare" / "openvpn").symlink_to("missing-dir")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "hosts/spare/openvpn cannot be listed" in detail
    home = _home(tmp_path / "file")
    _write(home, "hosts/spare/openvpn", "not a directory")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "hosts/spare/openvpn cannot be listed" in detail


def test_a_dangling_host_directory_fails_but_a_notes_file_in_hosts_does_not(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "hosts" / "gone").symlink_to("missing-dir")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "hosts/gone cannot be listed" in detail
    home = _home(tmp_path / "notes")
    _write(home, "hosts/spare.md", "# notes\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_hosts_openvpn_server_config_that_cannot_be_read_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "hosts" / "spare" / "openvpn").mkdir(parents=True)
    (home / "hosts" / "spare" / "openvpn" / "server-gone.conf").symlink_to("missing.conf")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "hosts/spare/openvpn/server-gone.conf cannot be read" in detail
    home = _home(tmp_path / "dir")
    (home / "hosts" / "spare" / "openvpn" / "server-dir.conf").mkdir(parents=True)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "hosts/spare/openvpn/server-dir.conf cannot be read" in detail


def test_an_unreadable_hosts_directory_or_openvpn_directory_fails(tmp_path: Path) -> None:
    import os

    import pytest

    home = _home(tmp_path)
    locked = home / "hosts" / "spare" / "openvpn"
    locked.mkdir(parents=True)
    (locked / "server-vpn-server.conf").write_text(VPN)
    locked.chmod(0)
    try:
        if os.access(locked, os.X_OK):
            pytest.skip("this account can search a mode 000 directory (running as root?)")
        status, detail = _results(home)[CHECK_VPN_NETWORKS]
        assert status == "fail" and "hosts/spare/openvpn cannot be listed" in detail
    finally:
        locked.chmod(0o700)
    hosts = home / "hosts"
    hosts.chmod(0)
    try:
        status, detail = _results(home)[CHECK_VPN_NETWORKS]
        assert status == "fail" and "hosts cannot be listed" in detail
    finally:
        hosts.chmod(0o700)


def test_a_commented_nginx_allow_does_not_cover_a_vpn_network(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    # allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_an_absolute_nginx_include_is_read_when_home_dir_is_relative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    snippet = home / "nginx" / "conf" / "snippets" / "vpn.conf"
    _write(
        home,
        "nginx/conf/snippets/vpn.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    _write(home, "nginx/conf/nginx.conf", f"include {snippet};\n")
    monkeypatch.chdir(home)
    status, detail = _results(Path("."))[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    missing = home / "nginx" / "conf" / "snippets" / "missing.conf"
    _write(home, "nginx/conf/nginx.conf", f"include {missing};\n")
    status, detail = _results(Path("."))[CHECK_VPN_NETWORKS]
    assert status == "fail" and "cannot be read" in detail and "snippets/missing.conf" in detail


def test_an_nginx_include_inside_a_server_block_supplies_the_allow_list(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    include snippets/vpn-allow.conf;\n    deny all;\n}\n",
    )
    _write(
        home,
        "nginx/conf/snippets/vpn-allow.conf",
        "allow 192.0.2.0/24;\nallow 198.51.100.0/24;\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_subnet_inherits_a_global_or_shared_network_vpn_route(tmp_path: Path) -> None:
    home = _home(tmp_path)
    route = "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        + route
        + "subnet 192.0.2.0 netmask 255.255.255.0 {\n}\nhost site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    home = _home(tmp_path / "shared")
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        "shared-network lan {\n"
        + route
        + "subnet 192.0.2.0 netmask 255.255.255.0 {\n}\n}\nhost site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_global_vpn_route_written_after_the_subnet_still_counts(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        "subnet 192.0.2.0 netmask 255.255.255.0 {\n}\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_more_specific_vpn_route_via_the_wrong_gateway_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace(
            "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;",
            "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32, "
            "32, 198, 51, 100, 7, 192, 0, 2, 1;",
        )
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "192.0.2.1" in detail


def test_a_tied_vpn_route_via_the_wrong_gateway_fails_in_either_order(tmp_path: Path) -> None:
    home = _home(tmp_path)
    good_then_bad = (
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32, 24, 198, 51, 100, 192, 0, 2, 99;"
    )
    bad_then_good = (
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 99, 24, 198, 51, 100, 192, 0, 2, 32;"
    )
    for routes in (good_then_bad, bad_then_good):
        (home / "dhcp" / "dhcpd.conf").write_text(
            DHCP4.replace(
                "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;",
                routes,
            )
        )
        status, detail = _results(home)[CHECK_VPN_NETWORKS]
        assert status == "fail" and "192.0.2.99" in detail, detail


def test_an_unclosed_dhcp_subnet_fails_the_vpn_route_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4.replace("}\nhost site-0", "host site-0", 1))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "unbalanced" in detail


def test_a_hostname_fixed_address_on_another_host_does_not_fail_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4 + "host printer {\nfixed-address printer.example.test;\n}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_dhcp_include_fails_the_vpn_route_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text('include "/etc/dhcp/extra.conf";\n' + DHCP4)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "include" in detail


def test_nginx_deny_before_allow_does_not_permit_the_vpn_network(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    deny all;\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_an_nginx_deny_split_across_lines_still_restricts(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    deny\n    all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_an_extra_nginx_brace_fails_without_crashing(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/nginx.conf", NGINX + "}\nallow 192.0.2.0/24;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "nginx/conf/nginx.conf" in detail


def test_a_one_line_nginx_deny_block_is_checked(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/nginx.conf", "server { deny all; }\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_hash_inside_single_quotes_does_not_hide_the_next_nginx_allow(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    set $note 'foo#bar';\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_server_allow_list_overrides_an_http_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "http {\n    deny all;\n    server {\n        allow 192.0.2.0/24;\n"
        "        allow 198.51.100.0/24;\n        deny all;\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_location_allow_list_replaces_a_server_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    deny all;\n    location / {\n        allow 192.0.2.0/24;\n"
        "        allow 198.51.100.0/24;\n        deny all;\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    deny all;\n    location / {\n        allow 192.0.2.0/24;\n"
        "        allow 198.51.100.0/24;\n        deny all;\n    }\n    location /admin {\n"
        "        root /srv/admin;\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    deny all;\n    location /public {\n        allow 192.0.2.0/24;\n"
        "        allow 198.51.100.0/24;\n        deny all;\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_an_openvpn_config_include_fails_the_vpn_network_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        "config shared.conf\n" + VPN,
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "config directive" in detail


def test_a_vpn_route_via_a_management_reservation_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace("192, 0, 2, 32", "192, 0, 2, 40") + "host site-mgmt {\nfixed-address 192.0.2.40;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "192.0.2.40" in detail


def test_a_vpn_route_in_a_host_block_is_not_guessed(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace(
            "host site-0 {\nfixed-address 192.0.2.32;\n}\n",
            "host site-0 {\nfixed-address 192.0.2.32;\n"
            "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n}\n",
        )
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "host block" in detail


def test_adding_a_vpn_network_without_the_other_files_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "openvpn-clients-servers/server-at-site/b-server.conf",
        VPN.replace("198.51.100.0", "203.0.113.0"),
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "203.0.113.0/24" in detail
    assert "nginx/conf/nginx.conf" in detail and "mynetworks" in detail and "allow_from" in detail


def test_quoted_nginx_allow_and_deny_are_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        'server {\n    allow "192.0.2.0/24";\n    allow "198.51.100.0/24";\n    deny "all";\n}\n',
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_client_openvpn_config_include_does_not_fail_the_vpn_network_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/laptop/client.conf", "client\nconfig shared.conf\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_nginx_deny_separated_by_a_tab_still_restricts(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/nginx.conf", "server {\n    allow 192.0.2.0/24;\n    deny\tall;\n}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_an_nginx_unix_access_rule_does_not_fail_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    allow unix:;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_unix_only_nginx_access_list_replaces_an_inherited_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/nginx.conf", "http {\n    deny all;\n    server {\n        allow unix:;\n    }\n}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_nginx_deny_written_after_a_child_block_still_restricts(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "http {\n    server {\n        location / {\n            root /srv/www;\n        }\n    }\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    location / {\n        deny all;\n    }\n    allow 192.0.2.0/24;\n"
        "    allow 198.51.100.0/24;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_server_allow_written_after_a_location_replaces_an_http_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "http {\n    deny all;\n    server {\n        location / {\n            root /srv/www;\n        }\n"
        "        allow 192.0.2.0/24;\n        allow 198.51.100.0/24;\n        deny all;\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_unreadable_nginx_include_directory_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _home(tmp_path)
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "vpn.conf").write_text("allow 192.0.2.0/24;\nallow 198.51.100.0/24;\ndeny all;\n")
    _write(home, "nginx/conf/nginx.conf", "include snippets/*.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    real_iterdir = Path.iterdir

    def unreadable(self: Path) -> Iterator[Path]:
        if self == snippets:
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", unreadable)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "cannot be examined" in detail and "snippets/*.conf" in detail
    monkeypatch.undo()
    vhosts = home / "nginx" / "conf" / "vhosts"
    _write(home, "nginx/conf/vhosts/one/access.conf", "allow 192.0.2.0/24;\nallow 198.51.100.0/24;\ndeny all;\n")
    _write(home, "nginx/conf/nginx.conf", "include vhosts/*/access.conf;\n")

    def unreadable_parent(self: Path) -> Iterator[Path]:
        if self == vhosts:
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", unreadable_parent)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "cannot be examined" in detail and "vhosts/*/access.conf" in detail


def test_a_parent_wildcard_nginx_include_is_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/vhosts/one/access.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    _write(home, "nginx/conf/nginx.conf", "include vhosts/*/access.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(
        home,
        "nginx/conf/vhosts/one/access.conf",
        "server {\n    allow 192.0.2.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_an_unmatched_nginx_wildcard_include_is_left_alone(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/nginx.conf", NGINX + "include optional/*.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    (home / "nginx" / "conf" / "optional").mkdir()
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(home, "nginx/conf/vhosts/one/other.conf", "deny all;\n")
    _write(home, "nginx/conf/nginx.conf", NGINX + "include vhosts/*/access.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_nginx_wildcard_include_outside_the_checkout_is_left_alone(tmp_path: Path) -> None:
    home = _home(tmp_path / "checkout")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "deny.conf").write_text("deny all;\n")
    _write(home, "nginx/conf/nginx.conf", NGINX + f"include {outside}/*.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_nginx_braced_variable_is_not_a_configuration_block(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n"
        "    set $backend http://${host};\n    return 301 https://${host}$request_uri;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_limit_except_deny_of_the_vpn_network_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n"
        "    location / {\n        limit_except GET {\n            deny all;\n        }\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_comma_separated_fixed_address_is_a_vpn_gateway(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace("fixed-address 192.0.2.32;", "fixed-address 192.0.2.32, 192.0.2.33;").replace(
            "192, 0, 2, 32", "192, 0, 2, 33"
        )
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_hostname_fixed_address_on_the_vpn_host_is_resolved(tmp_path: Path) -> None:
    home = _home(tmp_path)
    zones = (home / "dns" / "zones.yml").read_text()
    (home / "dns" / "zones.yml").write_text(
        zones.replace(
            "    smtp.lan.example.test:\n",
            "    site.lan.example.test:\n    - a:\n        content: 192.0.2.32\n        ttl: 3600\n"
            "    smtp.lan.example.test:\n",
        )
    )
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace("fixed-address 192.0.2.32;", "fixed-address site.lan.example.test;")
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_uppercase_dhcp_keywords_are_read_for_the_vpn_route(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        "OPTION RFC3442-CLASSLESS-STATIC-ROUTES CODE 121 = ARRAY OF INTEGER 8;\n"
        "SUBNET 192.0.2.0 NETMASK 255.255.255.0 {\n"
        "OPTION RFC3442-CLASSLESS-STATIC-ROUTES 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "}\n"
        "HOST site-0 {\n"
        "FIXED-ADDRESS 192.0.2.32;\n"
        "}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_less_specific_overlapping_route_does_not_fail_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace(
            "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;",
            "option rfc3442-classless-static-routes 16, 198, 51, 192, 0, 2, 1, 24, 198, 51, 100, 192, 0, 2, 32;",
        )
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_extra_dhcp_brace_fails_the_vpn_route_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4 + "}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "unbalanced" in detail


def test_complementary_vpn_routes_via_the_vpn_host_pass(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace(
            "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;",
            "option rfc3442-classless-static-routes 25, 198, 51, 100, 0, 192, 0, 2, 32, "
            "25, 198, 51, 100, 128, 192, 0, 2, 32;",
        )
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_non_ascii_digit_in_a_vpn_route_list_fails_the_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace("24, 198, 51, 100, 192, 0, 2, 32", "24, 198, 51, 100, 192, 0, 2, 3²")
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "RFC 3442" in detail


def test_a_path_under_an_unsearchable_directory_exists_as_far_as_the_check_is_concerned(tmp_path: Path) -> None:
    import os

    import pytest

    from app.infra_hosts import _exists

    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "dhcpd6.conf").write_text("x")
    locked.chmod(0)
    try:
        if os.access(locked, os.X_OK):
            pytest.skip("this account can search a mode 000 directory (running as root?)")
        assert _exists(locked / "dhcpd6.conf") is True
    finally:
        locked.chmod(0o700)
    assert _exists(tmp_path / "missing.conf") is False
    assert _exists(tmp_path / "locked" / "dhcpd6.conf") is True
    assert _exists(tmp_path / "locked" / "dhcpd6.conf" / "below") is False  # under a file: not there


def test_a_deep_inet_protocols_chain_is_still_resolved(tmp_path: Path) -> None:
    home = _home(tmp_path)
    chain = "inet_protocols = $p1\n" + "".join(f"p{i} = $p{i + 1}\n" for i in range(1, 9)) + "p9 = all\n"
    for host in ("alpha", "beta"):
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4\n", "") + chain,
        )
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "does not cover 2001:db8:1::/64" in detail


def test_a_cyclic_inet_protocols_is_assumed_to_allow_ipv6(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = $a\na = $b\nb = $a")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "does not cover 2001:db8:1::/64" in detail


def test_a_globally_routed_dhcpv6_network_may_be_trusted_exactly_but_not_widened(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd6.conf").write_text("subnet6 2606:4700:77::/64 { }\n")
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            text.replace("198.51.100.0/24", "198.51.100.0/24, [2606:4700:77::]/64"),
        )
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "ok", detail
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            text.replace("198.51.100.0/24", "198.51.100.0/24, [2606:4700::]/32"),
        )
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "public address space" in detail


def test_an_include_in_dhcpd6_conf_means_the_ipv6_networks_are_not_all_known(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd6.conf").write_text('include "/etc/dhcp/more6.conf";\n')
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = all")
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            text.replace("198.51.100.0/24", "198.51.100.0/24, [fd00:9::]/64"),
        )
    results = _results(home)
    assert results[CHECK_RELAYS][0] == "fail" and "include statement" in results[CHECK_RELAYS][1]
    assert results[CHECK_CHRONY][0] == "fail" and "include statement" in results[CHECK_CHRONY][1]


def test_a_value_that_doubles_on_every_pass_is_cut_off_and_treated_as_unresolved(tmp_path: Path) -> None:
    home = _home(tmp_path)
    chain = "inet_protocols = $a\na = $a$a\n"
    for host in ("alpha", "beta"):
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4\n", "") + chain,
        )
    status, detail = _results(home)[CHECK_RELAYS]  # returns, and does not hang or exhaust memory
    assert status == "fail"


def test_a_hidden_nginx_include_is_read_only_when_the_pattern_asks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/snippets/.disabled.conf", "server {\n    deny all;\n}\n")
    _write(home, "nginx/conf/nginx.conf", NGINX + "include snippets/*.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(home, "nginx/conf/nginx.conf", NGINX + "include snippets/.disabled.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/vhosts/.secret/access.conf",
        "server {\n    deny all;\n}\n",
    )
    _write(
        home,
        "nginx/conf/vhosts/one/access.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    _write(home, "nginx/conf/nginx.conf", "include vhosts/*/access.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_escaped_nginx_quote_does_not_expose_an_allow(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        'server {\n    set $note "x\\"; allow 198.51.100.0/24; ignored \\"y";\n    deny all;\n}\n',
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        'server {\n    allow 192.0.2.0/24; set $note "x\\"#"; allow 198.51.100.0/24; deny all;\n}\n',
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_ipv6_only_relay_is_not_required_to_trust_an_ipv4_vpn_network(tmp_path: Path) -> None:
    home = _home(tmp_path)
    for host in ("alpha", "beta"):
        text = MAIN_CF.replace("HOST", host).replace("inet_protocols = ipv4", "inet_protocols = ipv6")
        _write(home, f"postfix/{host}/etc/postfix/main.cf", text.replace(", 198.51.100.0/24", ""))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    text = MAIN_CF.replace("HOST", "alpha").replace(", 198.51.100.0/24", "")
    _write(home, "postfix/alpha/etc/postfix/main.cf", text)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "postfix/alpha" in detail and "198.51.100.0/24" in detail


def test_a_classless_route_expression_assignment_is_rejected(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "option rfc3442-classless-static-routes = concat(24, 198, 51, 100, 192, 0, 2, 99);\n"
        "subnet 192.0.2.0 netmask 255.255.255.0 {\n}\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "expression" in detail
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "option rfc3442-classless-static-routes=concat(24, 198, 51, 100, 192, 0, 2, 99);\n"
        "subnet 192.0.2.0 netmask 255.255.255.0 {\n}\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "expression" in detail


def test_a_classless_route_name_bound_to_another_option_code_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4.replace("code 121", "code 249"))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "option 121" in detail
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace("option rfc3442-classless-static-routes code 121 = array of integer 8;\n", "")
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "option 121" in detail
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace(
            "option rfc3442-classless-static-routes code 121 = array of integer 8;\n",
            "",
        )
        + "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "option 121" in detail


def test_a_vpn_gateway_outside_the_client_subnet_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "subnet 192.0.2.0 netmask 255.255.255.0 {\n}\n"
        "subnet 203.0.113.0 netmask 255.255.255.0 {\n}\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "203.0.113.0" in detail and "on that subnet" in detail


def test_a_hash_inside_an_nginx_token_does_not_hide_a_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note foo#bar;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note foo#bar; deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note foo#bar; allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_unsearchable_nginx_wildcard_directory_fails_the_vpn_check(tmp_path: Path) -> None:
    import os

    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/vhosts/one/access.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    locked = home / "nginx" / "conf" / "vhosts" / "two"
    locked.mkdir()
    (locked / "access.conf").write_text("server {\n    deny all;\n}\n")
    _write(home, "nginx/conf/nginx.conf", "include vhosts/*/access.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK) and os.access(locked, os.X_OK):
            pytest.skip("this account can search a mode 000 directory (running as root?)")
        status, detail = _results(home)[CHECK_VPN_NETWORKS]
        assert status == "fail" and ("cannot be listed" in detail or "cannot be examined" in detail)
    finally:
        locked.chmod(0o700)


def test_an_unsearchable_openvpn_server_directory_fails_both_vpn_checks(tmp_path: Path) -> None:
    import os

    home = _home(tmp_path)
    locked = home / "openvpn-clients-servers" / "server-at-other"
    locked.mkdir()
    (locked / "b-client.conf").write_text("client\nremote vpn.example.test 1194\n")
    results = _results(home)
    assert results[CHECK_VPN][0] == "ok", results[CHECK_VPN][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK) and os.access(locked, os.X_OK):
            pytest.skip("this account can search a mode 000 directory (running as root?)")
        results = _results(home)
        assert results[CHECK_VPN][0] == "fail" and "cannot be listed" in results[CHECK_VPN][1]
        assert results[CHECK_VPN_NETWORKS][0] == "fail" and "cannot be listed" in results[CHECK_VPN_NETWORKS][1]
    finally:
        locked.chmod(0o700)


def test_an_unsearchable_postfix_directory_fails_the_vpn_network_check(tmp_path: Path) -> None:
    import os

    home = _home(tmp_path)
    locked = home / "postfix" / "alpha"
    locked.chmod(0)
    try:
        if os.access(locked, os.X_OK):
            pytest.skip("this account can search a mode 000 directory (running as root?)")
        status, detail = _results(home)[CHECK_VPN_NETWORKS]
        assert status == "fail" and "postfix/alpha" in detail and "cannot be examined" in detail
    finally:
        locked.chmod(0o700)


def test_a_dangling_nginx_include_symlink_fails_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "gone.conf").symlink_to("missing.conf")
    _write(home, "nginx/conf/nginx.conf", NGINX + "include snippets/*.conf;\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "cannot be read" in detail


def test_a_multiline_nginx_quote_does_not_hide_a_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        'server {\n    allow 192.0.2.0/24;\n    set $note "first\nsecond"; # banner\n    deny all;\n}\n',
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_quote_inside_an_nginx_token_does_not_hide_a_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n"
        "    allow 192.0.2.0/24;\n"
        "    allow 198.51.100.0/24;\n"
        "    add_header X-Note it's;\n"
        "    deny all;\n"
        "}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        'server {\n    allow 192.0.2.0/24;\n    set $note foo"bar;\n    deny all;\n}\n',
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_newline_starts_an_nginx_comment_after_a_continued_directive(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow\n# the VPN network\n    198.51.100.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_bracket_in_the_checkout_path_does_not_hide_an_nginx_include(tmp_path: Path) -> None:
    root = tmp_path / "home[1]"
    root.mkdir()
    home = _home(root)
    _write(home, "nginx/conf/snippets/deny.conf", "deny all;\n")
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    include snippets/*.conf;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_classless_route_declaration_may_omit_spaces_around_equals(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4.replace("code 121 = array", "code 121=array"))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_non_ascii_classless_route_option_code_fails_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4.replace("code 121", "code 12²"))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "option 121" in detail


def test_a_server_bridge_pool_needs_no_classless_route(tmp_path: Path) -> None:
    home = _home(tmp_path)
    bridge = "server-bridge 192.0.2.1 255.255.255.0 192.0.2.100 192.0.2.200\n" + "\n".join(VPN.splitlines()[1:]) + "\n"
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", bridge)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/25;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "192.0.2." in detail


def test_a_server_bridge_without_a_client_pool_fails_the_vpn_network_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", "server-bridge\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "client pool" in detail


def test_a_quoted_nginx_deny_directive_is_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/nginx.conf", 'server {\n    "deny" all;\n}\n')
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        'server {\n    "allow" 192.0.2.0/24;\n    "allow" 198.51.100.0/24;\n    "deny" all;\n}\n',
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_an_openvpn_client_config_does_not_fail_the_vpn_network_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "openvpn-clients-servers/server-at-site/client.conf", "client\nconfig shared.conf\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_non_list_domains_value_does_not_abort_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dns" / "zones.yml").write_text("domains: 1\n")
    (home / "dhcp" / "dhcpd.conf").write_text(
        DHCP4.replace("fixed-address 192.0.2.32;", "fixed-address site.lan.example.test;")
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "site" in detail


def test_a_main_cf_that_is_not_a_file_fails_the_vpn_network_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    main_cf = home / "postfix" / "alpha" / "etc" / "postfix" / "main.cf"
    main_cf.unlink()
    main_cf.mkdir()
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "main.cf" in detail and "cannot be read" in detail


def test_a_file_beside_a_wildcard_include_directory_is_skipped(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "nginx/conf/vhosts/README", "not a vhost\n")
    _write(
        home,
        "nginx/conf/vhosts/a/site.conf",
        "allow 192.0.2.0/24;\nallow 198.51.100.0/24;\ndeny all;\n",
    )
    _write(home, "nginx/conf/nginx.conf", "server {\n    include vhosts/*/*.conf;\n}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_dangling_openvpn_config_symlink_fails_both_vpn_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    conf = home / "openvpn-clients-servers" / "server-at-site" / "a-server.conf"
    conf.unlink()
    conf.symlink_to("missing.conf")
    results = _results(home)
    for check in (CHECK_VPN, CHECK_VPN_NETWORKS):
        status, detail = results[check]
        assert status == "fail" and "a-server.conf" in detail and "cannot be read" in detail


def test_a_server_bridge_trailing_comment_is_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    pool = "server-bridge 192.0.2.1 255.255.255.0 192.0.2.100 192.0.2.200"
    rest = "\n".join(VPN.splitlines()[1:])
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", f"{pool} # LAN pool\n{rest}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", f"{pool} ; LAN pool\n{rest}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    glued = "server-bridge 192.0.2.1 255.255.255.0 192.0.2.100 192.0.2.200#LAN"
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", f"{glued}\n{rest}\n")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "server-bridge pool" in detail


def test_an_nginx_entry_symlink_outside_the_checkout_fails_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path / "home")
    outside = tmp_path / "outside.conf"
    outside.write_text("server {\n    deny all;\n}\n")
    entry = home / "nginx" / "conf" / "nginx.conf"
    entry.unlink()
    entry.symlink_to(outside)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "outside the checkout" in detail
    entry.unlink()
    (home / "nginx" / "conf" / "real.conf").write_text(NGINX)
    entry.symlink_to("real.conf")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_bridge_only_vpn_does_not_require_the_classless_route_binding(tmp_path: Path) -> None:
    home = _home(tmp_path)
    bridge = "server-bridge 192.0.2.1 255.255.255.0 192.0.2.100 192.0.2.200\n" + "\n".join(VPN.splitlines()[1:]) + "\n"
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", bridge)
    (home / "dhcp" / "dhcpd.conf").write_text(DHCP4.replace("code 121", "code 249"))
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", VPN)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "option 121" in detail


def test_an_escaped_nginx_space_does_not_hide_a_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note x\\ #tag;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_an_escaped_nginx_brace_does_not_unbalance_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    set $note x\\{y;\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    set $note x\\{y;\n    allow 192.0.2.0/24;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_hash_after_a_braced_nginx_variable_does_not_hide_a_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note ${host}#tag; deny all;\n    root /srv/www;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_hash_after_an_nginx_block_close_is_a_comment(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}#tail\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_bridge_pool_in_the_recursor_passes_the_vpn_push_check(tmp_path: Path) -> None:
    import ipaddress

    home = _home(tmp_path)
    bridge = "server-bridge 192.0.2.1 255.255.255.0 192.0.2.100 192.0.2.200\n" + "\n".join(VPN.splitlines()[1:]) + "\n"
    _write(home, "openvpn-clients-servers/server-at-site/a-server.conf", bridge)
    pool = list(
        ipaddress.summarize_address_range(ipaddress.IPv4Address("192.0.2.100"), ipaddress.IPv4Address("192.0.2.200"))
    )
    allows = "".join(f"    - {network}\n" for network in pool)
    _write(home, "dns/recursor.yml", "incoming:\n  allow_from:\n" + allows)
    nginx = "server {\n" + "".join(f"    allow {network};\n" for network in pool) + "    deny all;\n}\n"
    _write(home, "nginx/conf/nginx.conf", nginx)
    networks = ", ".join(str(network) for network in pool)
    for host in ("alpha", "beta"):
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            "myhostname = host.example.test\ninet_protocols = ipv4\n"
            f"mynetworks = 127.0.0.0/8, {networks}\nrelayhost = [mail.example.test]:587\n",
        )
    results = _results(home)
    assert results[CHECK_VPN][0] == "ok", results[CHECK_VPN][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]


def test_an_nginx_include_symlink_loop_fails_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    conf = home / "nginx" / "conf"
    (conf / "loop-a.conf").symlink_to("loop-b.conf")
    (conf / "loop-b.conf").symlink_to("loop-a.conf")
    _write(home, "nginx/conf/nginx.conf", "include loop-a.conf;\n" + NGINX)
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    # Python 3.12 raises on the loop (`cannot be resolved`); 3.13+ may not, and walk fails as `cannot be read`.
    assert status == "fail" and ("cannot be resolved" in detail or "cannot be read" in detail)


def test_a_trailing_nginx_backslash_keeps_the_next_line_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note x\\\n#tag; deny all;\n    root /srv/www;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_trailing_nginx_backslash_with_spaces_keeps_allow_inside_a_string(tmp_path: Path) -> None:
    home = _home(tmp_path)
    # Trailing spaces after `\` must stay: trimming would end the line on `\`, join the next line with a
    # single space, and let that backslash eat the space so the opening quote never starts — turning the
    # `allow` that belongs inside the log_format string into an access rule before `deny all`.
    _write(
        home,
        "nginx/conf/nginx.conf",
        "http {\n"
        "    log_format example prefix\\   \n"
        '"\n'
        "allow 198.51.100.0/24;\n"
        '";\n'
        "    deny all;\n"
        "    server {\n"
        "    }\n"
        "}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_whitespace_after_an_nginx_statement_does_not_leave_it_unfinished(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    deny all;\n}  \n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_map_lookup_named_deny_is_not_an_access_rule(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "map $arg_action $is_denied {\n    default 0;\n    deny 1;\n}\n" + NGINX,
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_a_posix_nginx_include_class_still_reads_a_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "a.conf").write_text("deny all;\n")
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    include snippets/[[:alpha:]]*.conf;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_posix_nginx_include_negation_still_reads_a_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "a.conf").write_text("deny all;\n")
    (snippets / "x.conf").write_text("allow 192.0.2.0/24;\n")
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    include snippets/[^x].conf;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_dangling_openvpn_server_directory_fails_both_vpn_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "openvpn-clients-servers" / "server-at-other").symlink_to("missing-dir")
    results = _results(home)
    for check in (CHECK_VPN, CHECK_VPN_NETWORKS):
        status, detail = results[check]
        assert status == "fail" and "server-at-other" in detail and "cannot be listed" in detail


def test_a_globally_routed_vpn_prefix_may_be_trusted_exactly_but_not_widened(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        VPN + "server-ipv6 3fff:1234::/48\n",
    )
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n    allow 3fff:1234::/48;\n    deny all;\n}\n",
    )
    _write(
        home,
        "dns/recursor.yml",
        "incoming:\n  allow_from:\n    - 192.0.2.0/24\n    - 198.51.100.0/24\n    - 3fff:1234::/48\n",
    )
    for host in ("alpha", "beta"):
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            "myhostname = host.example.test\ninet_protocols = all\n"
            "mynetworks = 127.0.0.0/8, 192.0.2.0/24, 198.51.100.0/24, [::1]/128, 2001:db8:1::/64, 3fff:1234::/48\n"
            "relayhost = [mail.example.test]:587\n",
        )
    results = _results(home)
    assert results[CHECK_RELAYS][0] == "ok", results[CHECK_RELAYS][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]
    for host in ("alpha", "beta"):
        _write(
            home,
            f"postfix/{host}/etc/postfix/main.cf",
            "myhostname = host.example.test\ninet_protocols = all\n"
            "mynetworks = 127.0.0.0/8, 192.0.2.0/24, 198.51.100.0/24, [::1]/128, 2001:db8:1::/64, 3fff:1234::/31\n"
            "relayhost = [mail.example.test]:587\n",
        )
    status, detail = _results(home)[CHECK_RELAYS]
    assert status == "fail" and "public address space" in detail


def _remove_tree(path: Path) -> None:
    for child in sorted(path.rglob("*"), reverse=True):
        if child.is_file() or child.is_symlink():
            child.unlink()
        elif child.is_dir():
            child.rmdir()
    path.rmdir()


def test_an_escaped_nginx_newline_before_a_semicolon_keeps_the_deny(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note x\\\n; deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_brace_inside_an_nginx_token_does_not_invent_an_allow(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "http {\n    log_format example x} allow 198.51.100.0/24;\n    deny all;\n    server {\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    set $note x}#; deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_wildcard_nginx_include_that_matches_a_directory_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "broken.conf").mkdir()
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n"
        "    include snippets/*.conf;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "snippets/*.conf" in detail and "cannot be read" in detail


def test_a_dangling_openvpn_server_root_fails_both_vpn_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    root = home / "openvpn-clients-servers"
    _remove_tree(root)
    root.symlink_to("missing-openvpn")
    results = _results(home)
    for check in (CHECK_VPN, CHECK_VPN_NETWORKS):
        status, detail = results[check]
        assert status == "fail" and "openvpn-clients-servers" in detail and "cannot be listed" in detail


def test_nginx_include_matching_loads_fnmatch_once(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes.util

    from app.infra_hosts import _nginx_fnmatch, _nginx_name_matches

    _nginx_fnmatch.cache_clear()
    calls = {"count": 0}
    real = ctypes.util.find_library

    def counted(name: str) -> str | None:
        calls["count"] += 1
        return real(name)

    monkeypatch.setattr(ctypes.util, "find_library", counted)
    assert _nginx_name_matches("a.conf", "*.conf")
    assert _nginx_name_matches("b.conf", "*.conf")
    assert calls["count"] == 1


def test_a_dangling_postfix_symlink_fails_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    main_cf = home / "postfix" / "alpha" / "etc" / "postfix" / "main.cf"
    main_cf.unlink()
    main_cf.symlink_to("missing-main.cf")
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "main.cf" in detail and "cannot be examined" in detail

    home = _home(tmp_path / "host")
    host = home / "postfix" / "alpha"
    _remove_tree(host)
    host.symlink_to("missing-alpha")
    results = _results(home)
    assert results[CHECK_VPN_NETWORKS][0] == "fail" and "postfix/alpha" in results[CHECK_VPN_NETWORKS][1]
    assert results[CHECK_RELAYS][0] == "fail" and "postfix/alpha" in results[CHECK_RELAYS][1]

    home = _home(tmp_path / "root")
    root = home / "postfix"
    _remove_tree(root)
    root.symlink_to("missing-postfix")
    results = _results(home)
    assert results[CHECK_VPN_NETWORKS][0] == "fail" and "postfix cannot be listed" in results[CHECK_VPN_NETWORKS][1]
    assert results[CHECK_RELAYS][0] == "fail" and "postfix cannot be listed" in results[CHECK_RELAYS][1]


def test_a_stream_deny_inherited_by_a_stream_server_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        NGINX + "stream {\n    deny all;\n    server {\n        listen 853;\n    }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_dangling_postfix_entry_without_a_hosts_directory_is_left_alone(tmp_path: Path) -> None:
    home = _home(tmp_path)
    old = home / "postfix" / "old"
    old.mkdir()
    _remove_tree(old)
    old.symlink_to("missing-old")
    results = _results(home)
    assert results[CHECK_RELAYS][0] == "ok", results[CHECK_RELAYS][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]


def test_a_classless_route_statement_without_a_semicolon_is_not_accepted(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8\n"
        "option domain-name-servers 192.0.2.10, 192.0.2.20;\n"
        'option domain-search "lan.example.test", "example.test";\n'
        "subnet 192.0.2.0 netmask 255.255.255.0 {\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "}\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "option 121" in detail
    home = _home(tmp_path / "route")
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        "option domain-name-servers 192.0.2.10, 192.0.2.20;\n"
        "subnet 192.0.2.0 netmask 255.255.255.0 { }\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "classless route" in detail


def test_unreadable_openvpn_inputs_fail_when_dhcp_is_unreadable(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").unlink()
    root = home / "openvpn-clients-servers"
    _remove_tree(root)
    root.symlink_to("missing-openvpn")
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "openvpn-clients-servers" in detail and "dhcp/dhcpd.conf" in detail


def test_a_server_bridge_without_a_client_pool_fails_the_push_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        "server-bridge 203.0.113.1 255.255.255.0\n" + "\n".join(VPN.splitlines()[1:]) + "\n",
    )
    status, detail = _results(home)[CHECK_VPN]
    assert status == "fail" and "no client pool" in detail
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "no client pool" in detail


def test_an_oversized_classless_route_token_is_a_parse_problem(tmp_path: Path) -> None:
    home = _home(tmp_path)
    huge = "9" * 4301
    (home / "dhcp" / "dhcpd.conf").write_text(
        f"option rfc3442-classless-static-routes code {huge} = array of integer 8;\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "subnet 192.0.2.0 netmask 255.255.255.0 { }\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "option 121" in detail
    home = _home(tmp_path / "value")
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        f"option rfc3442-classless-static-routes {huge};\n"
        "subnet 192.0.2.0 netmask 255.255.255.0 { }\n"
        "host site-0 {\nfixed-address 192.0.2.32;\n}\n"
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "RFC 3442" in detail


def test_a_wildcard_nginx_include_does_not_list_outside_the_checkout(tmp_path: Path) -> None:
    home = _home(tmp_path / "home")
    outside = tmp_path / "outside-snippets"
    outside.mkdir()
    (outside / "secret.conf").write_text("deny all;\n")
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "escape").symlink_to(outside)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    include snippets/escape/*.conf;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail
    assert not outside.resolve().is_relative_to(home.resolve())


def test_inherited_location_access_lists_are_not_reported_again(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    deny all;\n"
        "    location /a { }\n    location /b { }\n    location /c { }\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and detail.count("198.51.100.0/24") == 1
    assert "line 4" not in detail and "line 5" not in detail and "line 6" not in detail


def test_an_intermediate_postfix_path_that_cannot_be_examined_fails_both_relay_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    chain = home / "postfix" / "alpha" / "etc" / "postfix"
    _remove_tree(chain)
    chain.symlink_to("missing-dir")
    results = _results(home)
    for check in (CHECK_RELAYS, CHECK_VPN_NETWORKS):
        status, detail = results[check]
        assert status == "fail" and "postfix/alpha/etc/postfix" in detail and "cannot be examined" in detail

    home = _home(tmp_path / "etc-file")
    etc = home / "postfix" / "alpha" / "etc"
    _remove_tree(etc)
    etc.write_text("not a directory\n")
    results = _results(home)
    for check in (CHECK_RELAYS, CHECK_VPN_NETWORKS):
        status, detail = results[check]
        assert status == "fail" and "postfix/alpha/etc" in detail and "cannot be examined" in detail


def test_relays_agree_skips_the_same_hidden_postfix_hosts_as_vpn_networks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(home, "hosts/.old/chrony/home.conf", "allow 192.0.2.0/24\n")
    _write(
        home,
        "postfix/.old/etc/postfix/main.cf",
        MAIN_CF.replace("HOST", "old").replace(
            "mynetworks = 127.0.0.0/8, 192.0.2.0/24, 198.51.100.0/24",
            "mynetworks = 127.0.0.0/8",
        ),
    )
    results = _results(home)
    assert results[CHECK_RELAYS][0] == "ok", results[CHECK_RELAYS][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]


def test_a_server_at_path_that_is_a_file_fails_both_vpn_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    site = home / "openvpn-clients-servers" / "server-at-site"
    _remove_tree(site)
    site.write_text("not a directory\n")
    results = _results(home)
    for check in (CHECK_VPN, CHECK_VPN_NETWORKS):
        status, detail = results[check]
        assert status == "fail" and "server-at-site" in detail and "cannot be listed" in detail


def test_a_quoted_dhcp_host_name_matches_the_vpn_gateway(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "dhcp" / "dhcpd.conf").write_text(
        "option rfc3442-classless-static-routes code 121 = array of integer 8;\n"
        "option domain-name-servers 192.0.2.10, 192.0.2.20;\n"
        'option domain-search "lan.example.test", "example.test";\n'
        "subnet 192.0.2.0 netmask 255.255.255.0 {\n"
        "option rfc3442-classless-static-routes 24, 198, 51, 100, 192, 0, 2, 32;\n"
        "}\n"
        'host "site-0" {\nfixed-address 192.0.2.32;\n}\n'
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "ok", detail


def test_quoted_openvpn_server_tokens_are_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    pushes = "\n".join(VPN.splitlines()[1:]) + "\n"
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        f'"server" 198.51.100.0 255.255.255.0\n{pushes}',
    )
    results = _results(home)
    assert results[CHECK_VPN][0] == "ok", results[CHECK_VPN][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]

    home = _home(tmp_path / "args")
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        f'server "198.51.100.0" "255.255.255.0"\n{pushes}',
    )
    results = _results(home)
    assert results[CHECK_VPN][0] == "ok", results[CHECK_VPN][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]

    home = _home(tmp_path / "push")
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        '"server" 198.51.100.0 255.255.255.0\n'
        '"push" "dhcp-option DNS 192.0.2.10"\n'
        '"push" "dhcp-option DNS 192.0.2.20"\n'
        '"push" "dhcp-option DOMAIN-SEARCH lan.example.test"\n'
        '"push" "dhcp-option DOMAIN-SEARCH example.test"\n',
    )
    results = _results(home)
    assert results[CHECK_VPN][0] == "ok", results[CHECK_VPN][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]

    home = _home(tmp_path / "adjacent")
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        f'server "198.51.100.0""255.255.255.0"\n{pushes}',
    )
    results = _results(home)
    assert results[CHECK_VPN][0] == "ok", results[CHECK_VPN][1]
    assert results[CHECK_VPN_NETWORKS][0] == "ok", results[CHECK_VPN_NETWORKS][1]


def test_an_empty_quoted_openvpn_server_argument_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    pushes = "\n".join(VPN.splitlines()[1:]) + "\n"
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        f'server "" 198.51.100.0 255.255.255.0\n{pushes}',
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "not a network" in detail


def test_a_second_server_bridge_without_a_pool_fails_both_vpn_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    pushes = "\n".join(VPN.splitlines()[1:]) + "\n"
    _write(
        home,
        "openvpn-clients-servers/server-at-site/a-server.conf",
        "server-bridge 192.0.2.1 255.255.255.0 192.0.2.100 192.0.2.200\nserver-bridge\n" + pushes,
    )
    results = _results(home)
    assert results[CHECK_VPN][0] == "fail" and "no client pool" in results[CHECK_VPN][1]
    assert results[CHECK_VPN_NETWORKS][0] == "fail" and "no client pool" in results[CHECK_VPN_NETWORKS][1]


def test_a_postfix_file_for_an_in_scope_host_fails_both_relay_checks(tmp_path: Path) -> None:
    home = _home(tmp_path)
    entry = home / "postfix" / "alpha"
    _remove_tree(entry)
    entry.write_text("not a directory\n")
    results = _results(home)
    for check in (CHECK_RELAYS, CHECK_VPN_NETWORKS):
        status, detail = results[check]
        assert status == "fail" and "postfix/alpha" in detail and "cannot be examined" in detail


def test_an_absolute_wildcard_nginx_include_inside_the_checkout_is_read(tmp_path: Path) -> None:
    home = _home(tmp_path)
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "deny.conf").write_text("deny all;\n")
    abs_pattern = str(snippets / "*.conf")
    _write(
        home,
        "nginx/conf/nginx.conf",
        f"server {{\n    allow 192.0.2.0/24;\n    include {abs_pattern};\n}}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "198.51.100.0/24" in detail


def test_a_wildcard_nginx_include_symlink_loop_fails_the_vpn_check(tmp_path: Path) -> None:
    home = _home(tmp_path)
    snippets = home / "nginx" / "conf" / "snippets"
    snippets.mkdir()
    (snippets / "loop.conf").symlink_to("loop.conf")
    _write(
        home,
        "nginx/conf/nginx.conf",
        "server {\n    allow 192.0.2.0/24;\n    allow 198.51.100.0/24;\n"
        "    include snippets/*.conf;\n    deny all;\n}\n",
    )
    status, detail = _results(home)[CHECK_VPN_NETWORKS]
    assert status == "fail" and "cannot be examined" in detail
