"""app.infra_catalog: the infrastructure services read from the served-config repository (#276)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.infra_catalog import (
    ROLE_DHCP4,
    ROLE_DHCP6,
    ROLE_DNS_AUTH,
    ROLE_DNS_RECURSOR,
    ROLE_NTP,
    ROLE_SMTP_RELAY,
    read_infra_catalog,
)
from tests.python.infra_fixtures import DHCP4, ZONES, make_home


def _by_role(catalog):
    return {service.role: service for service in catalog.services}


def test_every_role_is_read_from_the_declared_files(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path))
    assert catalog.problems == ()
    roles = _by_role(catalog)
    assert sorted(roles) == [ROLE_DHCP4, ROLE_DHCP6, ROLE_DNS_AUTH, ROLE_DNS_RECURSOR, ROLE_NTP, ROLE_SMTP_RELAY]
    assert roles[ROLE_DNS_AUTH].hosts == ("dns1.lan.example.test", "dns2.lan.example.test")
    assert roles[ROLE_DNS_AUTH].addresses == ("192.0.2.10", "192.0.2.20")
    assert roles[ROLE_DNS_RECURSOR].addresses == ("192.0.2.10", "192.0.2.20")
    assert roles[ROLE_NTP].addresses == ("192.0.2.10", "192.0.2.20")
    assert roles[ROLE_NTP].names == ("ntp.lan.example.test",)
    assert roles[ROLE_SMTP_RELAY].names == ("smtp.lan.example.test",)
    assert roles[ROLE_SMTP_RELAY].addresses == ("192.0.2.10", "192.0.2.20")


def test_a_commented_out_option_is_not_read(tmp_path: Path) -> None:
    roles = _by_role(read_infra_catalog(make_home(tmp_path)))
    assert "198.51.100.1" not in roles[ROLE_NTP].addresses


def test_dhcp_is_listed_without_hosts_or_addresses(tmp_path: Path) -> None:
    roles = _by_role(read_infra_catalog(make_home(tmp_path)))
    for role in (ROLE_DHCP4, ROLE_DHCP6):
        assert roles[role].addresses == () and roles[role].hosts == ()


def test_missing_zones_is_a_problem_and_the_dhcp_services_remain(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, zones=None))
    assert any("zones.yml" in problem for problem in catalog.problems)
    assert ROLE_DNS_AUTH not in _by_role(catalog)
    assert ROLE_SMTP_RELAY not in _by_role(catalog)
    assert _by_role(catalog)[ROLE_NTP].names == ()


def test_unparseable_zones_is_a_problem_naming_the_error_type_only(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, zones="domains: [unclosed\n"))
    assert len(catalog.problems) == 1
    assert "YAMLError" in catalog.problems[0] or "ParserError" in catalog.problems[0]
    assert "unclosed" not in catalog.problems[0]


def test_a_zones_file_that_is_not_a_mapping_is_a_problem(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, zones="- just\n- a list\n"))
    assert any("not a mapping" in problem for problem in catalog.problems)


def test_missing_dhcp_config_is_a_problem_and_dns_auth_remains(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=None, dhcp6=False))
    assert any("dhcpd.conf" in problem for problem in catalog.problems)
    assert sorted(_by_role(catalog)) == [ROLE_DNS_AUTH]


def test_no_domain_name_means_no_smtp_relay_and_no_ntp_name(tmp_path: Path) -> None:
    dhcp4 = "option ntp-servers 192.0.2.10;\n"
    roles = _by_role(read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4)))
    assert ROLE_SMTP_RELAY not in roles
    assert roles[ROLE_NTP].names == ()


def test_services_come_back_sorted_by_role(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path))
    assert [s.role for s in catalog.services] == sorted(s.role for s in catalog.services)


def test_a_delegation_to_a_name_outside_the_zones_is_not_a_dns_server_of_the_house(tmp_path: Path) -> None:
    zones = ZONES.replace(
        "    - ns:\n        content: dns1.lan.example.test.\n",
        "    - ns:\n        content: aaa.ns.provider.example.\n        ttl: 3600\n"
        "    - ns:\n        content: dns1.lan.example.test.\n",
    )
    auth = _by_role(read_infra_catalog(make_home(tmp_path, zones=zones)))[ROLE_DNS_AUTH]
    assert auth.hosts == ("dns1.lan.example.test", "dns2.lan.example.test")
    assert auth.names[0] == "dns1.lan.example.test"


def test_repeated_dhcp_options_are_all_read(tmp_path: Path) -> None:
    subnet = (
        "subnet 198.51.100.0 netmask 255.255.255.0 {\n"
        "  option ntp-servers 198.51.100.7;\n"
        "  option domain-name-servers 198.51.100.8;\n"
        "}\n"
    )
    dhcp4 = DHCP4 + subnet
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    roles = _by_role(catalog)
    assert catalog.problems == ()
    assert "198.51.100.7" in roles[ROLE_NTP].addresses and "192.0.2.10" in roles[ROLE_NTP].addresses
    assert "198.51.100.8" in roles[ROLE_DNS_RECURSOR].addresses and "192.0.2.20" in roles[ROLE_DNS_RECURSOR].addresses


def test_a_hostname_in_a_dhcp_option_is_a_problem_not_a_missing_service(tmp_path: Path) -> None:
    dhcp4 = 'option domain-name "lan.example.test";\noption ntp-servers ntp.lan.example.test, 192.0.2.10;\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    assert any("ntp.lan.example.test" in problem and "not an IPv4 address" in problem for problem in catalog.problems)
    assert "192.0.2.10" in _by_role(catalog)[ROLE_NTP].addresses


def test_a_dhcp_statement_without_its_semicolon_is_a_problem(tmp_path: Path) -> None:
    dhcp4 = 'option domain-name "lan.example.test";\noption ntp-servers 192.0.2.123\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    assert any("ntp-servers is malformed" in problem for problem in catalog.problems)


def test_an_option_that_is_simply_absent_is_not_a_problem(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4='option domain-name "lan.example.test";\n'))
    assert catalog.problems == ()


def test_ntp_addresses_from_the_zones_are_included_and_alone_make_the_service(tmp_path: Path) -> None:
    only_zone = read_infra_catalog(make_home(tmp_path / "a", dhcp4='option domain-name "lan.example.test";\n'))
    assert _by_role(only_zone)[ROLE_NTP].addresses == ("192.0.2.10", "192.0.2.20")
    dhcp4 = 'option domain-name "lan.example.test";\noption ntp-servers 198.51.100.7;\n'
    both = read_infra_catalog(make_home(tmp_path / "b", dhcp4=dhcp4))
    assert _by_role(both)[ROLE_NTP].addresses == ("192.0.2.10", "192.0.2.20", "198.51.100.7")


@pytest.mark.parametrize(
    "zones",
    [
        "domains: {not: a list}\n",
        "domains:\n- just a string\n",
        "domains:\n- domain: x.example.test\n  records: []\n",
        "domains:\n- domain: x.example.test\n  records:\n    owner: not-a-list\n",
        "domains:\n- domain: x.example.test\n  records:\n    owner:\n    - not-a-mapping\n",
    ],
)
def test_a_zones_file_of_the_wrong_shape_is_a_problem_and_not_a_crash(tmp_path: Path, zones: str) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, zones=zones))
    assert any("does not have the shape" in problem for problem in catalog.problems)
    assert ROLE_NTP in _by_role(catalog)  # the independent DHCP checks still ran


def test_a_statement_spread_over_lines_is_read(tmp_path: Path) -> None:
    dhcp4 = 'option domain-name "lan.example.test";\noption domain-name-servers\n    192.0.2.53,\n    192.0.2.54;\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    assert catalog.problems == ()
    assert _by_role(catalog)[ROLE_DNS_RECURSOR].addresses == ("192.0.2.53", "192.0.2.54")


def test_a_statement_after_a_brace_on_the_same_line_is_read(tmp_path: Path) -> None:
    dhcp4 = (
        'option domain-name "lan.example.test";\n'
        "subnet 198.51.100.0 netmask 255.255.255.0 { option ntp-servers 198.51.100.7; }\n"
    )
    assert "198.51.100.7" in _by_role(read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4)))[ROLE_NTP].addresses


def test_an_unterminated_option_is_a_problem_and_the_next_statement_is_still_read(tmp_path: Path) -> None:
    dhcp4 = (
        'option domain-name "lan.example.test";\n'
        "option ntp-servers 192.0.2.1\n"
        "option domain-name-servers 192.0.2.10, 192.0.2.20;\n"
    )
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    assert any("ntp-servers is malformed" in problem for problem in catalog.problems)
    assert not any("not an IPv4 address" in problem for problem in catalog.problems)
    assert "192.0.2.1" not in _by_role(catalog)[ROLE_NTP].addresses
    assert _by_role(catalog)[ROLE_DNS_RECURSOR].addresses == ("192.0.2.10", "192.0.2.20")


def test_every_declared_domain_name_is_used(tmp_path: Path) -> None:
    zones = ZONES + (
        "- domain: other.example.test\n"
        "  ttl: 3600\n"
        "  records:\n"
        "    smtp.other.example.test:\n"
        "    - a:\n"
        "        content: 192.0.2.99\n"
        "        ttl: 3600\n"
    )
    dhcp4 = DHCP4 + 'subnet 198.51.100.0 netmask 255.255.255.0 { option domain-name "other.example.test"; }\n'
    catalog = read_infra_catalog(make_home(tmp_path, zones=zones, dhcp4=dhcp4))
    smtp = _by_role(catalog)[ROLE_SMTP_RELAY]
    assert smtp.names == ("smtp.lan.example.test", "smtp.other.example.test")
    assert "192.0.2.99" in smtp.addresses and "192.0.2.10" in smtp.addresses


def test_a_malformed_domain_name_statement_is_a_problem(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4='option domain-name "lan.example.test"\n'))
    assert any("domain-name is malformed" in problem for problem in catalog.problems)


def test_a_domain_name_that_is_not_a_quoted_string_is_a_problem(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4="option domain-name lan.example.test;\n"))
    assert any("not a quoted string" in problem for problem in catalog.problems)


@pytest.mark.parametrize(
    "entry",
    ["- a:\n        - 192.0.2.53\n", "- a:\n        ttl: 3600\n", "- ns:\n        - dns1.lan.example.test.\n"],
)
def test_an_a_or_ns_entry_of_the_wrong_shape_is_a_problem(tmp_path: Path, entry: str) -> None:
    zones = "domains:\n- domain: lan.example.test\n  records:\n    host.lan.example.test:\n    " + entry
    catalog = read_infra_catalog(make_home(tmp_path, zones=zones))
    assert any("does not have the shape" in problem for problem in catalog.problems)


def test_a_trailing_comment_after_a_dhcp_statement_is_ignored(tmp_path: Path) -> None:
    dhcp4 = (
        'option domain-name "lan.example.test"; # our domain\n'
        "option ntp-servers 192.0.2.5; # primary\n"
        "option domain-name-servers 192.0.2.53;\n"
    )
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    roles = _by_role(catalog)
    assert catalog.problems == ()
    assert "192.0.2.5" in roles[ROLE_NTP].addresses
    assert roles[ROLE_DNS_RECURSOR].addresses == ("192.0.2.53",)


def test_a_semicolon_or_quote_inside_a_comment_means_nothing(tmp_path: Path) -> None:
    dhcp4 = (
        'option domain-name "lan.example.test";\n'
        'option ntp-servers 192.0.2.5; # resolvers; primary "first\n'
        "option domain-name-servers 192.0.2.53; # { not a block }\n"
    )
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    roles = _by_role(catalog)
    assert catalog.problems == ()
    assert "192.0.2.5" in roles[ROLE_NTP].addresses
    assert roles[ROLE_DNS_RECURSOR].addresses == ("192.0.2.53",)


def test_a_hash_inside_a_quoted_string_is_not_a_comment(tmp_path: Path) -> None:
    dhcp4 = 'option domain-name "lan#1.example.test";\noption ntp-servers 192.0.2.5;\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    assert catalog.problems == ()
    assert "192.0.2.5" in _by_role(catalog)[ROLE_NTP].addresses


def test_a_commented_out_statement_with_a_semicolon_is_not_read(tmp_path: Path) -> None:
    dhcp4 = 'option domain-name "lan.example.test";\n#option ntp-servers 198.51.100.1;\noption ntp-servers 192.0.2.5;\n'
    addresses = _by_role(read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4)))[ROLE_NTP].addresses
    assert "192.0.2.5" in addresses and "198.51.100.1" not in addresses


@pytest.mark.parametrize("value", ["999.1.1.1", "192.0.2", "192.0.2.1.5", "01.2.3.4"])
def test_a_dotted_quad_that_is_not_an_address_is_a_problem(tmp_path: Path, value: str) -> None:
    dhcp4 = f'option domain-name "lan.example.test";\noption ntp-servers {value};\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    assert any(value in problem and "not an IPv4 address" in problem for problem in catalog.problems)
    assert value not in _by_role(catalog)[ROLE_NTP].addresses


def test_an_option_keyword_inside_a_quoted_string_does_not_cut_a_statement(tmp_path: Path) -> None:
    dhcp4 = 'option domain-name "an option here.example.test";\noption ntp-servers 192.0.2.5;\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4))
    assert catalog.problems == ()
    assert "192.0.2.5" in _by_role(catalog)[ROLE_NTP].addresses


@pytest.mark.parametrize("owner", ["DNS1.lan.example.test", "dns1.lan.example.test.", "Dns1.LAN.example.test."])
def test_zone_owner_keys_match_ignoring_case_and_a_trailing_dot(tmp_path: Path, owner: str) -> None:
    zones = ZONES.replace("    dns1.lan.example.test:\n", f"    {owner}:\n")
    roles = _by_role(read_infra_catalog(make_home(tmp_path, zones=zones)))
    assert roles[ROLE_DNS_AUTH].hosts == ("dns1.lan.example.test", "dns2.lan.example.test")
    assert roles[ROLE_DNS_AUTH].addresses == ("192.0.2.10", "192.0.2.20")


def test_the_dhcp_domain_name_matches_the_zones_ignoring_case_and_a_trailing_dot(tmp_path: Path) -> None:
    dhcp4 = 'option domain-name "LAN.Example.Test.";\n'
    roles = _by_role(read_infra_catalog(make_home(tmp_path, dhcp4=dhcp4)))
    assert roles[ROLE_SMTP_RELAY].names == ("smtp.lan.example.test",)
    assert roles[ROLE_NTP].names == ("ntp.lan.example.test",)


def test_a_zones_file_without_domains_is_a_problem(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, zones="ttl: 3600\n"))
    assert catalog.problems


def test_dhcp_keywords_match_without_regard_to_case(tmp_path: Path) -> None:
    catalog = read_infra_catalog(
        make_home(tmp_path, dhcp4='OPTION NTP-Servers 192.0.2.10;\nOption domain-name "lan.example.test";\n')
    )
    ntp = [s for s in catalog.services if s.role == ROLE_NTP]
    assert ntp and "192.0.2.10" in ntp[0].addresses


@pytest.mark.parametrize("value", ["", "192.0.2.10,", "192.0.2.10, , 192.0.2.20"])
def test_an_empty_dhcp_address_value_or_list_element_is_a_problem(tmp_path: Path, value: str) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=f"option ntp-servers {value};\n"))
    assert any("empty" in p for p in catalog.problems)


SCALAR_ZONES = """\
domains:
- domain: lan.example.test
  ttl: 3600
  records:
    dns1.lan.example.test:
    - a: 192.0.2.10
    lan.example.test:
    - ns: dns1.lan.example.test.
    ntp.lan.example.test:
    - a: 192.0.2.10
    smtp.lan.example.test:
    - a:
        content: 192.0.2.10
        ttl: 300
"""


def test_bare_a_and_ns_values_are_read_as_well_as_mappings_with_a_ttl(tmp_path: Path) -> None:
    catalog = read_infra_catalog(make_home(tmp_path, zones=SCALAR_ZONES))
    assert not catalog.problems
    by_role = {s.role: s for s in catalog.services}
    assert by_role[ROLE_DNS_AUTH].addresses == ("192.0.2.10",)
    assert by_role[ROLE_SMTP_RELAY].addresses == ("192.0.2.10",)
    assert "192.0.2.10" in by_role[ROLE_NTP].addresses


def test_an_a_record_that_is_not_an_address_is_a_problem_and_is_never_probed(tmp_path: Path) -> None:
    zones = SCALAR_ZONES.replace(
        "ntp.lan.example.test:\n    - a: 192.0.2.10", "ntp.lan.example.test:\n    - a: ntp1.example.test"
    )
    catalog = read_infra_catalog(make_home(tmp_path, zones=zones))
    assert any("not an IPv4 address" in p for p in catalog.problems)
    assert all("ntp1.example.test" not in s.addresses for s in catalog.services)


def test_a_single_label_nameserver_with_an_a_record_is_a_dns_auth_server(tmp_path: Path) -> None:
    zones = (
        "domains:\n- domain: lan.example.test\n  ttl: 3600\n  records:\n"
        "    ns1:\n    - a: 192.0.2.10\n    lan.example.test:\n    - ns: ns1\n"
    )
    catalog = read_infra_catalog(make_home(tmp_path, zones=zones))
    [auth] = [s for s in catalog.services if s.role == ROLE_DNS_AUTH]
    assert auth.names == ("ns1",)


def test_an_option_inside_a_dhcp_expression_is_not_split_into_a_declaration(tmp_path: Path) -> None:
    dhcp = (
        'option domain-name "lan.example.test";\n'
        'if option domain-name = "lan.example.test" { option ntp-servers 192.0.2.10; }\n'
    )
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp))
    assert not catalog.problems


def test_a_declaration_that_lost_its_semicolon_still_does_not_swallow_the_next(tmp_path: Path) -> None:
    dhcp = 'option ntp-servers 192.0.2.10\noption domain-name "lan.example.test";\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp))
    assert any("malformed" in p for p in catalog.problems)


@pytest.mark.parametrize("entry", ["- ns:\n", "- a:\n", "- ns: null\n"])
def test_a_null_a_or_ns_value_is_a_problem(tmp_path: Path, entry: str) -> None:
    zones = f"domains:\n- domain: lan.example.test\n  ttl: 3600\n  records:\n    lan.example.test:\n    {entry}"
    assert read_infra_catalog(make_home(tmp_path, zones=zones)).problems


def test_an_escaped_quote_inside_a_dhcp_string_does_not_hide_the_next_statement(tmp_path: Path) -> None:
    dhcp = 'option host-name "a\\"b";\noption ntp-servers 198.51.100.7;\n'
    catalog = read_infra_catalog(make_home(tmp_path, dhcp4=dhcp))
    assert not catalog.problems
    [ntp] = [s for s in catalog.services if s.role == ROLE_NTP]
    assert ntp.addresses == ("198.51.100.7",)


def test_the_dhcp_scanner_keeps_a_closing_brace_so_callers_see_where_a_block_ends() -> None:
    from app.infra_catalog import _dhcp_statements

    assert _dhcp_statements('subnet 192.0.2.0 netmask 255.255.255.0 { option domain-name "x"; }\nhost h { }') == [
        ("subnet 192.0.2.0 netmask 255.255.255.0", "{"),
        ('option domain-name "x"', ";"),
        ("", "}"),
        ("host h", "{"),
        ("", "}"),
    ]
