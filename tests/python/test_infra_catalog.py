"""app.infra_catalog: the infrastructure services read from the served-config repository (#276)."""

from __future__ import annotations

from pathlib import Path

from app.infra_catalog import (
    ROLE_DHCP4,
    ROLE_DHCP6,
    ROLE_DNS_AUTH,
    ROLE_DNS_RECURSOR,
    ROLE_NTP,
    ROLE_SMTP_RELAY,
    read_infra_catalog,
)
from tests.python.infra_fixtures import make_home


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
