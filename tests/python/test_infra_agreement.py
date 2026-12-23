"""The agreement checks between the served-config repository's DNS zones and DHCP configuration (#276, phase 2)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from app.infra_agreement import (
    CHECK_NAMES_ARE_PLAIN,
    CHECK_NTP_MATCHES,
    CHECK_READABLE,
    CHECK_RESERVED,
    CHECK_RESOLVERS,
    check_agreement,
)
from tests.python.infra_fixtures import ZONES, make_home

# DHCP that agrees with ZONES: the two servers are reserved and are what DHCP hands out.
AGREEING_DHCP4 = """\
option domain-name "lan.example.test";
option domain-name-servers 192.0.2.10, 192.0.2.20;
option ntp-servers 192.0.2.10, 192.0.2.20;
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""


def _by_check(tmp_path: Path, **kwargs) -> dict[str, tuple[str, str]]:
    results = check_agreement(make_home(tmp_path, **kwargs))
    assert len({r.check for r in results}) == len(results)
    return {r.check: (r.status, r.detail) for r in results}


def test_every_check_agrees_when_the_files_agree(tmp_path: Path) -> None:
    checks = _by_check(tmp_path, dhcp4=AGREEING_DHCP4)
    assert {name: status for name, (status, _) in checks.items()} == {
        CHECK_NAMES_ARE_PLAIN: "ok",
        CHECK_NTP_MATCHES: "ok",
        CHECK_READABLE: "ok",
        CHECK_RESERVED: "ok",
        CHECK_RESOLVERS: "ok",
        # no hosts/, postfix/ or openvpn-clients-servers/ files exist in this checkout, so the per-host checks skip
        "chrony-serves-the-house-lan-only": "skip",
        "relays-agree": "skip",
        "search-domains-match-dhcp": "skip",
        "vpn-networks-agree": "skip",
        "vpn-pushes-dhcp-settings": "skip",
        # no dns/rpz-*.zone files either (thehcma/home#143)
        "rpz-allow-covers-forward-zones": "skip",
        "rpz-local-zones-are-well-formed": "skip",
        # and no hosts/*/home-warden/probes.yml
        "probes-valid": "skip",
        # and no hosts/*/home-wardenette/checks.yml
        "checks-valid": "skip",
    }


def test_dhcp_handing_out_an_ntp_server_the_name_does_not_have_fails(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace("option ntp-servers 192.0.2.10, 192.0.2.20;", "option ntp-servers 192.0.2.10;")
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail"
    assert "ntp.lan.example.test is 192.0.2.10, 192.0.2.20 but DHCP hands out 192.0.2.10" in detail


def test_ntp_in_dhcp_without_a_name_and_a_name_without_dhcp_each_fail(tmp_path: Path) -> None:
    no_name = ZONES.replace("ntp.lan.example.test:", "ntpx.lan.example.test:")
    status, detail = _by_check(tmp_path / "a", zones=no_name, dhcp4=AGREEING_DHCP4)[CHECK_NTP_MATCHES]
    assert status == "fail" and "the zones declare no ntp.lan.example.test" in detail
    dhcp = AGREEING_DHCP4.replace("option ntp-servers 192.0.2.10, 192.0.2.20;\n", "")
    status, detail = _by_check(tmp_path / "b", dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail" and "hands out no option ntp-servers" in detail


def test_no_ntp_anywhere_is_a_skip(tmp_path: Path) -> None:
    zones = ZONES.replace("ntp.lan.example.test:", "ntpx.lan.example.test:")
    dhcp = AGREEING_DHCP4.replace("option ntp-servers 192.0.2.10, 192.0.2.20;\n", "")
    assert _by_check(tmp_path, zones=zones, dhcp4=dhcp)[CHECK_NTP_MATCHES][0] == "skip"


def test_a_resolver_that_is_not_a_nameserver_fails(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace(
        "domain-name-servers 192.0.2.10, 192.0.2.20", "domain-name-servers 192.0.2.10, 192.0.2.99"
    )
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESOLVERS]
    assert status == "fail" and "192.0.2.99" in detail and "192.0.2.10, 192.0.2.20" in detail


def test_a_service_address_without_a_reservation_fails_and_names_what_uses_it(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace(
        "host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }\n", ""
    )
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESERVED]
    assert status == "fail"
    assert "192.0.2.20" in detail and "nameserver dns2.lan.example.test" in detail and "smtp.lan.example.test" in detail
    assert "192.0.2.10 (" not in detail


def test_a_reservation_is_read_whatever_its_case_or_layout(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace("fixed-address 192.0.2.20;", "# note\n  FIXED-ADDRESS   192.0.2.20 ;")
    assert _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESERVED][0] == "ok"


@pytest.mark.parametrize("extra", ["cname", "aaaa"])
def test_a_service_name_with_a_cname_or_an_aaaa_record_fails(tmp_path: Path, extra: str) -> None:
    content = "dns1.lan.example.test." if extra == "cname" else "2001:db8::10"
    zones = ZONES.replace(
        "    smtp.lan.example.test:\n",
        f"    smtp.lan.example.test:\n    - {extra}:\n        content: {content}\n        ttl: 3600\n",
    )
    status, detail = _by_check(tmp_path, zones=zones, dhcp4=AGREEING_DHCP4)[CHECK_NAMES_ARE_PLAIN]
    assert status == "fail" and f"smtp.lan.example.test has {extra} record(s)" in detail


def test_an_unreadable_file_is_one_failure_and_the_checks_that_need_it_skip(tmp_path: Path) -> None:
    checks = _by_check(tmp_path, zones=None, dhcp4=AGREEING_DHCP4)
    assert checks[CHECK_READABLE][0] == "fail" and "zones.yml" in checks[CHECK_READABLE][1]
    assert checks[CHECK_NTP_MATCHES][0] == "skip"
    assert checks[CHECK_RESOLVERS][0] == "skip"
    assert checks[CHECK_NAMES_ARE_PLAIN][0] == "skip"
    # What DHCP alone declares can still be checked against the reservations.
    assert checks[CHECK_RESERVED][0] == "ok"


def test_no_dhcp_file_skips_the_checks_that_need_it(tmp_path: Path) -> None:
    checks = _by_check(tmp_path, dhcp4=None)
    assert checks[CHECK_READABLE][0] == "fail"
    assert checks[CHECK_RESERVED][0] == "skip" and checks[CHECK_RESOLVERS][0] == "skip"
    status, detail = checks[CHECK_NAMES_ARE_PLAIN]
    assert status == "skip" and "needs both dns/zones.yml and dhcp/dhcpd.conf" in detail


def test_the_cli_exits_zero_when_the_files_agree_and_one_when_a_check_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from app.infra_agreement_cli import main

    good = make_home(tmp_path / "good", dhcp4=AGREEING_DHCP4)
    bad = make_home(
        tmp_path / "bad",
        dhcp4=AGREEING_DHCP4.replace("domain-name-servers 192.0.2.10, 192.0.2.20", "domain-name-servers 192.0.2.99"),
    )
    monkeypatch.setattr(sys, "argv", ["infra-agreement-check", "--home-dir", str(good)])
    assert main() == 0
    captured = capsys.readouterr()
    assert {r["check"]: r["status"] for r in json.loads(captured.out)}[CHECK_RESOLVERS] == "ok"
    monkeypatch.setattr(sys, "argv", ["infra-agreement-check", "--home-dir", str(bad)])
    assert main() == 1
    captured = capsys.readouterr()
    assert "FAIL" in captured.err and CHECK_RESOLVERS in captured.err


def test_the_cli_exits_two_on_an_unexpected_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from app import infra_agreement_cli

    def boom(_home: Path) -> list:
        raise RuntimeError("boom")

    monkeypatch.setattr(sys, "argv", ["infra-agreement-check", "--home-dir", str(tmp_path)])
    monkeypatch.setattr(infra_agreement_cli, "check_agreement", boom)
    assert infra_agreement_cli.main() == 2


TWO_DOMAIN_ZONES = (
    ZONES
    + """\
- domain: other.example.test
  ttl: 3600
  records:
    ntp.other.example.test:
    - a:
        content: 192.0.2.30
        ttl: 3600
"""
)

TWO_SUBNETS = """\
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
  option ntp-servers 192.0.2.10, 192.0.2.20;
}
subnet 198.51.100.0 netmask 255.255.255.0 {
  option domain-name "other.example.test";
  option ntp-servers 192.0.2.30;
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
host third { hardware ethernet 00:00:5e:00:53:03; fixed-address 192.0.2.30; }
"""


def test_each_subnet_is_compared_with_its_own_domains_ntp_name(tmp_path: Path) -> None:
    status, detail = _by_check(tmp_path, zones=TWO_DOMAIN_ZONES, dhcp4=TWO_SUBNETS)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_a_domain_that_gets_ntp_servers_without_an_ntp_name_fails(tmp_path: Path) -> None:
    zones = TWO_DOMAIN_ZONES.replace("ntp.other.example.test:", "ntpx.other.example.test:")
    status, detail = _by_check(tmp_path, zones=zones, dhcp4=TWO_SUBNETS)[CHECK_NTP_MATCHES]
    assert (
        status == "fail"
        and "192.0.2.30 in other.example.test but the zones declare no ntp.other.example.test" in detail
    )


def test_ntp_servers_in_one_domain_that_differ_from_its_name_fail_even_when_another_domain_agrees(
    tmp_path: Path,
) -> None:
    dhcp = TWO_SUBNETS.replace("option ntp-servers 192.0.2.30;", "option ntp-servers 192.0.2.10;")
    status, detail = _by_check(tmp_path, zones=TWO_DOMAIN_ZONES, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail" and "ntp.other.example.test is 192.0.2.30 but DHCP hands out 192.0.2.10" in detail


def test_ntp_servers_declared_globally_reach_the_subnets_domain(tmp_path: Path) -> None:
    dhcp = """\
option ntp-servers 192.0.2.10, 192.0.2.20;
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_an_a_record_that_is_not_an_ipv4_address_is_a_catalog_failure(tmp_path: Path) -> None:
    zones = ZONES.replace(
        "content: 192.0.2.20\n        ttl: 3600\n    lan.example.test:",
        "content: somehost\n        ttl: 3600\n    lan.example.test:",
    )
    assert zones != ZONES
    status, detail = _by_check(tmp_path, zones=zones, dhcp4=AGREEING_DHCP4)[CHECK_READABLE]
    assert status == "fail" and "somehost" in detail and "not an IPv4 address" in detail


def test_the_wrapper_keeps_the_callers_directory_and_points_uv_at_this_repository(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    record = tmp_path / "uv-call"
    fake_uv = fake_bin / "uv"
    fake_uv.write_text(f'#!/bin/bash\n[ "$1" = sync ] && exit 0\n{{ pwd; printf "%s\\n" "$@"; }} > "{record}"\n')
    fake_uv.chmod(0o755)
    caller = tmp_path / "caller"
    caller.mkdir()
    wrapper = Path(__file__).resolve().parents[2] / "scripts" / "infra-agreement-check"
    result = subprocess.run(
        [str(wrapper), "--home-dir", "checkout"],
        capture_output=True,
        cwd=caller,
        env={"PATH": f"{fake_bin}:/usr/bin:/bin", "HOME": str(tmp_path)},
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    lines = record.read_text().splitlines()
    assert Path(lines[0]).resolve() == caller.resolve()  # no cd: a relative --home-dir keeps its meaning
    assert lines[1:4] == ["run", "--no-sync", "--project"]
    assert Path(lines[4]).resolve() == wrapper.parents[1].resolve()
    assert lines[5:] == ["infra-agreement-check", "--home-dir", "checkout"]


def test_a_global_ntp_option_written_after_the_subnets_still_reaches_them(tmp_path: Path) -> None:
    dhcp = """\
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
  host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
}
subnet 198.51.100.0 netmask 255.255.255.0 {
  option domain-name "other.example.test";
  option ntp-servers 192.0.2.30;
}
option ntp-servers 192.0.2.10, 192.0.2.20;
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
host third { hardware ethernet 00:00:5e:00:53:03; fixed-address 192.0.2.30; }
"""
    status, detail = _by_check(tmp_path, zones=TWO_DOMAIN_ZONES, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_subnet_options_written_after_a_nested_host_block_still_apply(tmp_path: Path) -> None:
    dhcp = """\
subnet 192.0.2.0 netmask 255.255.255.0 {
  host first {
    hardware ethernet 00:00:5e:00:53:01;
    fixed-address 192.0.2.10;
  }
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
  option ntp-servers 192.0.2.10, 192.0.2.20;
}
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_a_fixed_address_given_as_a_name_is_resolved_through_the_zones(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace("fixed-address 192.0.2.20;", "fixed-address dns2.lan.example.test;")
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESERVED]
    assert status == "ok", detail


def test_a_fixed_address_name_the_zones_do_not_have_is_named_in_the_failure(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace("fixed-address 192.0.2.20;", "fixed-address elsewhere.example.org;")
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESERVED]
    assert status == "fail"
    assert "192.0.2.20" in detail and "elsewhere.example.org" in detail and "could not be resolved" in detail


def test_without_a_dhcp_domain_name_the_plain_names_check_says_so_instead_of_claiming_no_name_is_declared(
    tmp_path: Path,
) -> None:
    dhcp = AGREEING_DHCP4.replace('option domain-name "lan.example.test";\n', "")
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NAMES_ARE_PLAIN]
    assert status == "skip" and "DHCP declares no domain-name" in detail


def test_a_service_name_that_is_only_a_cname_is_reported_without_mentioning_a_records_it_lacks(tmp_path: Path) -> None:
    zones = ZONES.replace(
        "    smtp.lan.example.test:\n    - a:\n        content: 192.0.2.10\n        ttl: 3600\n"
        "    - a:\n        content: 192.0.2.20\n        ttl: 3600\n",
        "    smtp.lan.example.test:\n    - cname:\n        content: dns1.lan.example.test.\n        ttl: 3600\n",
    )
    assert zones != ZONES
    status, detail = _by_check(tmp_path, zones=zones, dhcp4=AGREEING_DHCP4)[CHECK_NAMES_ARE_PLAIN]
    assert status == "fail"
    assert "smtp.lan.example.test has cname record(s) and no a record" in detail
    assert "besides" not in detail


def test_a_domain_whose_block_inherits_no_ntp_servers_fails_even_when_a_sibling_block_hands_them_out(
    tmp_path: Path,
) -> None:
    dhcp = """\
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
}
subnet 198.51.100.0 netmask 255.255.255.0 {
  option ntp-servers 192.0.2.10, 192.0.2.20;
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail"
    assert "a subnet gets the domain-name lan.example.test but no option ntp-servers" in detail


@pytest.mark.parametrize("extra", ["txt", "mx"])
def test_a_txt_or_mx_record_on_a_service_name_is_left_alone(tmp_path: Path, extra: str) -> None:
    content = '"v=spf1 a -all"' if extra == "txt" else "10 dns1.lan.example.test."
    zones = ZONES.replace(
        "    smtp.lan.example.test:\n",
        f"    smtp.lan.example.test:\n    - {extra}:\n        content: {content}\n        ttl: 3600\n",
    )
    assert zones != ZONES
    status, detail = _by_check(tmp_path, zones=zones, dhcp4=AGREEING_DHCP4)[CHECK_NAMES_ARE_PLAIN]
    assert status == "ok", detail


def test_a_fixed_address_name_with_unreadable_zones_blames_the_zones_file_not_the_names(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace("fixed-address 192.0.2.20;", "fixed-address dns2.lan.example.test;")
    status, detail = _by_check(tmp_path, zones=None, dhcp4=dhcp)[CHECK_RESERVED]
    assert status == "fail"
    assert "dns/zones.yml could not be read" in detail and "dns2.lan.example.test" in detail
    assert "are not in the zones" not in detail


def test_one_subnet_of_a_domain_without_ntp_servers_fails_even_when_another_subnet_has_them(tmp_path: Path) -> None:
    dhcp = """\
option domain-name "lan.example.test";
subnet 192.0.2.0 netmask 255.255.255.0 {
  option ntp-servers 192.0.2.10, 192.0.2.20;
  option domain-name-servers 192.0.2.10, 192.0.2.20;
}
subnet 198.51.100.0 netmask 255.255.255.0 {
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail" and "a subnet gets the domain-name lan.example.test but no option ntp-servers" in detail


def test_a_global_domain_name_with_ntp_servers_in_every_subnet_agrees(tmp_path: Path) -> None:
    dhcp = """\
option domain-name "lan.example.test";
subnet 192.0.2.0 netmask 255.255.255.0 {
  option ntp-servers 192.0.2.10, 192.0.2.20;
  option domain-name-servers 192.0.2.10, 192.0.2.20;
}
subnet 198.51.100.0 netmask 255.255.255.0 {
  option ntp-servers 192.0.2.10, 192.0.2.20;
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_ntp_servers_with_no_domain_name_anywhere_blame_dhcp_not_the_zones(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace('option domain-name "lan.example.test";\n', "")
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail"
    assert "declares no domain-name" in detail and "the zones declare no" not in detail


def test_a_subnet_with_ntp_servers_and_no_domain_name_fails_even_when_another_subnet_has_a_domain(
    tmp_path: Path,
) -> None:
    dhcp = """\
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
  option ntp-servers 192.0.2.10, 192.0.2.20;
}
subnet 198.51.100.0 netmask 255.255.255.0 {
  option ntp-servers 203.0.113.5;
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail"
    assert "a subnet gets NTP servers 203.0.113.5 but no domain-name" in detail


@pytest.mark.parametrize(
    ("block", "option"),
    [
        ("host", "ntp-servers"),
        ("host", "domain-name"),
        ("pool", "ntp-servers"),
        ("class", "domain-name"),
    ],
)
def test_a_client_specific_block_that_sets_an_ntp_option_is_reported_not_guessed_at(
    tmp_path: Path, block: str, option: str
) -> None:
    value = '"x.example.test"' if option == "domain-name" else "192.0.2.11"
    dhcp = AGREEING_DHCP4 + f"{block} special {{ option {option} {value}; }}\n"
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail"
    assert f"a '{block}' block sets {option}" in detail and "does not model" in detail


def test_a_root_domain_that_every_subnet_overrides_is_not_compared(tmp_path: Path) -> None:
    dhcp = """\
option domain-name "unused.example.test";
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
  option ntp-servers 192.0.2.10, 192.0.2.20;
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    zones = (
        ZONES
        + """\
- domain: unused.example.test
  ttl: 3600
  records:
    ntp.unused.example.test:
    - a:
        content: 192.0.2.99
        ttl: 3600
"""
    )
    status, detail = _by_check(tmp_path, zones=zones, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_ntp_servers_given_as_names_skip_the_ntp_check_and_fail_the_catalog_read(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace("option ntp-servers 192.0.2.10, 192.0.2.20;", "option ntp-servers time.example.org;")
    checks = _by_check(tmp_path, dhcp4=dhcp)
    status, detail = checks[CHECK_NTP_MATCHES]
    assert status == "skip" and "not a list of IPv4 addresses" in detail
    assert checks[CHECK_READABLE][0] == "fail" and "time.example.org" in checks[CHECK_READABLE][1]


def test_resolvers_with_no_nameserver_declared_in_the_zones_fail(tmp_path: Path) -> None:
    zones = ZONES.replace("- ns:", "- txt:")
    assert zones != ZONES
    status, detail = _by_check(tmp_path, zones=zones, dhcp4=AGREEING_DHCP4)[CHECK_RESOLVERS]
    assert status == "fail" and "the zones declare no nameserver with an a record" in detail


def test_an_unterminated_fixed_address_is_a_catalog_failure_and_is_not_a_reservation(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace(
        "host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }",
        "host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20 }",
    )
    assert dhcp != AGREEING_DHCP4
    checks = _by_check(tmp_path, dhcp4=dhcp)
    assert checks[CHECK_READABLE][0] == "fail" and "fixed-address statement has no ';'" in checks[CHECK_READABLE][1]
    status, detail = checks[CHECK_RESERVED]
    assert status == "fail" and "192.0.2.20" in detail


def test_a_group_that_sets_ntp_servers_for_its_hosts_is_reported(tmp_path: Path) -> None:
    dhcp = (
        AGREEING_DHCP4
        + "group {\n  option ntp-servers 192.0.2.99;\n  host plain { hardware ethernet 00:00:5e:00:53:09; }\n}\n"
    )
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail" and "a 'group' block sets ntp-servers" in detail


def test_a_group_that_encloses_the_subnets_is_not_an_override(tmp_path: Path) -> None:
    dhcp = """\
group {
  option ntp-servers 192.0.2.10, 192.0.2.20;
  subnet 192.0.2.0 netmask 255.255.255.0 {
    option domain-name "lan.example.test";
    option domain-name-servers 192.0.2.10, 192.0.2.20;
  }
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_an_if_block_that_sets_ntp_servers_in_a_subnet_is_reported(tmp_path: Path) -> None:
    dhcp = """\
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
  option ntp-servers 192.0.2.10, 192.0.2.20;
  if exists user-class {
    option ntp-servers 192.0.2.99;
  }
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail" and "a 'if' block sets ntp-servers" in detail


@pytest.mark.parametrize("mangle", ["drop", "extra"])
def test_unbalanced_dhcp_blocks_are_a_catalog_failure(tmp_path: Path, mangle: str) -> None:
    dhcp = AGREEING_DHCP4.rstrip().removesuffix("}") + "\n" if mangle == "drop" else AGREEING_DHCP4 + "}\n"
    assert dhcp != AGREEING_DHCP4
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_READABLE]
    assert status == "fail"
    assert ("is not closed" if mangle == "drop" else "closes no block") in detail


def test_a_value_a_subnet_overrides_is_not_held_to_the_reservation_check(tmp_path: Path) -> None:
    dhcp = """\
option ntp-servers 192.0.2.99;
option domain-name-servers 192.0.2.98;
option domain-name "unused.example.test";
subnet 192.0.2.0 netmask 255.255.255.0 {
  option domain-name "lan.example.test";
  option domain-name-servers 192.0.2.10, 192.0.2.20;
  option ntp-servers 192.0.2.10, 192.0.2.20;
}
host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""
    zones = (
        ZONES
        + """\
- domain: unused.example.test
  ttl: 3600
  records:
    smtp.unused.example.test:
    - a:
        content: 192.0.2.77
        ttl: 3600
"""
    )
    checks = _by_check(tmp_path, zones=zones, dhcp4=dhcp)
    assert checks[CHECK_RESERVED][0] == "ok", checks[CHECK_RESERVED][1]
    assert checks[CHECK_RESOLVERS][0] == "ok", checks[CHECK_RESOLVERS][1]
    assert checks[CHECK_NTP_MATCHES][0] == "ok", checks[CHECK_NTP_MATCHES][1]


def test_a_service_address_inside_a_dynamic_range_fails_even_when_it_is_reserved(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace(
        'option domain-name "lan.example.test";',
        'option domain-name "lan.example.test";\nrange 192.0.2.15 192.0.2.30;',
    )
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESERVED]
    assert status == "fail"
    assert "192.0.2.20 (in the dynamic range 192.0.2.15-192.0.2.30)" in detail and "192.0.2.10 (" not in detail


def test_service_addresses_outside_every_dynamic_range_pass(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace(
        'option domain-name "lan.example.test";',
        'option domain-name "lan.example.test";\nrange 192.0.2.100 192.0.2.200;',
    )
    assert _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESERVED][0] == "ok"


def test_the_wrapper_exits_2_when_uv_cannot_prepare_the_environment(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_uv = fake_bin / "uv"
    fake_uv.write_text("#!/bin/bash\nexit 1\n")  # uv's own exit status for a dependency or sync failure
    fake_uv.chmod(0o755)
    wrapper = Path(__file__).resolve().parents[2] / "scripts" / "infra-agreement-check"
    result = subprocess.run(
        [str(wrapper)],
        capture_output=True,
        cwd=tmp_path,
        env={"PATH": f"{fake_bin}:/usr/bin:/bin", "HOME": str(tmp_path)},
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 2
    assert "could not prepare" in result.stderr


_GROUP_DHCP = """\
group {
  option ntp-servers 192.0.2.99;
  subnet 192.0.2.0 netmask 255.255.255.0 {
    option domain-name "lan.example.test";
    option domain-name-servers 192.0.2.10, 192.0.2.20;
    option ntp-servers 192.0.2.10, 192.0.2.20;
  }
  host stray { hardware ethernet 00:00:5e:00:53:09; fixed-address 192.0.2.10; }
}
host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }
"""


def test_a_group_whose_ntp_value_reaches_a_host_while_its_subnet_differs_is_reported(tmp_path: Path) -> None:
    status, detail = _by_check(tmp_path, dhcp4=_GROUP_DHCP)[CHECK_NTP_MATCHES]
    assert status == "fail" and "'group' block sets ntp-servers" in detail


def test_a_group_whose_value_every_subnet_shares_is_not_reported(tmp_path: Path) -> None:
    dhcp = _GROUP_DHCP.replace("    option ntp-servers 192.0.2.10, 192.0.2.20;\n", "").replace(
        "option ntp-servers 192.0.2.99;", "option ntp-servers 192.0.2.10, 192.0.2.20;"
    )
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail


def test_a_host_that_sets_its_own_resolvers_fails_the_resolver_check(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace(
        "host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }",
        "host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10;"
        " option domain-name-servers 192.0.2.99; }",
    )
    assert dhcp != AGREEING_DHCP4
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_RESOLVERS]
    assert status == "fail" and "'host' block sets domain-name-servers" in detail


def test_a_range_without_its_semicolon_is_a_catalog_failure(tmp_path: Path) -> None:
    dhcp = (
        'subnet 192.0.2.0 netmask 255.255.255.0 {\n  option domain-name "lan.example.test";\n'
        "  option domain-name-servers 192.0.2.10, 192.0.2.20;\n  option ntp-servers 192.0.2.10, 192.0.2.20;\n"
        "  range 192.0.2.150 192.0.2.200 }\n"
        "host first { hardware ethernet 00:00:5e:00:53:01; fixed-address 192.0.2.10; }\n"
        "host second { hardware ethernet 00:00:5e:00:53:02; fixed-address 192.0.2.20; }\n"
    )
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_READABLE]
    assert status == "fail" and "'range' statement has no ';'" in detail


def _agreeing_with(tmp_path: Path, extra: str) -> dict[str, tuple[str, str]]:
    return _by_check(tmp_path, dhcp4=AGREEING_DHCP4 + extra)


def test_an_include_statement_is_a_catalog_failure(tmp_path: Path) -> None:
    status, detail = _agreeing_with(tmp_path, 'include "/etc/dhcp/more.conf";\n')[CHECK_READABLE]
    assert status == "fail" and "include statement is not supported" in detail


def test_a_trailing_statement_without_its_semicolon_is_a_catalog_failure(tmp_path: Path) -> None:
    status, detail = _agreeing_with(tmp_path, "default-lease-time 600")[CHECK_READABLE]
    assert status == "fail" and "'default-lease-time' statement has no ';'" in detail


def test_a_malformed_range_endpoint_is_a_catalog_failure(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4 + "subnet 192.0.2.0 netmask 255.255.255.0 { range 192.0.2.100 192.0.2.999; }\n"
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_READABLE]
    assert status == "fail" and "192.0.2.999" in detail


def test_a_dynamic_bootp_range_and_a_single_address_range_are_valid(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4 + (
        "subnet 192.0.2.0 netmask 255.255.255.0 { range dynamic-bootp 192.0.2.100 192.0.2.120; range 192.0.2.130; }\n"
    )
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_READABLE]
    assert status == "ok", detail


def test_a_group_option_equal_to_the_subnets_value_is_not_reported(tmp_path: Path) -> None:
    dhcp = _GROUP_DHCP.replace("option ntp-servers 192.0.2.99;", "option ntp-servers 192.0.2.10, 192.0.2.20;")
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "ok", detail
