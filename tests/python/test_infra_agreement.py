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
    }


def test_dhcp_handing_out_an_ntp_server_the_name_does_not_have_fails(tmp_path: Path) -> None:
    dhcp = AGREEING_DHCP4.replace("option ntp-servers 192.0.2.10, 192.0.2.20;", "option ntp-servers 192.0.2.10;")
    status, detail = _by_check(tmp_path, dhcp4=dhcp)[CHECK_NTP_MATCHES]
    assert status == "fail"
    assert "ntp.lan.example.test is 192.0.2.10, 192.0.2.20 but DHCP hands out 192.0.2.10" in detail


def test_ntp_in_dhcp_without_a_name_and_a_name_without_dhcp_each_fail(tmp_path: Path) -> None:
    no_name = ZONES.replace("ntp.lan.example.test:", "ntpx.lan.example.test:")
    status, detail = _by_check(tmp_path / "a", zones=no_name, dhcp4=AGREEING_DHCP4)[CHECK_NTP_MATCHES]
    assert status == "fail" and "declare no ntp.<domain-name>" in detail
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


def test_the_cli_exits_zero_when_the_files_agree_and_one_when_a_check_fails(tmp_path: Path) -> None:
    good = make_home(tmp_path / "good", dhcp4=AGREEING_DHCP4)
    bad = make_home(
        tmp_path / "bad",
        dhcp4=AGREEING_DHCP4.replace("domain-name-servers 192.0.2.10, 192.0.2.20", "domain-name-servers 192.0.2.99"),
    )
    run = lambda home: subprocess.run(  # noqa: E731
        [sys.executable, "-m", "app.infra_agreement_cli", "--home-dir", str(home)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    ok = run(good)
    assert ok.returncode == 0, ok.stderr
    assert {r["check"]: r["status"] for r in json.loads(ok.stdout)}[CHECK_RESOLVERS] == "ok"
    failed = run(bad)
    assert failed.returncode == 1
    assert "FAIL" in failed.stderr and CHECK_RESOLVERS in failed.stderr
