"""RPZ agreement checks for thehcma/home#143."""

from __future__ import annotations

from pathlib import Path

from app.infra_rpz import CHECK_RPZ_ALLOW, CHECK_RPZ_SHAPE, check_rpz
from tests.python.infra_fixtures import make_home

ALLOW = """\
$ORIGIN .
$TTL 60
@ 60 IN SOA localhost. root.localhost. 1 3600 600 86400 60
@ 60 IN NS localhost.
lan.example.test. CNAME rpz-passthru.
*.lan.example.test. CNAME rpz-passthru.
"""
BLOCK = """\
$ORIGIN .
$TTL 60
@ 60 IN SOA localhost. root.localhost. 1 3600 600 86400 60
@ 60 IN NS localhost.
"""
RECURSOR = """\
recursor:
  forward_zones:
    - zone: lan.example.test
      forwarders:
        - 127.0.0.1:853
"""


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _home(tmp_path: Path) -> Path:
    home = make_home(tmp_path)
    _write(home, "dns/rpz-allow.zone", ALLOW)
    _write(home, "dns/rpz-block.zone", BLOCK)
    _write(home, "dns/recursor.yml", RECURSOR)
    return home


def _by_check(home: Path) -> dict[str, tuple[str, str]]:
    return {r.check: (r.status, r.detail) for r in check_rpz(home)}


def test_rpz_checks_skip_when_neither_file_exists(tmp_path: Path) -> None:
    results = _by_check(make_home(tmp_path))
    assert results[CHECK_RPZ_ALLOW][0] == "skip"
    assert results[CHECK_RPZ_SHAPE][0] == "skip"


def test_rpz_checks_ok_when_allow_covers_every_forward_zone(tmp_path: Path) -> None:
    results = _by_check(_home(tmp_path))
    assert results[CHECK_RPZ_ALLOW] == (
        "ok",
        "dns/rpz-allow.zone passthru covers every forward_zones apex and wildcard",
    )
    assert results[CHECK_RPZ_SHAPE][0] == "ok"


def test_a_missing_passthru_for_a_forward_zone_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/recursor.yml",
        RECURSOR
        + """\
    - zone: other.example.test
      forwarders:
        - 127.0.0.1:853
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_ALLOW]
    assert status == "fail"
    assert "other.example.test." in detail
    assert "*.other.example.test." in detail


def test_a_missing_wildcard_passthru_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-allow.zone",
        """\
$ORIGIN .
@ IN SOA localhost. root.localhost. 1 3600 600 86400 60
@ IN NS localhost.
lan.example.test. CNAME rpz-passthru.
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_ALLOW]
    assert status == "fail" and "*.lan.example.test." in detail


def test_only_one_rpz_file_is_a_shape_failure(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _write(home, "dns/rpz-allow.zone", ALLOW)
    _write(home, "dns/recursor.yml", RECURSOR)
    results = _by_check(home)
    assert results[CHECK_RPZ_SHAPE][0] == "fail"
    assert "dns/rpz-block.zone is missing" in results[CHECK_RPZ_SHAPE][1]


def test_a_relative_owner_is_refused(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-block.zone",
        """\
$ORIGIN .
@ IN SOA localhost. root.localhost. 1 3600 600 86400 60
@ IN NS localhost.
ads.example CNAME .
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail" and "absolute" in detail


def test_block_file_rejects_a_non_nxdomain_cname(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-block.zone",
        BLOCK + "evil.example.test. CNAME rpz-passthru.\n",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail" and "NXDOMAIN" in detail


def test_allow_file_rejects_an_nxdomain_cname(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-allow.zone",
        ALLOW + "keep.example.test. CNAME .\n",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail" and "rpz-passthru" in detail


def test_duplicate_cname_owner_fails(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-block.zone",
        BLOCK + "dup.example.test. CNAME .\ndup.example.test. CNAME .\n",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail" and "duplicate" in detail


def test_relative_cname_target_is_resolved_against_origin(tmp_path: Path) -> None:
    """A relative `rpz-passthru` under a non-root $ORIGIN must not count as the RPZ bypass."""
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-allow.zone",
        """\
$ORIGIN other.example.
@ IN SOA localhost. root.localhost. 1 3600 600 86400 60
@ IN NS localhost.
lan.example.test. CNAME rpz-passthru
*.lan.example.test. CNAME rpz-passthru
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail"
    assert "rpz-passthru" in detail


def test_soa_with_extra_rdata_fields_fails_shape(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-block.zone",
        """\
$ORIGIN .
$TTL 60
@ IN SOA localhost. root.localhost. 1 3600 600 86400 60 garbage
@ IN NS localhost.
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail" and "SOA" in detail and "exactly" in detail


def test_invalid_utf8_is_a_shape_failure_not_a_crash(tmp_path: Path) -> None:
    home = _home(tmp_path)
    path = home / "dns" / "rpz-block.zone"
    path.write_bytes(b"@ SOA localhost. root.localhost. 1 2 3 4 5\n@ NS localhost.\n\xff\xfe\n")
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail"
    assert "cannot be read" in detail


def test_malformed_soa_ns_and_directives_fail_shape(tmp_path: Path) -> None:
    home = _home(tmp_path)
    _write(
        home,
        "dns/rpz-block.zone",
        """\
$ORIGIN .
$TTL not-a-number
@ IN SOA broken
@ IN NS broken..
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail"
    assert "malformed $TTL" in detail or "SOA" in detail or "NS" in detail

    _write(
        home,
        "dns/rpz-block.zone",
        """\
$ORIGIN .
$TTL 60
not-apex.example.test. IN SOA localhost. root.localhost. 1 3600 600 86400 60
@ IN NS localhost.
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail" and "apex" in detail

    _write(
        home,
        "dns/rpz-block.zone",
        """\
$ORIGIN .
$TTL_BROKEN 60
@ IN SOA localhost. root.localhost. 1 3600 600 86400 60
@ IN NS localhost.
""",
    )
    status, detail = _by_check(home)[CHECK_RPZ_SHAPE]
    assert status == "fail" and "unknown directive" in detail
