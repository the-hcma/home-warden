"""Tests for app.dns_tinydns_convert.

No live infra/network needed -- pure text-in, structured-data-out parsing
and YAML rendering, per AGENTS.md's Python conventions. Domains/IPs use
RFC 2606/5737 documentation values (example.com, 203.0.113.0/24), not
real configuration-repository data, per .cursor/rules/no-private-infra.mdc.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from app.dns_tinydns_convert import (
    ParsedRecord,
    RecordValue,
    Zone,
    bucket_into_zones,
    parse_tinydns_data,
    render_zones_yaml,
    validate_zones_yaml_syntax,
    zone_apexes_from_records,
)
from app.dns_zones_lint import ZoneIssue

# --- parse_tinydns_data: individual line types ----------------------------


def test_parse_soa() -> None:
    line = "Zexample.com:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560:3600"
    records = parse_tinydns_data(line)
    assert records == [
        ParsedRecord(
            owner="example.com",
            rtype="soa",
            content="ns1.example.com. hostmaster.example.com. 1 16384 2048 1048576 2560",
            ttl=3600,
        )
    ]


def test_parse_soa_no_ttl() -> None:
    line = "Zexample.com:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560"
    records = parse_tinydns_data(line)
    assert records[0].ttl is None


def test_parse_ns_without_glue() -> None:
    line = "&example.com::ns1.example.com:86400"
    records = parse_tinydns_data(line)
    assert records == [ParsedRecord(owner="example.com", rtype="ns", content="ns1.example.com.", ttl=86400)]


def test_parse_ns_with_glue_a() -> None:
    line = "&example.com:203.0.113.1:ns1.example.com:86400"
    records = parse_tinydns_data(line)
    assert records == [
        ParsedRecord(owner="example.com", rtype="ns", content="ns1.example.com.", ttl=86400),
        ParsedRecord(owner="ns1.example.com", rtype="a", content="203.0.113.1", ttl=86400),
    ]


def test_parse_ns_missing_hostname_raises() -> None:
    line = "&example.com:203.0.113.1:"
    try:
        parse_tinydns_data(line)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "nameserver hostname" in str(e)


def test_parse_a_and_ptr() -> None:
    line = "=app.example.com:203.0.113.2:86400"
    records = parse_tinydns_data(line)
    assert records == [
        ParsedRecord(owner="app.example.com", rtype="a", content="203.0.113.2", ttl=86400),
        ParsedRecord(
            owner="2.113.0.203.in-addr.arpa", rtype="ptr", content="app.example.com.", ttl=86400, implicit=True
        ),
    ]


def test_parse_a_only() -> None:
    line = "+web.example.com:203.0.113.5:86400"
    records = parse_tinydns_data(line)
    assert records == [ParsedRecord(owner="web.example.com", rtype="a", content="203.0.113.5", ttl=86400)]


def test_parse_cname() -> None:
    line = "Cwww.example.com:web.example.com:86400"
    records = parse_tinydns_data(line)
    assert records == [ParsedRecord(owner="www.example.com", rtype="cname", content="web.example.com.", ttl=86400)]


def test_parse_cname_target_already_has_trailing_dot() -> None:
    line = "Cwww.example.com:web.example.com.:86400"
    records = parse_tinydns_data(line)
    assert records[0].content == "web.example.com."


def test_parse_txt_plain() -> None:
    line = "'_kerberos.example.com:EXAMPLE.COM:86400"
    records = parse_tinydns_data(line)
    assert records == [ParsedRecord(owner="_kerberos.example.com", rtype="txt", content='"EXAMPLE.COM"', ttl=86400)]


def test_parse_txt_octal_escape() -> None:
    # \072 = octal 72 = decimal 58 = ':' -- a literal colon inside TXT
    # content must survive the encode/decode round trip even though ':'
    # is the tinydns field delimiter everywhere else.
    line = r"'app.example.com:v=spf1\072 -all:86400"
    records = parse_tinydns_data(line)
    assert records[0].content == '"v=spf1: -all"'


def test_parse_txt_escapes_internal_quote() -> None:
    # \042 = octal 42 = decimal 34 = '"' -- an internal quote must be
    # escaped in the rendered content, not left to terminate the string
    # early.
    line = r"'app.example.com:say \042hi\042:86400"
    records = parse_tinydns_data(line)
    assert records[0].content == '"say \\"hi\\""'


def test_parse_txt_escapes_literal_backslash() -> None:
    # \134 = octal 134 = decimal 92 = '\' -- a literal backslash byte in
    # the decoded text must itself be escaped in the quoted content.
    # Order matters here (escape backslashes before quotes, or an
    # already-escaped backslash gets double-escaped by the quote pass) --
    # every other TXT test enters via an octal escape that decodes to a
    # non-backslash byte, so none of them exercise this branch at all.
    line = r"'app.example.com:a\134b:86400"
    records = parse_tinydns_data(line)
    expected = '"' + "a" + "\\\\" + "b" + '"'
    assert records[0].content == expected


def test_render_zones_yaml_preserves_txt_backslash_escaping_round_trip() -> None:
    # Same case as test_parse_txt_escapes_literal_backslash, carried all
    # the way through bucket_into_zones + render_zones_yaml + a real YAML
    # parse -- pins that the escaping survives the full pipeline, not
    # just the parse step.
    text = "\n".join(
        [
            "Zexample.com:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560:3600",
            r"'app.example.com:a\134b:86400",
        ]
    )
    records = parse_tinydns_data(text)
    apexes = zone_apexes_from_records(records)
    zones = bucket_into_zones(records, apexes)
    parsed = yaml.safe_load(render_zones_yaml(zones))
    txt_entry = next(
        v for entry in parsed["domains"][0]["records"]["app.example.com"] for k, v in entry.items() if k == "txt"
    )
    content = txt_entry["content"] if isinstance(txt_entry, dict) else txt_entry
    assert content == '"' + "a" + "\\\\" + "b" + '"'


def test_parse_srv() -> None:
    # 0 100 88 -> priority=0 weight=100 port=88, target ipa.example.com.
    # Wire rdata: 2-byte prio, 2-byte weight, 2-byte port, then
    # length-prefixed labels "ipa" "example" "com" + root.
    rdata = "\\000\\000\\000\\144\\000\\130\\003ipa\\007example\\003com\\000"
    line = f"_ldap._tcp.example.com:33:{rdata}:86400"
    line = ":" + line
    records = parse_tinydns_data(line)
    assert records == [
        ParsedRecord(owner="_ldap._tcp.example.com", rtype="srv", content="0 100 88 ipa.example.com.", ttl=86400)
    ]


def test_parse_srv_label_length_exceeds_remaining_rdata_raises() -> None:
    # A length byte of 5 promises 5 more bytes, but only "ab" (2) remain
    # before the rdata ends -- must fail loudly, not silently slice a
    # truncated/garbage label into the emitted target name (Python slicing
    # doesn't raise past the end of a bytes object on its own).
    rdata = "\\000\\000\\000\\000\\000\\000\\005ab"
    line = f":app.example.com:33:{rdata}:86400"
    try:
        parse_tinydns_data(line)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "truncated wire-format name" in str(e)


def test_parse_generic_unsupported_type_raises() -> None:
    line = ":app.example.com:15:\\000\\012mail:86400"  # type 15 = MX, not handled
    try:
        parse_tinydns_data(line)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "unsupported generic record type" in str(e)


def test_parse_unrecognized_line_type_raises() -> None:
    try:
        parse_tinydns_data("^app.example.com:some.target:86400")  # bare PTR, not in #16's scope
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "unrecognized tinydns line type" in str(e)


def test_parse_error_includes_line_number() -> None:
    text = "+ok.example.com:203.0.113.5:86400\n^bad.example.com:x:86400\n"
    try:
        parse_tinydns_data(text)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "line 2" in str(e)


def test_parse_with_issues_skips_a_bad_line_and_keeps_the_rest() -> None:
    issues: list[ZoneIssue] = []
    records = parse_tinydns_data("^bad.example.com:x\n+app.example.com:203.0.113.10\n", issues)
    assert [(r.owner, r.rtype) for r in records] == [("app.example.com", "a")]
    (issue,) = issues
    assert issue.subject == "line 1"
    assert "unrecognized tinydns line type" in issue.problem


def test_parse_skips_comments_and_blank_lines() -> None:
    text = "# a comment\n\n+ok.example.com:203.0.113.5:86400\n"
    records = parse_tinydns_data(text)
    assert len(records) == 1


# --- zone_apexes_from_records / bucket_into_zones -------------------------


def test_zone_apexes_from_records() -> None:
    text = (
        "Zexample.com:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560:3600\n"
        "Z113.0.203.in-addr.arpa:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560:3600\n"
    )
    records = parse_tinydns_data(text)
    assert zone_apexes_from_records(records) == ["example.com", "113.0.203.in-addr.arpa"]


def test_bucket_into_zones_places_records_under_matching_apex() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="113.0.203.in-addr.arpa", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="web.example.com", rtype="a", content="203.0.113.5", ttl=86400),
        ParsedRecord(owner="2.113.0.203.in-addr.arpa", rtype="ptr", content="app.example.com.", ttl=86400),
    ]
    zones = bucket_into_zones(records, ["example.com", "113.0.203.in-addr.arpa"])
    assert zones["example.com"].records["web.example.com"]["a"] == [RecordValue("203.0.113.5", 86400)]
    assert zones["113.0.203.in-addr.arpa"].records["2.113.0.203.in-addr.arpa"]["ptr"] == [
        RecordValue("app.example.com.", 86400)
    ]


def test_bucket_into_zones_picks_longest_matching_apex() -> None:
    # A record for app.sub.example.com must land in the more specific
    # sub.example.com zone, not the broader example.com one.
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="sub.example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="app.sub.example.com", rtype="a", content="203.0.113.10", ttl=None),
    ]
    zones = bucket_into_zones(records, ["example.com", "sub.example.com"])
    assert "app.sub.example.com" in zones["sub.example.com"].records
    assert zones["example.com"].records == {"example.com": {"soa": [RecordValue("soa-content", 3600)]}}


def test_bucket_into_zones_apex_itself_matches() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="example.com", rtype="txt", content="hello", ttl=None),
    ]
    zones = bucket_into_zones(records, ["example.com"])
    assert zones["example.com"].records["example.com"]["txt"] == [RecordValue("hello")]


def test_bucket_into_zones_skips_implicit_ptr_without_reverse_zone() -> None:
    records = parse_tinydns_data(
        "Zexample.com:ns1.example.com.:hostmaster.example.com.:1:16384:2048:1048576:2560:3600\n"
        "=app.example.com:198.51.100.7"
    )
    dropped: list[ParsedRecord] = []
    zones = bucket_into_zones(records, zone_apexes_from_records(records), dropped)
    assert zones["example.com"].records["app.example.com"]["a"] == [RecordValue("198.51.100.7")]
    assert [(rec.owner, rec.rtype) for rec in dropped] == [("7.100.51.198.in-addr.arpa", "ptr")]


def test_bucket_into_zones_explicit_ptr_without_reverse_zone_still_raises() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="7.100.51.198.in-addr.arpa", rtype="ptr", content="app.example.com.", ttl=None),
    ]
    try:
        bucket_into_zones(records, ["example.com"], [])
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "no zone apex matches" in str(e)


def test_bucket_into_zones_unmatched_owner_raises() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="app.unrelated.com", rtype="a", content="203.0.113.10", ttl=None),
    ]
    try:
        bucket_into_zones(records, ["example.com"])
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "no zone apex matches" in str(e)


def test_bucket_into_zones_soa_with_no_ttl_raises() -> None:
    # No invented fallback default -- a zone whose SOA carries no explicit
    # ttl must fail loudly rather than silently pick a made-up number
    # (an earlier version of this function assumed 3600, unverified
    # against tinydns's actual behavior).
    records = [ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=None)]
    try:
        bucket_into_zones(records, ["example.com"])
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "no explicit ttl" in str(e)


def test_bucket_into_zones_missing_soa_entirely_raises() -> None:
    records = [ParsedRecord(owner="app.example.com", rtype="a", content="203.0.113.10", ttl=None)]
    try:
        bucket_into_zones(records, ["example.com"])
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "no explicit ttl" in str(e)


def test_bucket_into_zones_with_issues_skips_unplaceable_records() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="x", ttl=3600),
        ParsedRecord(owner="example.org", rtype="soa", content="x"),
        ParsedRecord(owner="app.example.com", rtype="a", content="203.0.113.1"),
        ParsedRecord(owner="app.example.org", rtype="a", content="203.0.113.2"),
        ParsedRecord(owner="stray.example.net", rtype="a", content="203.0.113.3"),
    ]
    issues: list[ZoneIssue] = []
    zones = bucket_into_zones(records, ["example.com", "example.org"], issues=issues)
    assert list(zones) == ["example.com"]
    assert set(zones["example.com"].records) == {"example.com", "app.example.com"}
    assert [issue.subject for issue in issues] == ["example.org", "stray.example.net"]


def test_bucket_into_zones_with_issues_skips_a_cname_that_conflicts() -> None:
    # #16's own documented oddity: a name carrying an A record (from NS
    # glue) and a CNAME too. The A is kept; the CNAME can't be served
    # alongside it (RFC 1034 section 3.6.2), so it's skipped and reported.
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="dns1.example.com", rtype="a", content="203.0.113.1"),
        ParsedRecord(owner="dns1.example.com", rtype="cname", content="other.example.com."),
        ParsedRecord(owner="www.example.com", rtype="cname", content="a.example.com."),
        ParsedRecord(owner="www.example.com", rtype="cname", content="b.example.com."),
    ]
    issues: list[ZoneIssue] = []
    zones = bucket_into_zones(records, ["example.com"], issues=issues)
    assert zones["example.com"].records["dns1.example.com"] == {"a": [RecordValue("203.0.113.1")]}
    assert zones["example.com"].records["www.example.com"] == {"cname": [RecordValue("a.example.com.")]}
    assert [(i.subject, i.problem.split(" (")[0]) for i in issues] == [
        ("dns1.example.com", "CNAME to other.example.com. conflicts with its a records"),
        ("www.example.com", "CNAME to b.example.com. conflicts with its first CNAME"),
    ]
    assert not any(issue.blocking for issue in issues)


def test_bucket_into_zones_cname_conflict_raises_without_issues() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="dns1.example.com", rtype="a", content="203.0.113.1"),
        ParsedRecord(owner="dns1.example.com", rtype="cname", content="other.example.com."),
    ]
    with pytest.raises(ValueError, match="CNAME at 'dns1.example.com' conflicts with its a records"):
        bucket_into_zones(records, ["example.com"])


def test_bucket_into_zones_soa_ttl_sets_zone_default_ttl() -> None:
    records = [ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=7200)]
    zones = bucket_into_zones(records, ["example.com"])
    assert zones["example.com"].ttl == 7200


def test_bucket_into_zones_preserves_multiple_record_types_for_same_owner() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="app.example.com", rtype="a", content="203.0.113.1", ttl=86400),
        ParsedRecord(owner="app.example.com", rtype="txt", content='"hello"', ttl=86400),
    ]
    zones = bucket_into_zones(records, ["example.com"])
    owner_records = zones["example.com"].records["app.example.com"]
    assert owner_records["a"] == [RecordValue("203.0.113.1", 86400)]
    assert owner_records["txt"] == [RecordValue('"hello"', 86400)]


def test_bucket_into_zones_preserves_per_record_ttl_distinct_from_zone_default() -> None:
    # A source line's own ttl must survive onto its RecordValue even when
    # it differs from the zone's SOA-derived default -- it must not
    # silently collapse to that default (the bug #108's real-pdns_server
    # CI check surfaced: every record answered with the SOA's ttl instead
    # of its own).
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="app.example.com", rtype="a", content="203.0.113.10", ttl=60),
    ]
    zones = bucket_into_zones(records, ["example.com"])
    assert zones["example.com"].ttl == 3600
    assert zones["example.com"].records["app.example.com"]["a"] == [RecordValue("203.0.113.10", 60)]


def test_bucket_into_zones_no_explicit_ttl_leaves_record_value_ttl_none() -> None:
    records = [
        ParsedRecord(owner="example.com", rtype="soa", content="soa-content", ttl=3600),
        ParsedRecord(owner="app.example.com", rtype="a", content="203.0.113.10", ttl=None),
    ]
    zones = bucket_into_zones(records, ["example.com"])
    assert zones["example.com"].records["app.example.com"]["a"] == [RecordValue("203.0.113.10", None)]


# --- render_zones_yaml ------------------------------------------------------


def test_render_zones_yaml_round_trips_and_has_expected_shape() -> None:
    zones = {
        "example.com": Zone(
            apex="example.com",
            ttl=3600,
            records={
                "example.com": {
                    "soa": [RecordValue("ns1.example.com. hostmaster.example.com. 1 16384 2048 1048576 2560")]
                },
                "web.example.com": {"a": [RecordValue("203.0.113.5")]},
            },
        )
    }
    text = render_zones_yaml(zones)
    parsed = yaml.safe_load(text)
    assert parsed["domains"] == [
        {
            "domain": "example.com",
            "ttl": 3600,
            "records": {
                "example.com": [{"soa": "ns1.example.com. hostmaster.example.com. 1 16384 2048 1048576 2560"}],
                "web.example.com": [{"a": "203.0.113.5"}],
            },
        }
    ]


def test_render_zones_yaml_repeated_type_is_separate_list_entries() -> None:
    # The backend's real schema (confirmed by actually running a
    # converted zone through it, see #108) wants two separate {ns: ...}
    # list entries for two NS records -- never a single ns: [a, b] value.
    zones = {
        "example.com": Zone(
            apex="example.com",
            ttl=3600,
            records={"example.com": {"ns": [RecordValue("ns1.example.com."), RecordValue("ns2.example.com.")]}},
        )
    }
    parsed = yaml.safe_load(render_zones_yaml(zones))
    assert parsed["domains"][0]["records"]["example.com"] == [
        {"ns": "ns1.example.com."},
        {"ns": "ns2.example.com."},
    ]


def test_render_zones_yaml_cname_is_a_plain_string_value() -> None:
    zones = {
        "example.com": Zone(
            apex="example.com", ttl=3600, records={"www.example.com": {"cname": [RecordValue("web.example.com.")]}}
        )
    }
    parsed = yaml.safe_load(render_zones_yaml(zones))
    assert parsed["domains"][0]["records"]["www.example.com"] == [{"cname": "web.example.com."}]


def test_render_zones_yaml_per_record_ttl_uses_expanded_form() -> None:
    # A RecordValue with its own explicit ttl must render the backend's
    # expanded {content, ttl} form, not silently collapse to the zone's
    # single default ttl -- the actual bug this pins.
    zones = {
        "example.com": Zone(
            apex="example.com",
            ttl=3600,
            records={"app.example.com": {"a": [RecordValue("203.0.113.10", ttl=60)]}},
        )
    }
    parsed = yaml.safe_load(render_zones_yaml(zones))
    assert parsed["domains"][0]["records"]["app.example.com"] == [{"a": {"content": "203.0.113.10", "ttl": 60}}]


def test_render_zones_yaml_no_explicit_ttl_uses_plain_scalar_form() -> None:
    zones = {
        "example.com": Zone(
            apex="example.com", ttl=3600, records={"app.example.com": {"a": [RecordValue("203.0.113.10")]}}
        )
    }
    parsed = yaml.safe_load(render_zones_yaml(zones))
    assert parsed["domains"][0]["records"]["app.example.com"] == [{"a": "203.0.113.10"}]


def test_render_zones_yaml_has_generated_header_comment() -> None:
    zones = {"example.com": Zone(apex="example.com", ttl=3600, records={})}
    text = render_zones_yaml(zones, "data")
    assert text.startswith("# GENERATED by dns-tinydns-convert from data")
    assert "While data is the source of truth, edit it and convert again" in text
    assert "it is the source of truth going" not in text


def test_render_zones_yaml_multiple_zones_sorted_by_apex() -> None:
    zones = {
        "z.example.com": Zone(apex="z.example.com", ttl=3600, records={}),
        "a.example.com": Zone(apex="a.example.com", ttl=3600, records={}),
    }
    parsed = yaml.safe_load(render_zones_yaml(zones))
    assert [d["domain"] for d in parsed["domains"]] == ["a.example.com", "z.example.com"]


# --- end-to-end: parse -> bucket -> render ---------------------------------


def test_end_to_end_conversion() -> None:
    # Deliberately mixes both ttl paths: most lines carry no explicit ttl
    # (inherit the zone's SOA-derived default, rendered as a plain
    # scalar), while app.example.com's `=` line gives an explicit ttl=60
    # distinct from the zone default (3600) -- proving a source line's
    # own ttl survives into the expanded {content, ttl} form rather than
    # silently collapsing to the zone default (the bug #108's real-
    # pdns_server CI check surfaced).
    text = "\n".join(
        [
            "Zexample.com:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560:3600",
            "&example.com:203.0.113.1:ns1.example.com",
            "=app.example.com:203.0.113.2:60",
            "Cwww.example.com:app.example.com",
            "'_kerberos.example.com:EXAMPLE.COM",
            "Z113.0.203.in-addr.arpa:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560:3600",
            "&113.0.203.in-addr.arpa::ns1.example.com",
        ]
    )
    records = parse_tinydns_data(text)
    apexes = zone_apexes_from_records(records)
    zones = bucket_into_zones(records, apexes)
    parsed = yaml.safe_load(render_zones_yaml(zones))

    domains_by_name = {d["domain"]: d for d in parsed["domains"]}
    assert set(domains_by_name) == {"example.com", "113.0.203.in-addr.arpa"}

    forward = domains_by_name["example.com"]["records"]
    apex_soa_entry = next(v for entry in forward["example.com"] for k, v in entry.items() if k == "soa")
    apex_soa = apex_soa_entry["content"] if isinstance(apex_soa_entry, dict) else apex_soa_entry
    assert apex_soa.startswith("ns1.example.com. hostmaster.example.com.")
    assert {"ns": "ns1.example.com."} in forward["example.com"]
    assert forward["ns1.example.com"] == [{"a": "203.0.113.1"}]
    assert forward["app.example.com"] == [{"a": {"content": "203.0.113.2", "ttl": 60}}]
    assert forward["www.example.com"] == [{"cname": "app.example.com."}]
    assert forward["_kerberos.example.com"] == [{"txt": '"EXAMPLE.COM"'}]

    reverse = domains_by_name["113.0.203.in-addr.arpa"]["records"]
    assert reverse["2.113.0.203.in-addr.arpa"] == [{"ptr": {"content": "app.example.com.", "ttl": 60}}]
    assert {"ns": "ns1.example.com."} in reverse["113.0.203.in-addr.arpa"]


# --- validate_zones_yaml_syntax ---------------------------------------------


def test_validate_zones_yaml_syntax_accepts_well_formed_file(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("domains:\n  - domain: example.com\n    ttl: 3600\n    records:\n      example.com: []\n")
    validate_zones_yaml_syntax(path)  # must not raise


def test_validate_zones_yaml_syntax_accepts_real_render_zones_yaml_output(tmp_path: Path) -> None:
    # Pins the render/validate contract: feeds validate_zones_yaml_syntax
    # the actual output of parse -> bucket -> render_zones_yaml (not a
    # hand-typed approximation), so a shape drift in the renderer would
    # fail this test rather than only the `test_render_zones_yaml_*`
    # assertions -- see the-hcma/home-warden#114 review.
    text = "\n".join(
        [
            "Zexample.com:ns1.example.com:hostmaster.example.com:1:16384:2048:1048576:2560:3600",
            "&example.com:203.0.113.1:ns1.example.com",
            "+app.example.com:203.0.113.2:60",
        ]
    )
    records = parse_tinydns_data(text)
    apexes = zone_apexes_from_records(records)
    zones = bucket_into_zones(records, apexes)
    path = tmp_path / "zones.yml"
    path.write_text(render_zones_yaml(zones))
    validate_zones_yaml_syntax(path)  # must not raise


def test_validate_zones_yaml_syntax_missing_file_raises(tmp_path: Path) -> None:
    try:
        validate_zones_yaml_syntax(tmp_path / "missing.yml")
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "missing file" in str(e)


def test_validate_zones_yaml_syntax_invalid_yaml_raises(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("not: [valid, {")
    try:
        validate_zones_yaml_syntax(path)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "invalid YAML" in str(e)


def test_validate_zones_yaml_syntax_non_mapping_top_level_raises(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("- just\n- a\n- list\n")
    try:
        validate_zones_yaml_syntax(path)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "top-level YAML must be a mapping" in str(e)


def test_validate_zones_yaml_syntax_missing_domains_key_raises(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("something_else: true\n")
    try:
        validate_zones_yaml_syntax(path)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "missing or empty top-level 'domains' list" in str(e)


def test_validate_zones_yaml_syntax_empty_domains_list_raises(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("domains: []\n")
    try:
        validate_zones_yaml_syntax(path)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "missing or empty top-level 'domains' list" in str(e)


def test_validate_zones_yaml_syntax_non_mapping_domain_entry_raises(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("domains:\n  - just a string\n")
    try:
        validate_zones_yaml_syntax(path)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "domains[0] must be a mapping" in str(e)


def test_validate_zones_yaml_syntax_missing_required_key_raises(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("domains:\n  - domain: example.com\n    ttl: 3600\n")
    try:
        validate_zones_yaml_syntax(path)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "missing required key 'records'" in str(e)


@pytest.mark.parametrize("domain_line", ["domain:", 'domain: ""', 'domain: "."', "domain: 42"])
def test_validate_zones_yaml_syntax_empty_or_non_string_domain_raises(tmp_path: Path, domain_line: str) -> None:
    path = tmp_path / "zones.yml"
    path.write_text(f"domains:\n  - {domain_line}\n    ttl: 3600\n    records: {{}}\n")
    with pytest.raises(ValueError, match=r"domains\[0\]\.domain must be a non-empty string"):
        validate_zones_yaml_syntax(path)


def test_validate_zones_yaml_syntax_returns_parsed_document(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("domains:\n  - domain: example.com\n    ttl: 3600\n    records: {}\n")
    assert validate_zones_yaml_syntax(path)["domains"][0]["domain"] == "example.com"


def test_validate_zones_yaml_syntax_non_mapping_records_raises(tmp_path: Path) -> None:
    path = tmp_path / "zones.yml"
    path.write_text("domains:\n  - domain: example.com\n    ttl: 3600\n    records: not-a-mapping\n")
    try:
        validate_zones_yaml_syntax(path)
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "domains[0].records must be a mapping" in str(e)
