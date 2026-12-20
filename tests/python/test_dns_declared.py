"""`dns-sync --declared` and `--export`: the loader, the reconcile, the diff, the mail and the CLI.

A small in-memory Cloudflare zone (example.com) stands in for the API; sendmail is a stub that stores the message.
"""

from __future__ import annotations

import email
import email.policy
import json
import shlex
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest
import yaml

from app import catalog_checks, catalog_dns_sync_cli, dns_address_set, dns_change_mail, dns_declared
from app.catalog_checks import SyncResult
from app.dns_address_set import sync_dns_address_set
from app.dns_change_mail import ChangeMail, commit_links, committed_blob_matches, declared_file_commit, render, send
from app.dns_declared import (
    AUTO_TTL,
    DeclaredRecord,
    change_diff,
    export_yaml,
    list_zone_records,
    load_declared,
    reconcile,
    undeclared_records,
    zone_conflicts,
)
from app.dynamic_dns import DynamicDnsStorageError

GOOD = """\
zone: example.com
records:
  apex.example.com:
    a:
      addresses: [192.0.2.1]
      ttl: auto
    aaaa:
      addresses: [2001:db8::1]
      ttl: 120
  mail.example.com:
    a:
      addresses: [192.0.2.30, 192.0.2.9]
  www.example.com:
    cname:
      target: apex.example.com
      ttl: 300
"""


class FakeZone:
    """Records of example.com; the calls the syncers and the lister make."""

    def __init__(self, records: list[dict] | None = None, *, page_size: int = 100, zones=("example.com",)) -> None:
        self.zones = set(zones)
        self.ignore_ttl_patch = False
        self.records = [{"id": f"r{i}", "proxied": False, "ttl": 1, **r} for i, r in enumerate(records or [])]
        self.page_size = page_size
        self.calls: list[tuple[str, str, dict]] = []
        self.hide_page_count = False

    def __call__(self, url, headers, timeout, max_retries, *, method="GET", data=None):
        data = data or {}
        self.calls.append((method, url, data))
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path.endswith("/zones"):
            if query.get("name", [""])[0] in self.zones:
                return {"result": [{"id": "z1", "name_servers": ["ns1.example.net"]}]}
            return {"result": []}
        if method == "GET" and parsed.path.endswith("/dns_records"):
            if "name" in query:
                found = [dict(r) for r in self.records if r["name"] == query["name"][0]]
                return {"result": found, "result_info": {"total_pages": 1}}
            page = int(query.get("page", ["1"])[0])
            chunk = self.records[(page - 1) * self.page_size : page * self.page_size]
            pages = max(1, -(-len(self.records) // self.page_size))
            info = {} if self.hide_page_count else {"total_pages": pages}
            return {"result": [dict(r) for r in chunk], "result_info": info}
        if method == "PATCH":
            record = next(r for r in self.records if url.endswith("/" + r["id"]))
            record.update({k: v for k, v in data.items() if not (self.ignore_ttl_patch and k == "ttl")})
            return {"result": record}
        if method == "POST":
            record = {"id": f"r{len(self.records)}", "ttl": 1, **data}
            self.records.append(record)
            return {"result": record}
        raise AssertionError(f"unexpected call {method} {url}")

    def writes(self) -> list[tuple[str, dict]]:
        return [(m, d) for m, _, d in self.calls if m in ("PATCH", "POST")]


@pytest.fixture
def zone(monkeypatch):
    def install(records: list[dict] | None = None, **kwargs) -> FakeZone:
        fake = FakeZone(records, **kwargs)
        for module in (dns_address_set, catalog_checks, dns_declared):
            monkeypatch.setattr(module, "_cf_request", fake)
        return fake

    return install


@pytest.fixture
def declared_file(tmp_path: Path):
    def write(text: str = GOOD) -> Path:
        path = tmp_path / "external.yml"
        path.write_text(text)
        return path

    return write


LIVE = [
    {"name": "apex.example.com", "type": "A", "content": "192.0.2.1"},
    {"name": "apex.example.com", "type": "AAAA", "content": "2001:db8::1", "ttl": 120},
    {"name": "mail.example.com", "type": "A", "content": "192.0.2.30"},
    {"name": "mail.example.com", "type": "A", "content": "192.0.2.9"},
    {"name": "www.example.com", "type": "CNAME", "content": "apex.example.com", "ttl": 300},
    {"name": "old.example.com", "type": "A", "content": "192.0.2.77"},
]


def _reconcile(declared, **kwargs):
    return reconcile(declared, {"Authorization": "x"}, 5.0, 1, verify_resolution=False, **kwargs)


def test_a_declared_file_loads_into_one_record_per_name_and_type(declared_file) -> None:
    declared = load_declared(declared_file())
    assert declared.zone == "example.com"
    assert [(r.name, r.rtype, r.values, r.ttl, r.proxied) for r in declared.records] == [
        ("apex.example.com", "A", ("192.0.2.1",), AUTO_TTL, False),
        ("apex.example.com", "AAAA", ("2001:db8::1",), 120, False),
        ("mail.example.com", "A", ("192.0.2.30", "192.0.2.9"), AUTO_TTL, False),
        ("www.example.com", "CNAME", ("apex.example.com",), 300, False),
    ]


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (("zone: example.com\n", "zone: example.com\nzone: other.example\n"), "duplicate key"),
        (("zone: example.com\n", "zone: Example.COM\n"), "valid lower-case zone name"),
        (("      ttl: 120\n", "      ttl: 30\n"), "ttl must be"),
        (("      ttl: 120\n", "      ttl: true\n"), "ttl must be"),
        (("[192.0.2.1]", "[2001:db8::2]"), "holds AAAA"),
        (("[192.0.2.1]", "[192.0.2.1, 2001:db8::2]"), "cannot be mixed"),
        (("[192.0.2.1]", "[]"), "non-empty list"),
        (("[192.0.2.1]", "[fe80::1%eth0]"), "scope identifier"),
        (("target: apex.example.com", "target: 192.0.2.5"), "IP address"),
        (("target: apex.example.com", "target: www.example.com"), "point at itself"),
        (("  www.example.com:\n", "  www.other.org:\n"), "inside the zone"),
        (("      ttl: 300\n", "      ttl: 300\n      proxied: yes please\n"), "proxied must be true or false"),
        (("    cname:\n", "    txt:\n"), "unknown record type"),
        (("zone: example.com\n", "zone: example.com\nextra: 1\n"), "unknown top-level"),
    ],
)
def test_a_bad_declared_file_is_refused_with_the_file_named(declared_file, edit, message) -> None:
    path = declared_file(GOOD.replace(*edit))
    with pytest.raises(ValueError, match=message) as raised:
        load_declared(path)
    assert str(path) in str(raised.value)


def test_a_cname_next_to_addresses_or_at_the_apex_is_refused(declared_file) -> None:
    both = GOOD.replace("    cname:\n", "    a:\n      addresses: [192.0.2.5]\n    cname:\n")
    with pytest.raises(ValueError, match="cannot sit next to an address record"):
        load_declared(declared_file(both))
    apex = "zone: example.com\nrecords:\n  example.com:\n    cname:\n      target: x.example.net\n"
    with pytest.raises(ValueError, match="apex cannot be a CNAME"):
        load_declared(declared_file(apex))


def test_a_missing_file_is_a_value_error_naming_it(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="cannot read"):
        load_declared(tmp_path / "nope.yml")


def test_reconcile_leaves_a_zone_that_already_matches_alone(zone, declared_file) -> None:
    fake = zone(LIVE)
    results = _reconcile(load_declared(declared_file()))
    assert [r.status for r in results] == ["noop", "noop", "noop", "noop"], [r.detail for r in results]
    assert fake.writes() == []


def test_reconcile_does_not_write_a_name_dynamic_dns_owns(zone, declared_file) -> None:
    fake = zone(LIVE)
    results = _reconcile(load_declared(declared_file()), skip_names=frozenset({"apex.example.com"}))
    by_service = {r.service: r.status for r in results}
    assert by_service["apex.example.com A"] == "manual"
    assert by_service["apex.example.com AAAA"] == "manual"
    assert by_service["www.example.com CNAME"] == "noop"
    assert [body.get("name") for _method, body in fake.writes()] == []


def test_reconcile_creates_and_adjusts_only_what_differs(zone, declared_file) -> None:
    fake = zone(
        [
            {"name": "apex.example.com", "type": "A", "content": "192.0.2.1", "ttl": 600},
            {"name": "mail.example.com", "type": "A", "content": "192.0.2.30"},
            {"name": "www.example.com", "type": "CNAME", "content": "apex.example.com", "ttl": 300},
        ]
    )
    results = _reconcile(load_declared(declared_file()))
    assert {r.service: r.status for r in results} == {
        "apex.example.com A": "updated",  # ttl 600 -> auto
        "apex.example.com AAAA": "created",  # a dual-stack name: the AAAA beside the existing A
        "mail.example.com A": "created",  # the second address of the set
        "www.example.com CNAME": "noop",
    }
    assert (
        "POST",
        {"type": "AAAA", "name": "apex.example.com", "content": "2001:db8::1", "proxied": False, "ttl": 120},
    ) in fake.writes()
    assert ("PATCH", {"proxied": False, "ttl": AUTO_TTL}) in fake.writes()
    assert sorted(r["content"] for r in fake.records if r["name"] == "mail.example.com") == ["192.0.2.30", "192.0.2.9"]


def test_a_dry_run_reports_the_changes_and_writes_nothing(zone, declared_file) -> None:
    fake = zone([{"name": "www.example.com", "type": "CNAME", "content": "other.example.net", "ttl": 300}])
    results = _reconcile(load_declared(declared_file()), dry_run=True)
    assert sorted(r.status for r in results) == ["would-create", "would-create", "would-create", "would-update"]
    assert fake.writes() == []


def test_a_cname_where_an_address_record_sits_is_refused_not_replaced(zone, declared_file) -> None:
    fake = zone([{"name": "www.example.com", "type": "A", "content": "192.0.2.5", "ttl": 300}])
    results = _reconcile(load_declared(declared_file()))
    refused = next(r for r in results if r.service == "www.example.com CNAME")
    assert refused.status == "failed" and "different type" in refused.detail
    assert not any(d.get("name") == "www.example.com" for _, d in fake.writes())


def test_the_other_address_family_is_refused_unless_the_caller_allows_it(zone) -> None:
    zone([{"name": "apex.example.com", "type": "AAAA", "content": "2001:db8::1"}])
    service = {"server_name": "apex.example.com"}
    refused = sync_dns_address_set("apex", service, ["192.0.2.1"], {"a": "b"}, 5.0, 1, verify_resolution=False)
    assert refused.status == "failed" and "different type" in refused.detail
    allowed = sync_dns_address_set(
        "apex", service, ["192.0.2.1"], {"a": "b"}, 5.0, 1, verify_resolution=False, allow_other_family=True
    )
    assert allowed.status == "created", allowed.detail


def test_the_zone_listing_follows_every_page_and_keeps_only_address_and_cname_records(zone) -> None:
    fake = zone([*LIVE, {"name": "example.com", "type": "MX", "content": "mx.example.net"}], page_size=2)
    live = list_zone_records("example.com", {"a": "b"}, 5.0, 1)
    assert len(live) == len(LIVE)
    assert {r["type"] for r in live} == {"A", "AAAA", "CNAME"}
    assert sum(1 for m, u, _ in fake.calls if m == "GET" and "page=" in u) == 4


def test_a_listing_that_cannot_be_shown_complete_is_an_error(zone) -> None:
    fake = zone([{"name": f"h{i}.example.com", "type": "A", "content": "192.0.2.1"} for i in range(100)])
    fake.hide_page_count = True
    with pytest.raises(RuntimeError, match="no page count"):
        list_zone_records("example.com", {"a": "b"}, 5.0, 1)
    with pytest.raises(RuntimeError, match="no Cloudflare zone named other.org"):
        list_zone_records("other.org", {"a": "b"}, 5.0, 1)


def test_an_export_loads_back_into_the_same_declared_records(zone, declared_file) -> None:
    zone(LIVE)
    text = export_yaml("example.com", list_zone_records("example.com", {"a": "b"}, 5.0, 1))
    assert text.startswith("# Exported from the Cloudflare zone example.com")
    assert "  apex.example.com:\n    a:\n      addresses: [192.0.2.1]\n      ttl: auto\n    aaaa:" in text
    exported = load_declared(declared_file(text))
    assert {r.name for r in exported.records} == {
        "apex.example.com",
        "mail.example.com",
        "old.example.com",
        "www.example.com",
    }
    assert next(r for r in exported.records if r.name == "mail.example.com").values == ("192.0.2.30", "192.0.2.9")


def test_a_set_with_mixed_ttls_cannot_be_exported() -> None:
    live = [
        {"name": "m.example.com", "type": "A", "content": "192.0.2.1", "ttl": 60},
        {"name": "m.example.com", "type": "A", "content": "192.0.2.2", "ttl": 120},
    ]
    with pytest.raises(ValueError, match="different TTL or proxied"):
        export_yaml("example.com", live)


def test_records_the_file_does_not_list_are_reported_as_undeclared(zone, declared_file) -> None:
    zone(LIVE)
    declared = load_declared(declared_file())
    live = list_zone_records("example.com", {"a": "b"}, 5.0, 1)
    assert [(r["name"], r["type"]) for r in undeclared_records(declared, live)] == [("old.example.com", "A")]


def test_the_diff_shows_removed_kept_and_added_records_and_a_ttl_change(zone, declared_file) -> None:
    zone(
        [
            {"name": "apex.example.com", "type": "A", "content": "192.0.2.1", "ttl": 600},
            {"name": "mail.example.com", "type": "A", "content": "192.0.2.30"},
            {"name": "mail.example.com", "type": "A", "content": "192.0.2.99"},
        ]
    )
    declared = load_declared(declared_file())
    before = list_zone_records("example.com", {"a": "b"}, 5.0, 1)
    results = [
        SyncResult("apex.example.com A", "updated", ""),
        SyncResult("apex.example.com AAAA", "created", ""),
        SyncResult("mail.example.com A", "updated", ""),
        SyncResult("www.example.com CNAME", "noop", ""),
    ]
    assert change_diff(declared, before, results).split("\n") == [
        "### apex.example.com A",
        "@@ zone example.com @@",
        "-192.0.2.1  (ttl 600, dns only)",
        "+192.0.2.1  (ttl auto, dns only)",
        "### apex.example.com AAAA",
        "@@ zone example.com @@",
        "+2001:db8::1  (ttl 120, dns only)",
        "### mail.example.com A",
        "@@ zone example.com @@",
        "-192.0.2.99  (ttl auto, dns only)",
        " 192.0.2.30  (ttl auto, dns only)",
        "+192.0.2.9  (ttl auto, dns only)",
    ]
    assert change_diff(declared, before, [SyncResult("www.example.com CNAME", "noop", "")]) == ""


def test_commit_links_name_the_commit_the_pull_request_and_the_issues() -> None:
    links = commit_links("https://example.org/r", "a" * 40, "feat: x for #83 and #29 (#88)")
    assert links == [
        ("Commit", "a" * 12, f"https://example.org/r/commit/{'a' * 40}"),
        ("Pull request", "#88", "https://example.org/r/pull/88"),
        ("Issue", "#83", "https://example.org/r/issues/83"),
        ("Issue", "#29", "https://example.org/r/issues/29"),
    ]
    assert commit_links("", "a" * 40, "x") == []


def test_the_commit_of_the_declared_file_is_read_from_its_checkout(tmp_path: Path) -> None:
    assert declared_file_commit(tmp_path / "none.yml") is None
    repo = tmp_path / "repo"
    repo.mkdir()
    env = ["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "external.yml").write_text("zone: example.com\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), *env, "commit", "-q", "-m", "declare (#7)"], check=True)
    commit, subject, clean = declared_file_commit(repo / "external.yml") or ("", "", False)
    assert len(commit) == 40 and subject == "declare (#7)" and clean is True
    (repo / "external.yml").write_text("zone: example.com\n# edited, not committed\n")
    assert declared_file_commit(repo / "external.yml") == (commit, subject, False)


def test_declared_file_commit_ignores_inherited_git_location_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GIT_DIR must not make a dirty file look clean via another repository."""
    other = tmp_path / "other"
    other.mkdir()
    env = ["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(other)], check=True)
    (other / "external.yml").write_text("zone: example.com\n")
    subprocess.run(["git", "-C", str(other), "add", "."], check=True)
    subprocess.run(["git", "-C", str(other), *env, "commit", "-q", "-m", "clean other"], check=True)
    other_git = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "--absolute-git-dir"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    path = repo / "external.yml"
    path.write_text("zone: example.com\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), *env, "commit", "-q", "-m", "declare (#7)"], check=True)
    path.write_text("zone: example.com\n# dirty\n")
    commit, subject, _ = declared_file_commit(path) or ("", "", False)

    monkeypatch.setenv("GIT_DIR", other_git)
    monkeypatch.setenv("GIT_WORK_TREE", str(other))
    assert declared_file_commit(path) == (commit, subject, False)
    assert committed_blob_matches(path, path.read_bytes(), commit=commit) is False
    assert committed_blob_matches(path, b"zone: example.com\n", commit=commit) is True


def _stub_sendmail(tmp_path: Path, exit_code: int = 0) -> tuple[str, Path]:
    out = tmp_path / "sent.eml"
    script = tmp_path / "sendmail"
    script.write_text(f"import sys\nopen({str(out)!r}, 'wb').write(sys.stdin.buffer.read())\nsys.exit({exit_code})\n")
    return f"{sys.executable} {script}", out


def test_the_mail_is_multipart_with_plain_text_first_and_a_coloured_diff(tmp_path: Path) -> None:
    command, out = _stub_sendmail(tmp_path)
    mail = ChangeMail(
        subject="dns-sync on host1: reconciled example.com (1 updated)",
        facts=[
            ("Host", "host1", None),
            ("Pull request", "#88 https://x/pull/88", '<a href="https://x/pull/88">#88</a>'),
        ],
        notes=["FAILED: a.example.com A: <boom> & more"],
        diff="### a.example.com A\n@@ zone example.com @@\n-192.0.2.1  (ttl 1)\n+192.0.2.2  (ttl 1)",
    )
    assert send(mail, "root", command) is True
    message = email.message_from_bytes(out.read_bytes(), policy=email.policy.default)
    assert message["To"] == "root" and message["Subject"] == mail.subject
    assert "Home Warden (" in str(message["From"])
    assert "<home-warden@" in str(message["From"])
    assert message.get_content_type() == "multipart/alternative"
    assert [part.get_content_type() for part in message.iter_parts()] == ["text/plain", "text/html"]
    plain, rich = message.get_body(("plain",)), message.get_body(("html",))
    assert plain is not None and rich is not None
    text, page = plain.get_content(), rich.get_content()
    assert "Host: host1" in text and "Pull request: #88 https://x/pull/88" in text and "+192.0.2.2" in text
    assert "Sent by: Home Warden on " in text and "declared DNS (change)" in text
    assert "declared DNS (change)" in page
    assert 'background:#ffffff;color:#1f2328">Sent by: Home Warden on ' in page
    assert "background:#e6ffec;color:#116329" in page and "background:#ffebe9;color:#82071e" in page
    assert "background:#fff8c5;color:#1f2328" in page and "&lt;boom&gt; &amp; more" in page
    assert '<a href="https://x/pull/88"' not in text and '<a href="https://x/pull/88">#88</a>' in page


def test_a_long_diff_is_cut_with_a_note_and_a_failed_hand_over_is_reported(tmp_path: Path) -> None:
    diff = "\n".join(f"+line {i} " + "x" * 80 for i in range(400))
    plain, _ = render(ChangeMail(subject="s", diff=diff))
    assert "more line(s): see the snapshot" in plain and len(plain) < len(diff)
    bad, _ = _stub_sendmail(tmp_path, exit_code=1)
    assert send(ChangeMail(subject="s"), "root", bad) is False
    assert send(ChangeMail(subject="s"), "root", str(tmp_path / "no-such-command")) is False


def test_the_mail_settings_come_from_the_environment(monkeypatch) -> None:
    monkeypatch.delenv("DNS_SYNC_MAIL_TO", raising=False)
    monkeypatch.delenv("DNS_SYNC_MAIL_CMD", raising=False)
    monkeypatch.delenv("DNS_SYNC_REPO_URL", raising=False)
    assert dns_change_mail.mail_settings() == ("root", "/usr/sbin/sendmail -t")
    monkeypatch.setenv("DNS_SYNC_MAIL_TO", "me@example.org")
    monkeypatch.setenv("DNS_SYNC_MAIL_CMD", "/bin/true")
    assert dns_change_mail.mail_settings() == ("me@example.org", "/bin/true")


def _cli(monkeypatch, tmp_path: Path, declared_file, extra: list[str], *, results=None, live=None, mail_ok=True):
    """Run main() for --declared with the network pieces stubbed; returns (sent mails, reconcile calls, snapshots)."""
    creds = tmp_path / "cloudflare.ini"
    creds.write_text("dns_cloudflare_api_token = supersecret\n")
    argv = ["catalog-dns-sync", "--declared", str(declared_file()), "--cloudflare-credentials", str(creds)]
    argv += ["--snapshot-dir", str(tmp_path / "snaps"), *extra]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(catalog_dns_sync_cli, "enforce_host_guard", lambda caller: True)
    monkeypatch.setattr(catalog_dns_sync_cli, "owned_names", lambda path=None: frozenset())
    sent: list[ChangeMail] = []
    reconciled: list[bool] = []
    snaps: list[Path] = []

    def fake_reconcile(declared, *a, dry_run=False, **kw):
        reconciled.append(dry_run)
        return results if results is not None else [SyncResult("www.example.com CNAME", "updated", "ok")]

    monkeypatch.setattr(catalog_dns_sync_cli, "reconcile", fake_reconcile)
    monkeypatch.setattr(catalog_dns_sync_cli, "zone_conflicts", lambda *a, **kw: [])
    monkeypatch.setattr(
        catalog_dns_sync_cli, "list_zone_records", lambda *a, **kw: live if live is not None else list(LIVE)
    )
    monkeypatch.setattr(catalog_dns_sync_cli, "take_snapshot", lambda *a, **kw: {"version": 1, "entries": []})
    monkeypatch.setattr(catalog_dns_sync_cli, "write_snapshot", lambda path, snap: snaps.append(path))
    monkeypatch.setattr(catalog_dns_sync_cli, "send", lambda mail, to, cmd: sent.append(mail) or mail_ok)
    return sent, reconciled, snaps


def test_cli_a_name_dynamic_dns_owns_is_refused_before_any_snapshot(
    monkeypatch, tmp_path, declared_file, capsys
) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.setattr(catalog_dns_sync_cli, "owned_names", lambda path=None: frozenset({"apex.example.com"}))
    assert catalog_dns_sync_cli.main() == 1
    assert reconciled == [] and snaps == [] and sent == []
    err = capsys.readouterr().err
    assert "apex.example.com" in err and "dynamic DNS" in err


def test_cli_an_unreadable_dynamic_dns_config_is_a_usage_error(monkeypatch, tmp_path, declared_file, capsys) -> None:
    _cli(monkeypatch, tmp_path, declared_file, [])

    def unreadable(path=None) -> frozenset[str]:
        raise DynamicDnsStorageError("config.toml cannot be read")

    monkeypatch.setattr(catalog_dns_sync_cli, "owned_names", unreadable)
    assert catalog_dns_sync_cli.main() == 2
    assert "cannot be read" in capsys.readouterr().err


def test_cli_a_real_run_snapshots_reconciles_and_mails_the_change(monkeypatch, tmp_path, declared_file, capsys) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, [])
    assert catalog_dns_sync_cli.main() == 0
    assert reconciled == [False] and len(snaps) == 1
    assert len(sent) == 1
    facts = {label: text for label, text, _ in sent[0].facts}
    assert facts["Zone"] == "example.com" and facts["Result"] == "1 updated"
    put_back = facts["Put back"]
    assert "systemctl cat home-warden-declared-dns.path" in put_back
    assert "home-warden-declared-dns.timer" in put_back
    assert "fi &&" in put_back
    assert f"--restore {snaps[0]}" in put_back or f"--restore '{snaps[0]}'" in put_back
    assert f"--cloudflare-credentials {tmp_path / 'cloudflare.ini'}" in put_back or (
        f"--cloudflare-credentials '{tmp_path / 'cloudflare.ini'}'" in put_back
    )
    assert "stop home-warden-declared-dns.service" in put_back
    assert "catalog-dns-sync --restore" in put_back
    assert "then revert" not in put_back
    assert any("NOT DECLARED (left alone): A old.example.com" in n for n in sent[0].notes)
    assert any("stops the declared-dns path/timer" in n for n in sent[0].notes)
    assert any("committed declaration is reverted" in n for n in sent[0].notes)
    assert "reconciled example.com" in sent[0].subject
    err = capsys.readouterr().err
    assert "snapshot written to" in err and "NOT DECLARED: A old.example.com 192.0.2.77" in err


def test_cli_a_dry_run_prints_the_diff_and_neither_snapshots_nor_mails(
    monkeypatch, tmp_path, declared_file, capsys
) -> None:
    results = [SyncResult("apex.example.com A", "would-update", "x"), SyncResult("mail.example.com A", "noop", "")]
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--dry-run"], results=results)
    assert catalog_dns_sync_cli.main() == 0
    assert reconciled == [True] and snaps == [] and sent == []
    err = capsys.readouterr().err
    assert "### apex.example.com A" in err and "1 of 2 declared record set(s) would change" in err


def test_cli_no_mail_and_no_change_send_nothing_and_a_failed_hand_over_is_an_error(
    monkeypatch, tmp_path, declared_file, capsys
) -> None:
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, ["--no-mail"])
    assert catalog_dns_sync_cli.main() == 0 and sent == []
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, [], results=[SyncResult("a A", "noop", "")])
    assert catalog_dns_sync_cli.main() == 0 and sent == []
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, [], mail_ok=False)
    assert catalog_dns_sync_cli.main() == 1
    assert "ERROR: DNS_SYNC_MAIL_FAILED" in capsys.readouterr().err


def test_cli_a_failed_record_exits_1_and_is_in_the_mail(monkeypatch, tmp_path, declared_file) -> None:
    results = [SyncResult("a.example.com A", "failed", "boom"), SyncResult("b.example.com A", "created", "ok")]
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, [], results=results)
    assert catalog_dns_sync_cli.main() == 1
    assert "FAILED: a.example.com A: boom" in sent[0].notes and "1 created, 1 failed" in sent[0].subject


def test_cli_a_zone_that_cannot_be_listed_stops_before_any_write(monkeypatch, tmp_path, declared_file, capsys) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, [])

    def boom(*a, **kw):
        raise RuntimeError("API down")

    monkeypatch.setattr(catalog_dns_sync_cli, "list_zone_records", boom)
    assert catalog_dns_sync_cli.main() == 1
    assert reconciled == [] and snaps == [] and sent == []
    assert "refusing to reconcile" in capsys.readouterr().err


@pytest.mark.parametrize(
    "extra", [["--target", "192.0.2.1"], ["--service", "x"], ["--dns-only", "a.example.com"], ["--old-target", "x"]]
)
def test_cli_the_catalog_sync_flags_cannot_be_combined_with_declared(
    monkeypatch, tmp_path, declared_file, capsys, extra
) -> None:
    _, reconciled, _ = _cli(monkeypatch, tmp_path, declared_file, extra)
    assert catalog_dns_sync_cli.main() == 2
    assert "--declared can't be combined with" in capsys.readouterr().err and reconciled == []


def test_cli_the_environment_target_is_not_a_conflict(monkeypatch, tmp_path, declared_file) -> None:
    monkeypatch.setenv("DNS_SYNC_TARGET", "192.0.2.1")
    _cli(monkeypatch, tmp_path, declared_file, [])
    assert catalog_dns_sync_cli.main() == 0


def test_cli_a_bad_declared_file_is_a_usage_error(monkeypatch, tmp_path, declared_file, capsys) -> None:
    _, reconciled, _ = _cli(monkeypatch, tmp_path, declared_file, [])
    bad = tmp_path / "bad.yml"
    bad.write_text("zone: example.com\nrecords: {}\n")
    monkeypatch.setattr(sys, "argv", [a if a != str(declared_file()) else str(bad) for a in sys.argv])
    assert catalog_dns_sync_cli.main() == 2
    assert "records must be a non-empty mapping" in capsys.readouterr().err and reconciled == []


def test_cli_export_prints_the_zone_in_the_declared_shape_and_is_exclusive(
    monkeypatch, tmp_path, declared_file, capsys
) -> None:
    _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-dns-sync", "--export", "example.com", "--cloudflare-credentials", str(tmp_path / "cloudflare.ini")],
    )
    assert catalog_dns_sync_cli.main() == 0
    out = capsys.readouterr().out
    assert out.startswith("# Exported from the Cloudflare zone example.com") and "mail.example.com:" in out
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-dns-sync", "--export", "example.com", "--declared", "f.yml", "--cloudflare-credentials", "c"],
    )
    assert catalog_dns_sync_cli.main() == 2
    assert "can't be combined with" in capsys.readouterr().err


def test_a_declared_record_is_immutable_and_hashable() -> None:
    record = DeclaredRecord("a.example.com", "A", ("192.0.2.1",), AUTO_TTL, False)
    assert hash(record) == hash(DeclaredRecord("a.example.com", "A", ("192.0.2.1",), AUTO_TTL, False))
    with pytest.raises(AttributeError):
        record.ttl = 5  # type: ignore[misc]


def test_the_json_results_stay_machine_readable(monkeypatch, tmp_path, declared_file, capsys) -> None:
    _cli(monkeypatch, tmp_path, declared_file, ["--no-mail"])
    assert catalog_dns_sync_cli.main() == 0
    assert json.loads(capsys.readouterr().out) == [
        {"service": "www.example.com CNAME", "status": "updated", "detail": "ok"}
    ]


def test_reconcile_gives_a_cname_no_leave_to_sit_next_to_an_address_record(zone, declared_file) -> None:
    fake = zone([{"name": "www.example.com", "type": "A", "content": "192.0.2.5", "ttl": 300}])
    results = _reconcile(load_declared(declared_file()))
    cname = next(r for r in results if r.service == "www.example.com CNAME")
    assert cname.status == "failed" and "different type" in cname.detail
    assert not any(d.get("name") == "www.example.com" for _, d in fake.writes())


def test_an_export_quotes_what_yaml_would_read_differently(declared_file) -> None:
    live = [
        {"name": "*.example.com", "type": "A", "content": "192.0.2.1", "ttl": 1},
        {"name": "v6.example.com", "type": "AAAA", "content": "2001:1:2:3:4:5:6:7", "ttl": 1},
    ]
    text = export_yaml("example.com", live)
    assert '  "*.example.com":' in text and 'addresses: ["2001:1:2:3:4:5:6:7"]' in text
    data = yaml.safe_load(text)
    assert data["records"]["v6.example.com"]["aaaa"]["addresses"] == ["2001:1:2:3:4:5:6:7"]
    assert "*.example.com" in data["records"]
    with pytest.raises(ValueError, match="not a valid lower-case name"):
        load_declared(declared_file(text))


@pytest.mark.parametrize("flag", ["--targ", "--serv", "--dns-o", "--old-t", "--dry"])
def test_cli_an_abbreviated_flag_is_refused_not_ignored(monkeypatch, tmp_path, declared_file, flag) -> None:
    _cli(monkeypatch, tmp_path, declared_file, [flag, "x"])
    with pytest.raises(SystemExit) as raised:
        catalog_dns_sync_cli.main()
    assert raised.value.code == 2


def _git_repo(tmp_path: Path, remote: str | None) -> Path:
    repo = tmp_path / "checkout"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    if remote is not None:
        subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", remote], check=True)
    (repo / "external.yml").write_text("zone: example.com\n")
    return repo / "external.yml"


@pytest.mark.parametrize(
    ("remote", "expected"),
    [
        ("https://example.org/org/repo.git", "https://example.org/org/repo"),
        ("git@example.org:org/repo.git", "https://example.org/org/repo"),
        ("ssh://git@example.org/org/repo", "https://example.org/org/repo"),
        ("ssh://git@example.org:2222/org/repo.git", "https://example.org/org/repo"),
        ("https://example.org:8443/org/repo.git", "https://example.org:8443/org/repo"),
        ("https://user:token@example.org/org/repo.git", "https://example.org/org/repo"),
        ("/some/local/path", ""),
    ],
)
def test_the_repository_url_comes_from_the_checkouts_origin_without_credentials(
    tmp_path: Path, monkeypatch, remote: str, expected: str
) -> None:
    monkeypatch.delenv("DNS_SYNC_REPO_URL", raising=False)
    url = dns_change_mail.repo_url_for(_git_repo(tmp_path, remote))
    assert url == expected
    assert "token" not in url


def test_the_repository_url_has_no_default_and_the_environment_wins(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("DNS_SYNC_REPO_URL", raising=False)
    assert dns_change_mail.repo_url_for(tmp_path / "not-in-a-checkout" / "external.yml") == ""
    assert dns_change_mail.repo_url_for(_git_repo(tmp_path, None)) == ""
    monkeypatch.setenv("DNS_SYNC_REPO_URL", "https://example.net/x/")
    assert dns_change_mail.repo_url_for(tmp_path / "anything.yml") == "https://example.net/x"


def test_the_mail_of_a_file_with_uncommitted_changes_names_no_commit(monkeypatch, tmp_path, declared_file) -> None:
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.setattr(
        catalog_dns_sync_cli, "declared_file_commit", lambda path: ("a" * 40, "declare the records (#7)", False)
    )
    assert catalog_dns_sync_cli.main() == 0
    facts = {label: text for label, text, _ in sent[0].facts}
    assert facts["Declared file state"] == "has uncommitted changes; no commit is named"
    assert not {"Commit", "Pull request", "Subject"} & set(facts)
    assert sent[0].notes[0].startswith("The declared file has uncommitted changes")


def test_the_mail_still_sends_when_git_times_out_after_the_write(monkeypatch, tmp_path, declared_file) -> None:
    # Writes already landed: a timeout must not traceback; mail goes out without naming a commit.
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, [])

    def boom(_path: Path) -> None:
        raise subprocess.TimeoutExpired(cmd="git", timeout=10)

    monkeypatch.setattr(catalog_dns_sync_cli, "declared_file_commit", boom)
    assert catalog_dns_sync_cli.main() == 0
    assert reconciled == [False] and len(snaps) == 1 and len(sent) == 1
    facts = {label: text for label, text, _ in sent[0].facts}
    assert "Commit" not in facts and "Declared file state" not in facts


def test_declared_file_commit_raises_when_git_times_out(monkeypatch, tmp_path: Path) -> None:
    path = _git_repo(tmp_path, None)
    real_run = subprocess.run

    def slow(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        cmd = args[0] if args else None
        if isinstance(cmd, list) and "status" in cmd:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)
        return real_run(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(subprocess, "run", slow)
    with pytest.raises(subprocess.TimeoutExpired):
        declared_file_commit(path)


def test_cli_require_committed_refuses_an_uncommitted_file(monkeypatch, tmp_path, declared_file, capsys) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--require-committed"])
    monkeypatch.setattr(
        catalog_dns_sync_cli, "declared_file_commit", lambda path: ("a" * 40, "declare the records (#7)", False)
    )
    assert catalog_dns_sync_cli.main() == 2
    assert reconciled == [] and snaps == [] and sent == []
    err = capsys.readouterr().err
    assert "--require-committed" in err and "uncommitted" in err


def test_cli_require_committed_refuses_a_never_committed_file(monkeypatch, tmp_path, declared_file, capsys) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--require-committed"])
    monkeypatch.setattr(catalog_dns_sync_cli, "declared_file_commit", lambda path: ("", "", False))
    assert catalog_dns_sync_cli.main() == 2
    assert reconciled == [] and snaps == [] and sent == []
    assert "never committed" in capsys.readouterr().err


def test_cli_require_committed_refuses_a_file_outside_a_checkout(monkeypatch, tmp_path, declared_file, capsys) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--require-committed"])
    monkeypatch.setattr(catalog_dns_sync_cli, "declared_file_commit", lambda path: None)
    assert catalog_dns_sync_cli.main() == 2
    assert reconciled == [] and snaps == [] and sent == []
    err = capsys.readouterr().err
    assert "not in a git checkout" in err and "refusing" in err


def test_cli_require_committed_refuses_when_git_times_out(monkeypatch, tmp_path, declared_file, capsys) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--require-committed"])

    def boom(_path: Path) -> None:
        raise subprocess.TimeoutExpired(cmd="git", timeout=10)

    monkeypatch.setattr(catalog_dns_sync_cli, "declared_file_commit", boom)
    assert catalog_dns_sync_cli.main() == 2
    assert reconciled == [] and snaps == [] and sent == []
    assert "git timed out" in capsys.readouterr().err


def test_cli_require_committed_alone_is_a_usage_error(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["catalog-dns-sync", "--require-committed"])
    monkeypatch.setattr(catalog_dns_sync_cli, "enforce_host_guard", lambda _label: True)
    assert catalog_dns_sync_cli.main() == 2
    assert "--require-committed needs --declared" in capsys.readouterr().err


def test_cli_require_committed_with_export_alone_is_a_usage_error(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-dns-sync", "--export", "example.com", "--require-committed", "--cloudflare-credentials", "c"],
    )
    monkeypatch.setattr(catalog_dns_sync_cli, "enforce_host_guard", lambda _label: True)
    assert catalog_dns_sync_cli.main() == 2
    assert "--require-committed needs --declared" in capsys.readouterr().err


def test_cli_require_committed_still_reconciles_a_clean_commit(monkeypatch, tmp_path, declared_file) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--require-committed"])
    monkeypatch.setattr(
        catalog_dns_sync_cli, "declared_file_commit", lambda path: ("b" * 40, "declare the records (#7)", True)
    )
    monkeypatch.setattr(catalog_dns_sync_cli, "committed_blob_matches", lambda path, content, *, commit: True)
    assert catalog_dns_sync_cli.main() == 0
    assert reconciled == [False] and len(snaps) == 1 and len(sent) == 1


def test_cli_require_committed_refuses_when_read_bytes_are_not_the_pinned_commit(
    monkeypatch, tmp_path, declared_file, capsys
) -> None:
    """Bytes must match the pinned commit, not whatever HEAD is after a mid-flight pull."""
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--require-committed"])
    pinned = "b" * 40
    seen: dict[str, str] = {}
    monkeypatch.setattr(
        catalog_dns_sync_cli, "declared_file_commit", lambda path: (pinned, "declare the records (#7)", True)
    )

    def capture(path: Path, content: bytes, *, commit: str) -> bool:
        seen["commit"] = commit
        return False

    monkeypatch.setattr(catalog_dns_sync_cli, "committed_blob_matches", capture)
    assert catalog_dns_sync_cli.main() == 2
    assert reconciled == [] and snaps == [] and sent == []
    assert seen["commit"] == pinned
    assert "changed underfoot" in capsys.readouterr().err


def test_cli_require_committed_mail_keeps_the_commit_pinned_at_check_time(monkeypatch, tmp_path, declared_file) -> None:
    """A pull after the apply must not rename the source commit in the change mail."""
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--require-committed"])
    calls = {"n": 0}
    first = ("a" * 40, "declare the records (#1)", True)
    later = ("b" * 40, "declare the records (#2)", True)

    def moving_head(_path: Path) -> tuple[str, str, bool]:
        calls["n"] += 1
        return first if calls["n"] == 1 else later

    monkeypatch.setattr(catalog_dns_sync_cli, "declared_file_commit", moving_head)
    monkeypatch.setattr(
        catalog_dns_sync_cli, "committed_blob_matches", lambda path, content, *, commit: commit == first[0]
    )
    monkeypatch.setenv("DNS_SYNC_REPO_URL", "https://example.net/x")
    assert catalog_dns_sync_cli.main() == 0
    assert reconciled == [False] and len(snaps) == 1 and len(sent) == 1
    facts = {label: text for label, text, _ in sent[0].facts}
    assert facts["Pull request"] == "#1 https://example.net/x/pull/1"
    assert facts["Commit"].endswith(f"/commit/{'a' * 40}")
    assert "b" * 40 not in facts["Commit"]
    # If mail had re-queried git it would have seen the second commit; it must not.
    assert calls["n"] == 1


def _unsigned_git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    """Disposable git that ignores the developer's global signing config."""
    return subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        check=True,
        capture_output=True,
    )


def test_committed_blob_matches_the_pinned_commit_bytes_of_a_tracked_file(tmp_path: Path) -> None:
    repo = tmp_path / "home"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    path = repo / "external.yml"
    body = b"zone: example.com\nrecords: {}\n"
    path.write_bytes(body)
    _unsigned_git(repo, "add", "external.yml")
    _unsigned_git(repo, "commit", "-m", "init")
    commit = _unsigned_git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    assert committed_blob_matches(path, body, commit=commit) is True
    assert committed_blob_matches(path, body + b"# stale\n", commit=commit) is False
    path.write_bytes(body + b"# dirty\n")
    assert committed_blob_matches(path, body, commit=commit) is True  # compare the bytes, not the dirty tree
    assert committed_blob_matches(path, body, commit="c" * 40) is False


def test_committed_blob_matches_none_outside_a_checkout(tmp_path: Path) -> None:
    path = tmp_path / "external.yml"
    path.write_bytes(b"zone: example.com\nrecords: {}\n")
    assert committed_blob_matches(path, path.read_bytes(), commit="a" * 40) is None


def test_committed_blob_matches_through_directory_anchored_eol_crlf_filters(tmp_path: Path) -> None:
    """A dns/*.yml eol=crlf rule must apply via cat-file --filters from the repo root."""
    repo = tmp_path / "home"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    _unsigned_git(repo, "config", "core.autocrlf", "false")
    # Directory-anchored rule: must be resolved from the repo root, not from dns/.
    (repo / ".gitattributes").write_text("dns/*.yml text eol=crlf\n")
    _unsigned_git(repo, "add", ".gitattributes")
    _unsigned_git(repo, "commit", "-m", "attrs")
    dns = repo / "dns"
    dns.mkdir()
    path = dns / "external.yml"
    path.write_bytes(b"zone: example.com\nrecords: {}\n")
    _unsigned_git(repo, "add", "dns/external.yml")
    _unsigned_git(repo, "commit", "-m", "file")
    path.unlink()
    _unsigned_git(repo, "checkout", "HEAD", "--", "dns/external.yml")
    commit = _unsigned_git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    working = path.read_bytes()
    assert b"\r\n" in working, working  # smudged by eol=crlf
    blob = _unsigned_git(repo, "show", f"{commit}:dns/external.yml").stdout
    assert blob != working  # raw blob compare would false-negative
    assert committed_blob_matches(path, working, commit=commit) is True


def test_cli_without_require_committed_still_writes_a_dirty_file(monkeypatch, tmp_path, declared_file) -> None:
    # Manual apply keeps today's warn-and-write; only the unattended flag refuses.
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.setattr(
        catalog_dns_sync_cli, "declared_file_commit", lambda path: ("a" * 40, "declare the records (#7)", False)
    )
    assert catalog_dns_sync_cli.main() == 0
    assert reconciled == [False] and len(snaps) == 1 and len(sent) == 1


def test_the_mail_of_a_clean_file_links_its_commit_and_pull_request(monkeypatch, tmp_path, declared_file) -> None:
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.setattr(
        catalog_dns_sync_cli, "declared_file_commit", lambda path: ("b" * 40, "declare the records (#7)", True)
    )
    monkeypatch.setenv("DNS_SYNC_REPO_URL", "https://example.net/x")
    assert catalog_dns_sync_cli.main() == 0
    facts = {label: text for label, text, _ in sent[0].facts}
    assert facts["Pull request"] == "#7 https://example.net/x/pull/7"
    assert facts["Commit"].endswith(f"/commit/{'b' * 40}")
    assert "Declared file state" not in facts


def test_a_declared_file_that_was_never_committed_is_flagged_not_ignored(tmp_path: Path) -> None:
    path = _git_repo(tmp_path, None)
    assert declared_file_commit(path) == ("", "", False)
    subprocess.run(["git", "-C", str(path.parent), "add", "external.yml"], check=True)
    assert declared_file_commit(path) == ("", "", False)  # staged only: still no commit holds it


def test_a_name_or_target_with_a_trailing_newline_is_refused(declared_file) -> None:
    for edit in (
        ("target: apex.example.com", 'target: "apex.example.com\\n"'),
        ("  www.example.com:", '  "www.example.com\\n":'),
    ):
        with pytest.raises(ValueError, match="valid lower-case"):
            load_declared(declared_file(GOOD.replace(*edit)))


def test_a_complex_yaml_key_is_a_value_error_not_a_crash(declared_file) -> None:
    with pytest.raises(ValueError, match="unhashable key"):
        load_declared(declared_file("zone: example.com\n? [a, b]\n: 1\nrecords: {}\n"))


def test_cli_a_complex_yaml_key_is_a_usage_error(monkeypatch, tmp_path, declared_file, capsys) -> None:
    bad = tmp_path / "bad.yml"
    bad.write_text("zone: example.com\n? [a, b]\n: 1\nrecords: {}\n")
    _cli(monkeypatch, tmp_path, lambda: bad, [])
    assert catalog_dns_sync_cli.main() == 2
    assert "unhashable key" in capsys.readouterr().err


def test_a_symlinked_declared_file_is_asked_about_under_its_real_name(tmp_path: Path) -> None:
    real = _git_repo(tmp_path, None)
    subprocess.run(["git", "-C", str(real.parent), "add", "external.yml"], check=True)
    env = ["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(real.parent), *env, "commit", "-q", "-m", "declare"], check=True)
    link = tmp_path / "linked-elsewhere.yml"
    link.symlink_to(real)
    commit, subject, clean = declared_file_commit(link) or ("", "", False)
    assert len(commit) == 40 and subject == "declare" and clean is True


def test_a_zone_with_more_pages_than_the_cap_is_an_error_not_an_endless_loop(zone) -> None:
    fake = zone([{"name": f"h{i}.example.com", "type": "A", "content": "192.0.2.1"} for i in range(2200)])
    with pytest.raises(RuntimeError, match="more than 20 pages"):
        list_zone_records("example.com", {"a": "b"}, 5.0, 1)
    assert sum(1 for m, u, _ in fake.calls if m == "GET" and "page=" in u) == 20


@pytest.mark.parametrize("failing", ["take_snapshot", "write_snapshot"])
def test_cli_a_snapshot_that_cannot_be_taken_stops_before_any_write_or_mail(
    monkeypatch, tmp_path, declared_file, capsys, failing
) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, [])

    def boom(*a, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(catalog_dns_sync_cli, failing, boom)
    assert catalog_dns_sync_cli.main() == 1
    assert reconciled == [] and sent == []
    assert "refusing to write" in capsys.readouterr().err


def test_cli_no_snapshot_skips_the_snapshot_and_the_mail_then_has_no_put_back_line(
    monkeypatch, tmp_path, declared_file
) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--no-snapshot"])
    assert catalog_dns_sync_cli.main() == 0
    assert reconciled == [False] and snaps == []
    assert len(sent) == 1
    assert not {"Snapshot", "Put back"} & {label for label, _, _ in sent[0].facts}


def test_a_proxied_record_must_declare_an_automatic_ttl(declared_file) -> None:
    proxied = GOOD.replace("      ttl: 300\n", "      ttl: 300\n      proxied: true\n")
    with pytest.raises(ValueError, match="proxied record's ttl must be `auto`"):
        load_declared(declared_file(proxied))
    automatic = GOOD.replace("      ttl: 300\n", "      ttl: auto\n      proxied: true\n")
    record = next(r for r in load_declared(declared_file(automatic)).records if r.rtype == "CNAME")
    assert record.proxied is True and record.ttl == AUTO_TTL
    omitted = GOOD.replace("      ttl: 300\n", "      proxied: true\n")
    assert next(r for r in load_declared(declared_file(omitted)).records if r.rtype == "CNAME").ttl == AUTO_TTL


def test_cli_export_exits_1_for_a_set_with_mixed_ttls_and_for_an_unlistable_zone(
    monkeypatch, tmp_path, declared_file, capsys
) -> None:
    _cli(monkeypatch, tmp_path, declared_file, [])
    argv = ["catalog-dns-sync", "--export", "example.com", "--cloudflare-credentials", str(tmp_path / "cloudflare.ini")]
    mixed = [
        {"name": "m.example.com", "type": "A", "content": "192.0.2.1", "ttl": 60},
        {"name": "m.example.com", "type": "A", "content": "192.0.2.2", "ttl": 120},
    ]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(catalog_dns_sync_cli, "list_zone_records", lambda *a, **kw: mixed)
    assert catalog_dns_sync_cli.main() == 1
    assert "different TTL or proxied flag" in capsys.readouterr().err

    def unlistable(*a, **kw):
        raise RuntimeError("no Cloudflare zone named example.com")

    monkeypatch.setattr(catalog_dns_sync_cli, "list_zone_records", unlistable)
    assert catalog_dns_sync_cli.main() == 1
    assert "could not export example.com" in capsys.readouterr().err


def test_a_second_candidate_zone_in_the_account_is_a_conflict(zone, declared_file) -> None:
    zone([], zones=("example.com", "mail.example.com"))
    declared = load_declared(declared_file())
    assert zone_conflicts(declared, {"a": "b"}, 5.0, 1) == ["mail.example.com"]
    zone([])
    assert zone_conflicts(declared, {"a": "b"}, 5.0, 1) == []


def test_cli_a_conflicting_zone_stops_before_any_snapshot_or_write(
    monkeypatch, tmp_path, declared_file, capsys
) -> None:
    sent, reconciled, snaps = _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.setattr(catalog_dns_sync_cli, "zone_conflicts", lambda *a, **kw: ["sub.example.com"])
    assert catalog_dns_sync_cli.main() == 1
    assert reconciled == [] and snaps == [] and sent == []
    assert "also holds sub.example.com" in capsys.readouterr().err

    def boom(*a, **kw):
        raise RuntimeError("API down")

    monkeypatch.setattr(catalog_dns_sync_cli, "zone_conflicts", boom)
    assert catalog_dns_sync_cli.main() == 1
    assert "could not check the account's zones" in capsys.readouterr().err
    assert reconciled == [] and snaps == [] and sent == []


def test_the_mail_of_a_run_with_failures_says_what_is_unconfirmed(monkeypatch, tmp_path, declared_file) -> None:
    results = [SyncResult("a.example.com A", "failed", "PATCH failed part way")]
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, [], results=results)
    assert catalog_dns_sync_cli.main() == 1
    assert sent[0].diff == "No change is confirmed."
    assert sent[0].notes[0].startswith("1 record set(s) did not finish, and a failed write may have partly applied")
    sent, _, _ = _cli(
        monkeypatch,
        tmp_path,
        declared_file,
        [],
        results=[SyncResult("a.example.com A", "failed", "x"), SyncResult("www.example.com CNAME", "updated", "ok")],
    )
    assert catalog_dns_sync_cli.main() == 1
    assert "lists only what is confirmed" in sent[0].notes[0]


def test_a_cname_whose_ttl_did_not_take_is_a_failure_not_an_update(zone, declared_file) -> None:
    fake = zone([{"name": "www.example.com", "type": "CNAME", "content": "apex.example.com", "ttl": 60}])
    fake.ignore_ttl_patch = True
    results = _reconcile(load_declared(declared_file()))
    cname = next(r for r in results if r.service == "www.example.com CNAME")
    assert cname.status == "failed" and "different proxied flag or TTL" in cname.detail
    fake.ignore_ttl_patch = False
    again = next(r for r in _reconcile(load_declared(declared_file())) if r.service == "www.example.com CNAME")
    assert again.status == "updated" and fake.records[0]["ttl"] == 300


@pytest.mark.parametrize("empty", ["", "   "])
def test_cli_an_empty_export_zone_is_refused_and_never_reaches_the_catalog_sync(
    monkeypatch, tmp_path, declared_file, capsys, empty
) -> None:
    _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.setenv("DNS_SYNC_TARGET", "192.0.2.1")
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-dns-sync", "--export", empty, "--cloudflare-credentials", str(tmp_path / "cloudflare.ini")],
    )
    synced: list[str] = []
    monkeypatch.setattr(catalog_dns_sync_cli, "sync_dns_record", lambda *a, **kw: synced.append("x"))
    assert catalog_dns_sync_cli.main() == 2
    assert "--export needs a zone name" in capsys.readouterr().err and synced == []


def test_cli_the_mailed_put_back_command_quotes_both_paths(monkeypatch, tmp_path, declared_file) -> None:
    creds_dir = tmp_path / "my creds"
    creds_dir.mkdir()
    sent, _, snaps = _cli(monkeypatch, tmp_path, declared_file, ["--snapshot-dir", str(tmp_path / "snap dir")])
    creds = creds_dir / "cloudflare.ini"
    creds.write_text("dns_cloudflare_api_token = supersecret\n")
    monkeypatch.setattr(sys, "argv", [a if a != str(tmp_path / "cloudflare.ini") else str(creds) for a in sys.argv])
    assert catalog_dns_sync_cli.main() == 0
    put_back = next(text for label, text, _ in sent[0].facts if label == "Put back")
    assert "systemctl cat home-warden-declared-dns.path" in put_back
    assert "disable --now home-warden-declared-dns.path" in put_back
    assert "stop home-warden-declared-dns.service" in put_back
    assert "fi &&" in put_back
    assert f"--cloudflare-credentials '{creds}'" in put_back
    assert f"--restore '{snaps[0]}'" in put_back
    assert "then revert" not in put_back


def test_a_commit_is_named_without_a_link_when_no_repository_url_is_known(monkeypatch, tmp_path, declared_file) -> None:
    sent, _, _ = _cli(monkeypatch, tmp_path, declared_file, [])
    monkeypatch.delenv("DNS_SYNC_REPO_URL", raising=False)
    monkeypatch.setattr(catalog_dns_sync_cli, "repo_url_for", lambda path: "")
    monkeypatch.setattr(
        catalog_dns_sync_cli, "declared_file_commit", lambda path: ("c" * 40, "declare the records (#7)", True)
    )
    assert catalog_dns_sync_cli.main() == 0
    facts = {label: (text, rich) for label, text, rich in sent[0].facts}
    assert facts["Commit"] == ("c" * 12, None)
    assert facts["Subject"][0] == "declare the records (#7)"
    assert "Pull request" not in facts


def test_the_mail_command_is_split_like_a_shell_but_run_without_one(tmp_path: Path) -> None:
    out = tmp_path / "sent with spaces.eml"
    script = tmp_path / "my sendmail.py"
    script.write_text(f"import sys\nopen({str(out)!r}, 'wb').write(sys.stdin.buffer.read())\n")
    command = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))} -t"
    assert send(ChangeMail(subject="s", diff="+x"), "root", command) is True
    assert out.exists()


@pytest.mark.parametrize("command", ["", "   ", "'unbalanced quote", 'sendmail "-t'])
def test_an_empty_or_malformed_mail_command_is_a_failed_hand_over_not_an_exception(command: str) -> None:
    assert send(ChangeMail(subject="s"), "root", command) is False
