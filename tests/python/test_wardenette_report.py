"""Tests for app.wardenette_report: certificate identity, validation and the per-host store (#383)."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from app.wardenette_report import (
    MAX_BODY_BYTES,
    MAX_CHECKS,
    MAX_DETAIL_CHARS,
    host_from_client_dn,
    identity_from_proxy,
    load_reports,
    parse_report,
    save_report,
)

NOW = 1_800_000_000.0


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    # The store compares stored times with the wall clock; keep it just after the times these tests use.
    monkeypatch.setattr("app.wardenette_report.time.time", lambda: NOW + 1000)


def _body(**changes) -> bytes:
    data = {
        "schema": 1,
        "host": "alpha",
        "sent_at": "2026-12-16T22:40:00Z",
        "interval_s": 300,
        "checks": [{"id": "disk:/data", "status": "fail", "detail": "11 GB free of 4.6 TB"}],
    }
    data.update(changes)
    return json.dumps(data).encode()


def test_host_comes_from_the_certificate_common_name() -> None:
    assert host_from_client_dn("CN=wardenette-alpha,O=House") == "alpha"
    assert host_from_client_dn("CN=wardenette-alpha") == "alpha"


@pytest.mark.parametrize(
    "dn",
    [
        None,
        "",
        "CN=alpha",
        "CN=wardenette-",
        "CN=wardenette-Alpha",
        "CN=wardenette-alpha.example",
        "CN=wardenette-alpha,CN=wardenette-beta",
        "CN=xwardenette-alpha",
        "O=wardenette-alpha",
        "CN=wardenette-alpha\\,O=x",
    ],
)
def test_a_subject_that_is_not_a_wardenette_host_names_nobody(dn: str | None) -> None:
    assert host_from_client_dn(dn) is None


def test_identity_from_proxy_requires_loopback_and_a_verified_certificate() -> None:
    dn = "CN=wardenette-alpha,O=House"
    assert identity_from_proxy(dn=dn, peer="127.0.0.1", verify="SUCCESS") == "alpha"
    assert identity_from_proxy(dn=dn, peer="::1", verify="success") == "alpha"
    assert identity_from_proxy(dn=dn, peer="192.0.2.9", verify="SUCCESS") is None
    assert identity_from_proxy(dn=dn, peer="127.0.0.1", verify="NONE") is None
    assert identity_from_proxy(dn=dn, peer="testclient", verify="SUCCESS") is None
    assert identity_from_proxy(dn="CN=alice", peer="127.0.0.1", verify="SUCCESS") is None


def test_a_valid_report_is_parsed_with_the_receive_time() -> None:
    report = parse_report(_body(), host="alpha", now=NOW)
    assert report.host == "alpha"
    assert report.received_at == NOW
    assert report.interval_seconds == 300
    assert [(c.check_id, c.status, c.detail) for c in report.checks] == [("disk:/data", "fail", "11 GB free of 4.6 TB")]


def test_the_senders_clock_does_not_decide_freshness() -> None:
    report = parse_report(_body(sent_at="1999-01-01T00:00:00Z"), host="alpha", now=NOW)
    assert report.received_at == NOW
    assert report.sent_at == "1999-01-01T00:00:00Z"


def test_a_body_naming_another_host_is_refused() -> None:
    with pytest.raises(ValueError, match="different host"):
        parse_report(_body(host="beta"), host="alpha", now=NOW)


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"schema": 2}, "schema"),
        ({"interval_s": 5}, "interval_s"),
        ({"interval_s": 10**6}, "interval_s"),
        ({"interval_s": "300"}, "interval_s"),
        ({"interval_s": True}, "interval_s"),
        ({"checks": "x"}, "list"),
        ({"checks": [1]}, "object"),
        ({"checks": [{"id": "a b", "status": "ok"}]}, "invalid check id"),
        ({"checks": [{"id": "", "status": "ok"}]}, "invalid check id"),
        ({"checks": [{"id": "a", "status": "maybe"}]}, "status"),
        ({"checks": [{"id": "a", "status": "ok", "detail": "x\ny"}]}, "plain text"),
        ({"checks": [{"id": "a", "status": "ok", "detail": "x" * (MAX_DETAIL_CHARS + 1)}]}, "plain text"),
        ({"checks": [{"id": "a", "status": "ok"}, {"id": "a", "status": "ok"}]}, "twice"),
        ({"sent_at": "x" * 41}, "sent_at"),
    ],
)
def test_malformed_reports_are_refused(changes: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_report(_body(**changes), host="alpha", now=NOW)


def test_not_json_and_not_an_object_are_refused() -> None:
    with pytest.raises(ValueError, match="JSON"):
        parse_report(b"\xff\xfe", host="alpha", now=NOW)
    with pytest.raises(ValueError, match="object"):
        parse_report(b"[1]", host="alpha", now=NOW)


def test_too_many_checks_and_too_large_a_body_are_refused() -> None:
    many = [{"id": f"c{i}", "status": "ok"} for i in range(MAX_CHECKS + 1)]
    with pytest.raises(ValueError, match="more than"):
        parse_report(_body(checks=many), host="alpha", now=NOW)
    with pytest.raises(ValueError, match="larger"):
        parse_report(b" " * (MAX_BODY_BYTES + 1), host="alpha", now=NOW)


def test_an_invalid_host_name_is_refused() -> None:
    with pytest.raises(ValueError, match="host name"):
        parse_report(_body(host="../x"), host="../x", now=NOW)


def test_a_missing_detail_is_empty_text() -> None:
    report = parse_report(_body(checks=[{"id": "a", "status": "ok"}]), host="alpha", now=NOW)
    assert report.checks[0].detail == ""


def test_save_and_load_round_trip_with_private_files(tmp_path: Path) -> None:
    directory = tmp_path / "reports"
    save_report(directory, parse_report(_body(), host="alpha", now=NOW))
    reports, problems = load_reports(directory)
    assert problems == {}
    assert reports["alpha"].received_at == NOW
    assert reports["alpha"].checks[0].check_id == "disk:/data"
    assert stat.S_IMODE((directory / "alpha.json").stat().st_mode) == 0o600
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert sorted(p.name for p in directory.iterdir()) == [".lock", "alpha.json"]


def test_a_newer_report_replaces_the_older_one(tmp_path: Path) -> None:
    save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW))
    save_report(tmp_path, parse_report(_body(checks=[]), host="alpha", now=NOW + 60))
    reports, _ = load_reports(tmp_path)
    assert reports["alpha"].received_at == NOW + 60
    assert reports["alpha"].checks == ()


def test_a_missing_directory_has_no_reports(tmp_path: Path) -> None:
    assert load_reports(tmp_path / "none") == ({}, {})


def test_an_unreadable_report_is_a_problem_and_the_others_still_load(tmp_path: Path) -> None:
    save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW))
    (tmp_path / "beta.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "Bad Name.json").write_text("{}", encoding="utf-8")
    (tmp_path / "gamma.json").write_text(json.dumps({"checks": []}), encoding="utf-8")
    reports, problems = load_reports(tmp_path)
    assert list(reports) == ["alpha"]
    assert sorted(problems) == ["Bad Name.json", "beta.json", "gamma.json"]


@pytest.mark.parametrize(
    "stored",
    [
        {"received_at": 1.0, "interval_s": 300, "checks": 1},
        {"received_at": 1.0, "interval_s": 300, "checks": True},
        {"received_at": float("nan"), "interval_s": 300, "checks": []},
        {"received_at": float("inf"), "interval_s": 300, "checks": []},
        {"received_at": 1.0, "interval_s": 300, "checks": [5]},
    ],
)
def test_a_corrupt_stored_report_is_a_problem_not_a_crash(tmp_path: Path, stored: dict) -> None:
    (tmp_path / "alpha.json").write_text(json.dumps(stored), encoding="utf-8")
    reports, problems = load_reports(tmp_path)
    assert reports == {}
    assert list(problems) == ["alpha.json"]


def test_deeply_nested_json_is_a_refused_report_not_a_crash() -> None:
    with pytest.raises(ValueError, match="not JSON"):
        parse_report(b"[" * 100_000, host="alpha", now=NOW)


def test_a_deeply_nested_stored_file_is_a_problem(tmp_path: Path) -> None:
    (tmp_path / "alpha.json").write_text("[" * 100_000, encoding="utf-8")
    reports, problems = load_reports(tmp_path)
    assert reports == {} and list(problems) == ["alpha.json"]


def test_an_older_report_never_replaces_a_newer_one(tmp_path: Path) -> None:
    newer = parse_report(_body(checks=[{"id": "a", "status": "fail"}]), host="alpha", now=NOW + 60)
    older = parse_report(_body(checks=[{"id": "a", "status": "ok"}]), host="alpha", now=NOW)
    assert save_report(tmp_path, newer) is True
    assert save_report(tmp_path, older) is False
    reports, _ = load_reports(tmp_path)
    assert reports["alpha"].checks[0].status == "fail"
    assert reports["alpha"].received_at == NOW + 60


def test_concurrent_writers_leave_the_newest_report(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    reports = [
        parse_report(_body(checks=[{"id": "a", "status": "ok" if i else "fail"}]), host="alpha", now=NOW + i)
        for i in range(20)
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda r: save_report(tmp_path, r), reversed(reports)))
    stored, problems = load_reports(tmp_path)
    assert problems == {}
    assert stored["alpha"].received_at == NOW + 19


def test_a_corrupt_stored_report_is_replaced_by_a_new_one(tmp_path: Path) -> None:
    (tmp_path / "alpha.json").write_text("{", encoding="utf-8")
    assert save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW)) is True
    assert load_reports(tmp_path)[1] == {}


def test_a_writer_waits_for_the_lock_and_then_gives_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl
    import os

    import app.wardenette_report as module

    monkeypatch.setattr(module, "LOCK_WAIT_SECONDS", 0.1)
    tmp_path.mkdir(exist_ok=True)
    holder = os.open(tmp_path / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        with pytest.raises(OSError, match="locked"):
            save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW))
    finally:
        os.close(holder)
    assert save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW)) is True


def test_check_ids_are_validated_in_one_place() -> None:
    from app.wardenette_report import valid_check_id

    assert valid_check_id("disk:/data") and valid_check_id("unit@x.service")
    assert not valid_check_id("disk free") and not valid_check_id("") and not valid_check_id(5)
    assert not valid_check_id("x" * 129)


@pytest.mark.parametrize("received_at", ["-1e100", "-1", "1e12", "1" + "0" * 400])
def test_an_unrenderable_stored_receive_time_is_a_problem_not_a_crash(tmp_path: Path, received_at: str) -> None:
    (tmp_path / "alpha.json").write_text(
        '{"received_at": %s, "interval_s": 300, "checks": []}' % received_at, encoding="utf-8"
    )
    reports, problems = load_reports(tmp_path)
    assert reports == {} and list(problems) == ["alpha.json"]
    # A valid report repairs the corrupt file instead of tripping over it.
    assert save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW)) is True
    assert load_reports(tmp_path)[1] == {}


def test_a_report_after_a_backward_clock_correction_replaces_the_future_stamped_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.wardenette_report.time.time", lambda: NOW + 10)
    save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW + 3600))
    assert save_report(tmp_path, parse_report(_body(checks=[]), host="alpha", now=NOW)) is True
    assert load_reports(tmp_path)[0]["alpha"].received_at == NOW


def test_a_report_a_few_seconds_older_than_the_stored_one_is_still_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.wardenette_report.time.time", lambda: NOW + 10)
    save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW + 5))
    assert save_report(tmp_path, parse_report(_body(), host="alpha", now=NOW)) is False


def test_a_delayed_request_cannot_roll_back_a_report_the_clock_has_reached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.wardenette_report.time.time", lambda: NOW + 500)
    failure = parse_report(_body(checks=[{"id": "a", "status": "fail"}]), host="alpha", now=NOW + 400)
    stale_ok = parse_report(_body(checks=[{"id": "a", "status": "ok"}]), host="alpha", now=NOW)
    assert save_report(tmp_path, failure) is True
    assert save_report(tmp_path, stale_ok) is False
    assert load_reports(tmp_path)[0]["alpha"].checks[0].status == "fail"
