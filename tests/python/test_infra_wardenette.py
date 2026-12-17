"""Tests for app.infra_wardenette: judging the stored host reports against the declared check lists (#383)."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from app.infra_probes import InfraResult
from app.infra_wardenette import ROLE_WARDENETTE, grace_seconds, probe_wardenette
from app.wardenette_report import Report, ReportedCheck, save_report

NOW = 1_800_000_000.0
GRACE = 3600.0


def _declare(home: Path, host: str, ids: list[str], *, age: float = 10 * GRACE) -> None:
    directory = home / "hosts" / host / "home-wardenette"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "checks.yml"
    path.write_text("checks:\n" + "".join(f"  - id: {i}\n    kind: disk\n" for i in ids), encoding="utf-8")
    os.utime(path, (NOW - age, NOW - age))


def _report(reports: Path, host: str, checks: dict[str, str], *, age: float = 10.0, interval: int = 300) -> None:
    save_report(
        reports,
        Report(
            checks=tuple(ReportedCheck(i, f"{i} is {s}", s) for i, s in checks.items()),
            host=host,
            interval_seconds=interval,
            received_at=NOW - age,
            sent_at="",
        ),
    )


def _run(tmp_path: Path, **kw) -> dict[str, InfraResult]:
    results = probe_wardenette(home_dir=tmp_path / "home", now=NOW, reports_dir=tmp_path / "reports", grace=GRACE, **kw)
    assert all(r.role == ROLE_WARDENETTE for r in results)
    rows = {r.address: r for r in results}
    assert len(rows) == len(results), "two rows share an alert key"
    return rows


def test_nothing_declared_or_reported_is_quiet(tmp_path: Path) -> None:
    assert _run(tmp_path) == {}


def test_a_healthy_host_reports_each_check_with_its_own_status(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["disk:/data", "ups"])
    _report(tmp_path / "reports", "alpha", {"disk:/data": "fail", "ups": "ok"})
    rows = _run(tmp_path)
    assert rows["alpha reporting"].status == "ok"
    assert rows["alpha: disk:/data"].status == "fail"
    assert rows["alpha: disk:/data"].detail == "disk:/data is fail"
    assert rows["alpha: ups"].status == "ok"
    assert rows["alpha checks.yml"].status == "ok"
    assert rows["reports"].status == "ok"


def test_a_declared_check_missing_from_a_fresh_report_fails(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["disk:/data", "ups"])
    _report(tmp_path / "reports", "alpha", {"ups": "ok"})
    rows = _run(tmp_path)
    assert rows["alpha: disk:/data"].status == "fail"
    assert "absent" in rows["alpha: disk:/data"].detail


def test_a_check_declared_moments_ago_is_not_blamed_yet(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["disk:/data", "ups"], age=60)
    _report(tmp_path / "reports", "alpha", {"ups": "ok"})
    assert _run(tmp_path)["alpha: disk:/data"].status == "skip"


def test_a_stale_report_fails_the_host_and_holds_its_checks(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["disk:/data", "ups"])
    _report(tmp_path / "reports", "alpha", {"disk:/data": "ok"}, age=3 * 300 + 1)
    rows = _run(tmp_path)
    assert rows["alpha reporting"].status == "fail"
    assert "expected every 300 s" in rows["alpha reporting"].detail
    assert rows["alpha: disk:/data"].status == "skip"
    assert rows["alpha: ups"].status == "skip"


def test_a_report_just_inside_three_intervals_is_fresh(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    _report(tmp_path / "reports", "alpha", {"a": "ok"}, age=3 * 300)
    assert _run(tmp_path)["alpha reporting"].status == "ok"


def test_the_hosts_own_interval_sets_how_long_silence_is_tolerated(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    _report(tmp_path / "reports", "alpha", {"a": "ok"}, age=2000, interval=900)
    assert _run(tmp_path)["alpha reporting"].status == "ok"


def test_a_host_that_never_reported_fails_after_the_grace(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    row = _run(tmp_path)["alpha reporting"]
    assert row.status == "fail"
    assert "never reported" in row.detail


def test_a_host_declared_moments_ago_is_waited_for(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"], age=60)
    assert _run(tmp_path)["alpha reporting"].status == "skip"


def test_a_stored_report_stamped_in_the_future_fails(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    _report(tmp_path / "reports", "alpha", {"a": "ok"}, age=-1000)
    rows = _run(tmp_path)
    assert rows["alpha reporting"].status == "fail"
    assert rows["alpha: a"].status == "skip"


def test_a_small_clock_step_into_the_future_is_tolerated(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    _report(tmp_path / "reports", "alpha", {"a": "ok"}, age=-100)
    assert _run(tmp_path)["alpha reporting"].status == "ok"


def test_a_reporting_host_with_no_declaration_is_shown_not_failed(tmp_path: Path) -> None:
    _report(tmp_path / "reports", "beta", {"a": "ok", "b": "skip"})
    rows = _run(tmp_path)
    assert rows["beta reporting"].status == "ok"
    assert "no checks.yml declares this host" in rows["beta reporting"].detail
    assert rows["beta: b"].status == "skip"
    assert "beta checks.yml" not in rows


def test_an_unreadable_declaration_fails_and_reported_checks_are_still_shown(tmp_path: Path) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text("checks: [", encoding="utf-8")
    _report(tmp_path / "reports", "alpha", {"a": "ok"})
    rows = _run(tmp_path)
    assert rows["alpha checks.yml"].status == "fail"
    assert rows["alpha: a"].status == "ok"
    assert rows["alpha reporting"].status == "ok"


def test_malformed_declarations_are_named_problems(tmp_path: Path) -> None:
    for host, text in {
        "a1": "- 1\n",
        "a2": "checks: x\n",
        "a3": "checks:\n  - kind: disk\n",
        "a4": "checks:\n  - id: x\n  - id: x\n",
    }.items():
        directory = tmp_path / "home" / "hosts" / host / "home-wardenette"
        directory.mkdir(parents=True)
        (directory / "checks.yml").write_text(text, encoding="utf-8")
    rows = _run(tmp_path)
    assert {rows[f"{h} checks.yml"].status for h in ("a1", "a2", "a3", "a4")} == {"fail"}


def test_an_empty_declaration_declares_no_checks(tmp_path: Path) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text("", encoding="utf-8")
    _report(tmp_path / "reports", "alpha", {})
    rows = _run(tmp_path)
    assert rows["alpha checks.yml"].detail == "declares 0 checks"
    assert rows["alpha reporting"].status == "ok"


def test_directories_without_a_check_list_are_ignored(tmp_path: Path) -> None:
    (tmp_path / "home" / "hosts" / "alpha" / "home-wardenette").mkdir(parents=True)
    (tmp_path / "home" / "hosts" / "readme.md").write_text("x", encoding="utf-8")
    assert _run(tmp_path) == {}


def test_an_unreadable_stored_report_fails_the_reports_row_and_others_survive(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    _report(tmp_path / "reports", "alpha", {"a": "ok"})
    (tmp_path / "reports" / "beta.json").write_text("{", encoding="utf-8")
    rows = _run(tmp_path)
    assert rows["reports"].status == "ok"
    assert rows["beta reporting"].status == "fail"
    assert "cannot be read" in rows["beta reporting"].detail
    assert rows["alpha: a"].status == "ok"


def test_a_recovered_report_turns_the_rows_ok_again(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    _report(tmp_path / "reports", "alpha", {"a": "ok"}, age=5000)
    assert _run(tmp_path)["alpha reporting"].status == "fail"
    _report(tmp_path / "reports", "alpha", {"a": "ok"}, age=5)
    rows = _run(tmp_path)
    assert (rows["alpha reporting"].status, rows["alpha: a"].status) == ("ok", "ok")


def test_the_grace_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WARDENETTE_GRACE_SEC", raising=False)
    assert grace_seconds() == 3600.0
    monkeypatch.setenv("WARDENETTE_GRACE_SEC", "120")
    assert grace_seconds() == 120.0
    for bad in ("soon", "-5"):
        monkeypatch.setenv("WARDENETTE_GRACE_SEC", bad)
        assert grace_seconds() == 3600.0


def test_a_check_named_like_a_row_of_the_host_has_its_own_alert_key(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["reporting", "checks.yml"])
    _report(tmp_path / "reports", "alpha", {"reporting": "fail", "checks.yml": "fail"}, age=5000)
    rows = _run(tmp_path)
    assert rows["alpha reporting"].status == "fail"
    assert rows["alpha: reporting"].status == "skip"
    assert rows["alpha: checks.yml"].status == "skip"
    assert rows["alpha checks.yml"].status == "ok"


def test_an_unreadable_stored_report_fails_the_host_and_holds_its_declared_checks(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a", "b"])
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "alpha.json").write_text('{"received_at": 1, "interval_s": 300, "checks": 1}')
    rows = _run(tmp_path)
    assert rows["alpha reporting"].status == "fail"
    assert "cannot be read" in rows["alpha reporting"].detail
    assert (rows["alpha: a"].status, rows["alpha: b"].status) == ("skip", "skip")
    assert rows["reports"].status == "ok"


def test_an_unreadable_report_of_an_undeclared_host_still_fails_that_host(tmp_path: Path) -> None:
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "beta.json").write_text("{")
    rows = _run(tmp_path)
    assert rows["beta reporting"].status == "fail"


def test_a_hosts_directory_that_cannot_be_listed_is_a_failure_not_an_empty_inventory(tmp_path: Path) -> None:
    (tmp_path / "home" / "hosts").mkdir(parents=True)
    hosts = tmp_path / "home" / "hosts"
    hosts.chmod(0)
    try:
        enforced = not os.access(hosts, os.R_OK)
        rows = _run(tmp_path)
    finally:
        hosts.chmod(0o700)
    if not enforced:
        pytest.skip("directory permissions are not enforced for this user")
    assert rows["declarations"].status == "fail"


def test_the_declarations_row_recovers_when_the_lists_can_be_read(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    assert _run(tmp_path)["declarations"].status == "ok"


def test_an_unreadable_list_from_a_host_that_never_reported_is_one_problem(tmp_path: Path) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text("checks: [", encoding="utf-8")
    rows = _run(tmp_path)
    assert rows["alpha checks.yml"].status == "fail"
    assert "alpha reporting" not in rows


def test_a_deeply_nested_list_is_an_unreadable_list_not_a_crash(tmp_path: Path) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text("checks: " + "[" * 50_000 + "]" * 50_000, encoding="utf-8")
    assert _run(tmp_path)["alpha checks.yml"].status == "fail"


def test_an_unreadable_reports_directory_holds_every_row_instead_of_blaming_each_host(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    with patch("app.infra_wardenette.load_reports", return_value=({}, {"": "cannot read the reports directory"})):
        rows = _run(tmp_path)
    assert rows["reports"].status == "fail"
    assert rows["alpha reporting"].status == "skip"
    assert rows["alpha: a"].status == "skip"


def test_a_fresh_host_with_an_unreadable_list_is_not_called_undeclared(tmp_path: Path) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text("checks: [", encoding="utf-8")
    _report(tmp_path / "reports", "alpha", {"a": "ok"})
    row = _run(tmp_path)["alpha reporting"]
    assert row.status == "ok"
    assert "no checks.yml" not in row.detail


@pytest.mark.parametrize("value", ["false", "{}", '""', "0", "x"])
def test_checks_that_are_not_a_list_are_an_unreadable_list(tmp_path: Path, value: str) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text(f"checks: {value}\n", encoding="utf-8")
    assert _run(tmp_path)["alpha checks.yml"].status == "fail"


@pytest.mark.parametrize("text", ["checks:\n", "checks: []\n", "checks: null\n"])
def test_an_empty_or_null_checks_list_declares_nothing(tmp_path: Path, text: str) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text(text, encoding="utf-8")
    assert _run(tmp_path)["alpha checks.yml"].detail == "declares 0 checks"


def test_a_non_finite_grace_falls_back_to_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad in ("inf", "-inf", "nan"):
        monkeypatch.setenv("WARDENETTE_GRACE_SEC", bad)
        assert grace_seconds() == 3600.0


def test_a_checks_yml_that_is_a_directory_is_an_unreadable_list(tmp_path: Path) -> None:
    (tmp_path / "home" / "hosts" / "alpha" / "home-wardenette" / "checks.yml").mkdir(parents=True)
    assert _run(tmp_path)["alpha checks.yml"].status == "fail"


@pytest.mark.parametrize("bad_id", ["disk free", "x" * 129, "-lead", "a\\tb"])
def test_a_declared_id_the_receiver_could_never_accept_is_a_list_error(tmp_path: Path, bad_id: str) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text(f'checks:\n  - id: "{bad_id}"\n', encoding="utf-8")
    assert _run(tmp_path)["alpha checks.yml"].status == "fail"


def test_a_file_that_is_no_hosts_report_is_its_own_row(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    _report(tmp_path / "reports", "alpha", {"a": "ok"})
    (tmp_path / "reports" / "Not A Host.json").write_text("{}", encoding="utf-8")
    rows = _run(tmp_path)
    assert rows["report files"].status == "fail"
    assert "Not A Host.json" in rows["report files"].detail
    assert rows["reports"].status == "ok"
    assert rows["alpha: a"].status == "ok"


def test_holds_are_scoped_to_the_wardenette_keys_that_could_not_be_judged() -> None:
    from app.infra_wardenette import held_key_prefixes

    def row(address: str, status: str = "fail", role: str = ROLE_WARDENETTE) -> InfraResult:
        return InfraResult(address, "", role, status)

    assert held_key_prefixes([row("reports")]) == ("wardenette:",)
    assert held_key_prefixes([row("declarations")]) == ("wardenette:",)
    assert held_key_prefixes([row("alpha checks.yml"), row("beta checks.yml")]) == (
        "wardenette:alpha: ",
        "wardenette:alpha ",
        "wardenette:beta: ",
        "wardenette:beta ",
    )
    assert held_key_prefixes([row("reports", "ok"), row("alpha reporting"), row("report files")]) == ()
    assert held_key_prefixes([row("alpha: checks.yml")]) == ()
    assert held_key_prefixes([row("reports", role="ntp")]) == ()


def test_the_stray_file_row_is_held_while_the_directory_cannot_be_read(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a"])
    with patch("app.infra_wardenette.load_reports", return_value=({}, {"": "cannot read the reports directory"})):
        rows = _run(tmp_path)
    assert rows["report files"].status == "skip"


def test_a_host_directory_that_is_no_valid_host_name_is_ignored(tmp_path: Path) -> None:
    directory = tmp_path / "home" / "hosts" / "Bad Name" / "home-wardenette"
    directory.mkdir(parents=True)
    (directory / "checks.yml").write_text("checks: [", encoding="utf-8")
    assert _run(tmp_path) == {}


def test_a_host_that_declares_no_checks_is_not_required_to_report(tmp_path: Path) -> None:
    directory = tmp_path / "home" / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    path = directory / "checks.yml"
    path.write_text("checks: []\n", encoding="utf-8")
    os.utime(path, (1, 1))
    row = _run(tmp_path)["alpha reporting"]
    assert row.status == "ok"
    assert "nothing is expected" in row.detail


def test_declared_checks_keep_their_state_when_the_hosts_report_file_disappears(tmp_path: Path) -> None:
    _declare(tmp_path / "home", "alpha", ["a", "b"])
    rows = _run(tmp_path)
    assert (rows["alpha: a"].status, rows["alpha: b"].status) == ("skip", "skip")
    assert rows["alpha reporting"].status == "fail"
