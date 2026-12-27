"""app.infra_health: mail once on a failure, on resend and on recovery; a dry run writes nothing (#276)."""

from __future__ import annotations

import datetime
import json
from collections.abc import Sequence
from email.utils import parseaddr
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.infra_catalog import InfraCatalog
from app.infra_health import run_infra_health
from app.infra_probes import InfraResult
from app.smtp_config import SmtpConfig
from tests.python.infra_fixtures import make_home


@pytest.fixture(autouse=True)
def _default_run_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("INFRA_HEALTH_RUN_TIMEOUT_SECONDS", raising=False)


_RESEND = 3600.0


def _results(*pairs: tuple[str, str]) -> list[InfraResult]:
    return [InfraResult(address, f"detail {status}", "ntp", status) for address, status in pairs]


def _run(
    home: Path, state: Path, results: list[InfraResult], *, now: float, alert: bool = True, alert_to="ops@example.test"
):
    # Isolate catalog-probe mail tests from live RPZ env on the designated host.
    with (
        patch("app.infra_health.probe_catalog", return_value=results),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
        patch("app.infra_health.probe_wardenette", return_value=[]),
        patch("app.infra_health._send_alert") as send,
    ):
        out = run_infra_health(
            home,
            alert=alert,
            alert_to=alert_to,
            now=now,
            resend_seconds=_RESEND,
            smtp_config=None,
            state_path=state,
            timeout=1.0,
        )
    return out, send


def test_first_failure_mails_once_then_stays_quiet_until_the_resend(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    bad = _results(("192.0.2.10", "fail"))
    _, send = _run(home, state, bad, now=1000.0)
    assert send.call_count == 1
    assert "ntp 192.0.2.10 is failing" in send.call_args.kwargs["subject"]
    _, send = _run(home, state, bad, now=1000.0 + _RESEND - 1)
    assert send.call_count == 0
    _, send = _run(home, state, bad, now=1000.0 + _RESEND)
    assert send.call_count == 1


def test_recovery_mails_once(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    _run(home, state, _results(("192.0.2.10", "fail")), now=1000.0)
    _, send = _run(home, state, _results(("192.0.2.10", "ok")), now=1100.0)
    assert send.call_count == 1
    assert "recovered" in send.call_args.kwargs["subject"]
    _, send = _run(home, state, _results(("192.0.2.10", "ok")), now=1200.0)
    assert send.call_count == 0


def test_a_healthy_first_run_mails_nothing(tmp_path: Path) -> None:
    _, send = _run(make_home(tmp_path / "home"), tmp_path / "state.json", _results(("192.0.2.10", "ok")), now=1.0)
    assert send.call_count == 0


def test_the_failures_of_one_pass_are_one_mail_that_lists_each_address(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    _, send = _run(home, state, _results(("192.0.2.10", "fail"), ("192.0.2.20", "fail")), now=1.0)
    assert send.call_count == 1
    assert send.call_args.kwargs["subject"] == "home-warden infrastructure: 2 checks are failing"
    assert "192.0.2.10" in send.call_args.kwargs["body"] and "192.0.2.20" in send.call_args.kwargs["body"]
    _, send = _run(home, state, _results(("192.0.2.10", "fail"), ("192.0.2.20", "ok")), now=2.0)
    assert send.call_count == 1 and "recovered" in send.call_args.kwargs["subject"]


def test_a_skipped_service_is_never_alerted_or_recorded(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    _, send = _run(home, state, [InfraResult("", "not probed", "dhcp4", "skip")], now=1.0)
    assert send.call_count == 0
    assert json.loads(state.read_text()) == {}


def test_a_service_that_is_no_longer_declared_is_forgotten(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    _run(home, state, _results(("192.0.2.10", "fail")), now=1.0)
    _run(home, state, _results(("192.0.2.20", "ok")), now=2.0)
    _, send = _run(home, state, _results(("192.0.2.10", "fail")), now=3.0)
    assert send.call_count == 1 and "is failing" in send.call_args.kwargs["subject"]


def test_a_dry_run_mails_nothing_and_writes_no_state(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    results, send = _run(home, state, _results(("192.0.2.10", "fail")), now=1.0, alert=False)
    assert send.call_count == 0 and not state.exists()
    assert [r.status for r in results if r.role == "ntp"] == ["fail"]


def test_a_problem_reading_the_repository_is_a_failing_catalog_result_and_is_mailed(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home", zones=None), tmp_path / "state.json"
    results, send = _run(home, state, [], now=1.0)
    problems = [r for r in results if r.role == "catalog"]
    assert len(problems) == 1 and problems[0].status == "fail" and "zones.yml" in problems[0].detail
    assert send.call_count == 1
    _, send = _run(make_home(tmp_path / "home"), state, [], now=2.0)
    assert send.call_count == 1 and "is resolved" in send.call_args.kwargs["subject"]
    _, send = _run(make_home(tmp_path / "home"), state, [], now=3.0)
    assert send.call_count == 0


def test_state_file_is_private(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "scratch" / "state.json"
    _run(home, state, _results(("192.0.2.10", "fail")), now=1.0)
    assert state.stat().st_mode & 0o777 == 0o600
    assert state.parent.stat().st_mode & 0o777 == 0o700


def test_without_a_recipient_the_alert_goes_to_stderr(tmp_path: Path, capsys) -> None:
    from app.infra_health import NO_ALERT_RECIPIENT, _send_alert

    _send_alert(subject="s", body="b", smtp_config=None, alert_to=None, trigger="failing")
    err = capsys.readouterr().err
    assert NO_ALERT_RECIPIENT in err
    assert "ALERT SEND" not in err


def test_without_smtp_the_alert_goes_to_stderr(capsys) -> None:
    from app.infra_health import _send_alert

    _send_alert(subject="s", body="b", smtp_config=None, alert_to="ops@example.test", trigger="failing")
    assert "SMTP not configured" in capsys.readouterr().err


def test_a_failing_send_never_raises(capsys) -> None:
    from app.infra_health import _send_alert

    config = SmtpConfig(
        from_address="hw@example.test",
        host="smtp.example.test",
        mail_domain="example.test",
        password="x",
        port=587,
        username="u",
    )
    with (
        patch("app.infra_health.smtp_send_ready", return_value=True),
        patch("app.infra_health.send_email", side_effect=OSError("down")),
    ):
        _send_alert(subject="s", body="b", smtp_config=config, alert_to="ops@example.test", trigger="failing")
    assert "ALERT SEND FAILED" in capsys.readouterr().err


def test_a_from_address_without_a_mailbox_never_raises(capsys) -> None:
    from app.infra_health import _send_alert

    config = SmtpConfig(
        from_address="warden",
        host="smtp.example.test",
        mail_domain="example.test",
        password="x",
        port=587,
        username="u",
    )
    with patch("app.infra_health.smtp_send_ready", return_value=True):
        assert (
            _send_alert(subject="s", body="b", smtp_config=config, alert_to="ops@example.test", trigger="failing")
            is False
        )
    assert "ALERT SEND FAILED" in capsys.readouterr().err


def _run_with_send(home: Path, state: Path, results: list[InfraResult], *, now: float, delivered: bool):
    with (
        patch("app.infra_health.probe_catalog", return_value=results),
        patch("app.infra_health._send_alert", return_value=delivered) as send,
    ):
        run_infra_health(
            home,
            alert=True,
            alert_to="ops@example.test",
            now=now,
            resend_seconds=_RESEND,
            smtp_config=None,
            state_path=state,
            timeout=1.0,
        )
    return send


def test_a_failure_whose_mail_did_not_go_out_is_tried_again_on_the_next_run(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    bad = _results(("192.0.2.10", "fail"))
    assert _run_with_send(home, state, bad, now=1.0, delivered=False).call_count == 1
    assert _run_with_send(home, state, bad, now=2.0, delivered=True).call_count == 1
    assert _run_with_send(home, state, bad, now=3.0, delivered=True).call_count == 0


def test_a_recovery_whose_mail_did_not_go_out_is_tried_again(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    _run_with_send(home, state, _results(("192.0.2.10", "fail")), now=1.0, delivered=True)
    good = _results(("192.0.2.10", "ok"))
    assert _run_with_send(home, state, good, now=2.0, delivered=False).call_count == 1
    assert _run_with_send(home, state, good, now=3.0, delivered=True).call_count == 1
    assert _run_with_send(home, state, good, now=4.0, delivered=True).call_count == 0


def test_a_resolved_catalog_problem_whose_mail_failed_is_kept_for_another_try(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    _run_with_send(make_home(tmp_path / "bad", zones=None), state, [], now=1.0, delivered=True)
    healthy = make_home(tmp_path / "good")
    assert _run_with_send(healthy, state, [], now=2.0, delivered=False).call_count == 1
    assert _run_with_send(healthy, state, [], now=3.0, delivered=True).call_count == 1
    assert _run_with_send(healthy, state, [], now=4.0, delivered=True).call_count == 0


def test_send_alert_reports_whether_it_went_out(capsys) -> None:
    from app.infra_health import _send_alert

    assert _send_alert(subject="s", body="b", smtp_config=None, alert_to=None, trigger="failing") is True
    assert _send_alert(subject="s", body="b", smtp_config=None, alert_to="ops@example.test", trigger="failing") is True
    config = SmtpConfig(
        from_address="hw@example.test",
        host="smtp.example.test",
        mail_domain="example.test",
        password="x",
        port=587,
        username="u",
    )
    with (
        patch("app.infra_health.smtp_send_ready", return_value=True),
        patch("app.infra_health.send_email", side_effect=OSError("down")),
    ):
        assert (
            _send_alert(subject="s", body="b", smtp_config=config, alert_to="ops@example.test", trigger="failing")
            is False
        )
    with (
        patch("app.infra_health.smtp_send_ready", return_value=True),
        patch("app.infra_health.send_email") as send_mock,
    ):
        assert (
            _send_alert(subject="s", body="b", smtp_config=config, alert_to="ops@example.test", trigger="recovered")
            is True
        )
    sent = send_mock.call_args.args[1]
    display_name, envelope = parseaddr(str(sent["From"]))
    assert display_name.startswith("Home Warden (")
    assert envelope == "hw@example.test"
    assert "Sent by: Home Warden on " in sent.get_content()
    assert "infrastructure (recovered)" in sent.get_content()
    capsys.readouterr()


def test_state_of_a_service_is_kept_while_the_catalog_is_incomplete(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    good_home = make_home(tmp_path / "good")
    bad = _results(("192.0.2.10", "fail"))
    _run_with_send(good_home, state, bad, now=1.0, delivered=True)
    # zones.yml becomes unreadable: the ntp service is missing from the probes, its state must survive
    broken_home = make_home(tmp_path / "broken", zones=None)
    _run_with_send(broken_home, state, [], now=2.0, delivered=True)
    assert "ntp:192.0.2.10" in json.loads(state.read_text())
    # readable again and the service has recovered: the recovery notice still comes out
    send = _run_with_send(good_home, state, _results(("192.0.2.10", "ok")), now=3.0, delivered=True)
    subjects = [call.kwargs["subject"] for call in send.call_args_list]
    assert any("ntp 192.0.2.10 recovered" in subject for subject in subjects)


def test_an_unreadable_state_file_stops_the_run_before_any_mail(tmp_path: Path) -> None:
    import pytest

    state = tmp_path / "state.json"
    state.mkdir()  # exists but cannot be read as a file
    with pytest.raises(OSError):
        _run(make_home(tmp_path / "h"), state, _results(("192.0.2.10", "fail")), now=0.0)


def test_a_second_alert_run_on_the_same_state_file_is_refused(tmp_path: Path) -> None:
    import fcntl
    import os

    import pytest

    state = tmp_path / "state.json"
    fd = os.open(tmp_path / "state.json.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with pytest.raises(ValueError, match="another infra-health-check"):
            _run(make_home(tmp_path / "h"), state, _results(("192.0.2.10", "fail")), now=0.0)
    finally:
        os.close(fd)


def test_a_skipped_address_keeps_its_recorded_state(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "h"), tmp_path / "state.json"
    _run(home, state, _results(("192.0.2.10", "fail")), now=0.0)
    _run(home, state, _results(("192.0.2.10", "skip")), now=10.0)
    _, send = _run(home, state, _results(("192.0.2.10", "ok")), now=20.0)
    assert send.call_count == 1  # the recovery is still announced


def test_the_lock_is_taken_before_anything_is_probed(tmp_path: Path) -> None:
    import fcntl
    import os

    import pytest

    state = tmp_path / "state.json"
    fd = os.open(tmp_path / "state.json.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with patch("app.infra_health.probe_catalog") as probe, pytest.raises(ValueError):
            run_infra_health(
                make_home(tmp_path / "h"),
                alert=True,
                alert_to=None,
                resend_seconds=1.0,
                smtp_config=None,
                state_path=state,
                timeout=1.0,
            )
        assert probe.call_count == 0
    finally:
        os.close(fd)


def test_a_catalog_problem_is_not_resolved_while_another_problem_hides_the_catalog(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    bad_record = (
        "domains:\n- domain: lan.example.test\n  ttl: 3600\n  records:\n"
        "    ntp.lan.example.test:\n    - a: ntp1.example.test\n"
    )
    _run(make_home(tmp_path / "a", zones=bad_record), state, [], now=1.0)
    # The file now fails to parse: the record-level problem is not observed, but it is not fixed either.
    _, send = _run(make_home(tmp_path / "b", zones="domains: [\n"), state, [], now=2.0)
    assert all("resolved" not in call.kwargs["subject"] for call in send.call_args_list)
    _, send = _run(make_home(tmp_path / "c"), state, [], now=3.0)
    assert any("resolved" in call.kwargs["subject"] for call in send.call_args_list)


def test_dynamic_dns_rows_alert_once_and_do_not_flip_between_passes(tmp_path: Path) -> None:
    from app.infra_dynamic_dns import ROLE_DYNAMIC_DNS

    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    rows = [
        InfraResult("freshness", "fresh: the last check ran 60s ago", ROLE_DYNAMIC_DNS, "ok"),
        InfraResult("last check", "the last check failed: router unreachable", ROLE_DYNAMIC_DNS, "fail"),
        InfraResult("ny.example.com A", "matches what was published", ROLE_DYNAMIC_DNS, "ok"),
        InfraResult("ny.example.com AAAA", "matches what was published", ROLE_DYNAMIC_DNS, "ok"),
    ]

    def run(now: float):
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", return_value=rows),
            patch("app.infra_health._send_alert") as send,
        ):
            run_infra_health(
                home,
                alert=True,
                alert_to="ops@example.test",
                now=now,
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=state,
                timeout=1.0,
            )
        return send

    first = run(1000.0)
    assert first.call_count == 1
    assert "last check" in first.call_args.kwargs["subject"]
    assert run(1300.0).call_count == 0
    assert run(1600.0).call_count == 0


def test_a_stale_dynamic_dns_check_mails_failing_and_then_recovered(tmp_path: Path) -> None:
    from app.infra_dynamic_dns import probe_dynamic_dns

    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    config = tmp_path / "config.toml"
    config.write_text('[dynamic_dns]\nenabled = true\nnames = ["a.example.com"]\nipv6 = false\n', encoding="utf-8")
    ddns_state = tmp_path / "ddns.json"

    def write(checked_at: str) -> None:
        ddns_state.write_text(
            json.dumps(
                {
                    "checked_at": checked_at,
                    "enabled": True,
                    "ipv4": "203.0.113.7",
                    "names": [{"a": "unchanged", "aaaa": "skipped", "name": "a.example.com"}],
                    "ok": True,
                    "ttl": 120,
                }
            ),
            encoding="utf-8",
        )

    def run(now: float):
        probe = lambda **kw: probe_dynamic_dns(  # noqa: E731
            **kw,
            resolver=lambda name, kind: ["203.0.113.7"] if kind == "A" else [],
            state_path=ddns_state,
            config_path=config,
            drift_path=tmp_path / "drift.json",
        )
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", side_effect=probe),
            patch("app.infra_health._send_alert") as send,
        ):
            run_infra_health(
                home,
                alert=True,
                alert_to="ops@example.test",
                now=now,
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=state,
                timeout=1.0,
            )
        return send

    moment = 1_800_000_000.0
    write("2027-01-15T00:00:00Z")  # eight hours before `moment`: stale
    assert "freshness" in run(moment).call_args.kwargs["subject"]
    write("2027-01-15T08:00:00Z")
    fresh = datetime.datetime(2027, 1, 15, 8, 1, 0, tzinfo=datetime.timezone.utc).timestamp()
    sent = run(fresh)
    assert sent.call_count == 1
    assert "recovered" in sent.call_args.kwargs["subject"]


def test_the_scheduled_pass_records_the_drift_clock_and_a_dry_run_does_not(tmp_path: Path) -> None:
    home = make_home(tmp_path / "home")
    for alert, expected in ((True, True), (False, False)):
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", return_value=[]) as probe,
            patch("app.infra_health._send_alert"),
        ):
            run_infra_health(
                home,
                alert=alert,
                alert_to=None,
                now=1.0,
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=tmp_path / "state.json",
                timeout=1.0,
            )
        assert probe.call_args.kwargs["record"] is expected


def test_the_remote_pass_gets_what_is_left_of_the_run_allowance() -> None:
    from app.infra_health import (
        REMOTE_PASS_BUDGET_SECONDS,
        RUN_ALLOWANCE_SECONDS,
        remote_pass_budget,
    )

    assert remote_pass_budget(0.0) == REMOTE_PASS_BUDGET_SECONDS
    assert remote_pass_budget(RUN_ALLOWANCE_SECONDS - 120.0) == 120.0
    assert remote_pass_budget(RUN_ALLOWANCE_SECONDS + 1000.0) == 0.0


def test_a_run_hands_the_remote_probes_a_budget_that_shrinks_with_the_time_spent(tmp_path: Path) -> None:
    home, state = tmp_path / "home", tmp_path / "state.json"
    with (
        patch("app.infra_health.read_infra_catalog", return_value=InfraCatalog((), ())),
        patch("app.infra_health.probe_catalog", return_value=[]),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
        patch("app.infra_health.probe_wardenette", return_value=[]),
        patch("app.infra_health.time.monotonic", side_effect=[100.0, 1500.0]),
        patch("app.infra_health.probe_remote", return_value=[]) as remote,
    ):
        run_infra_health(
            home, alert=False, alert_to=None, resend_seconds=0.0, smtp_config=None, state_path=state, timeout=1.0
        )
    assert remote.call_args.kwargs["budget"] == 100.0


def test_the_run_timeout_comes_from_the_environment_and_sizes_the_remote_budget(monkeypatch) -> None:
    from app.infra_health import RUN_TIMEOUT_ENV, RUN_TIMEOUT_SECONDS, remote_pass_budget, run_timeout_seconds

    assert run_timeout_seconds() == RUN_TIMEOUT_SECONDS
    monkeypatch.setenv(RUN_TIMEOUT_ENV, "7200")
    assert run_timeout_seconds() == 7200.0
    assert remote_pass_budget(2000.0) == 600.0  # the default allowance would leave nothing
    for bad in ("soon", "5", "-1", "nan"):
        monkeypatch.setenv(RUN_TIMEOUT_ENV, bad)
        assert run_timeout_seconds() == RUN_TIMEOUT_SECONDS


def test_mail_stops_at_the_deadline_and_each_delivered_notice_is_saved_at_once(tmp_path: Path) -> None:
    from app import infra_health

    state: dict = {}
    saved: list[set[str]] = []
    results = _results(*((f"192.0.2.{i}", "fail") for i in range(1, 5)))
    sent: list[int] = []

    def deliver(**kwargs) -> bool:
        sent.append(1)
        return True

    with (  # the clock passes the deadline once the first mail is out; one row to a mail makes four mails of it
        patch("app.infra_health.MAX_ROWS_PER_MAIL", 1),
        patch("app.infra_health._send_alert", side_effect=deliver) as send,
        patch("app.infra_health.time.monotonic", lambda: 10.0 if sent else 0.0),
    ):
        infra_health._alert_on_changes(
            results,
            state,
            alert_to="ops@example.test",
            deadline=5.0,
            now=1.0,
            resend_seconds=_RESEND,
            save=lambda: saved.append({k for k, v in state.items() if v.get("last_status") == "bad"}),
            smtp_config=None,
        )
    assert send.call_count == 1
    assert len(saved) == 1 and len(saved[0]) == 1
    assert sum(1 for v in state.values() if v.get("last_status") == "bad") == 1  # the rest are tried by the next run


def test_a_resolved_catalog_problem_is_saved_as_soon_as_its_mail_went_out() -> None:
    from app import infra_health

    state = {"catalog::old problem": {"last_status": "bad", "detail": "old problem"}}
    saved: list[bool] = []
    with patch("app.infra_health._send_alert", return_value=True):
        infra_health._alert_on_changes(
            [],
            state,
            alert_to="ops@example.test",
            now=1.0,
            resend_seconds=_RESEND,
            save=lambda: saved.append("catalog::old problem" in state),
            smtp_config=None,
        )
    assert saved == [False] and not state


def test_a_new_notice_is_sent_before_a_resend_of_one_already_sent() -> None:
    from app import infra_health

    state = {"ntp:192.0.2.1": {"last_status": "bad", "last_alert_epoch": 0.0, "detail": "x"}}
    results = _results(("192.0.2.1", "fail"), ("192.0.2.2", "fail"))  # the first is a resend, the second is new
    order: list[str] = []
    with patch("app.infra_health._send_alert", side_effect=lambda **kw: order.append(kw["subject"]) or True):
        infra_health._alert_on_changes(
            results, state, alert_to="ops@example.test", now=1e9, resend_seconds=1.0, smtp_config=None
        )
    assert [("192.0.2.2" in s) for s in order] == [True, False]


def test_a_burst_of_failures_is_a_bounded_number_of_mails_that_are_all_recorded() -> None:
    from app import infra_health

    state: dict = {}
    saves: list[int] = []
    results = _results(*((f"192.0.2.{i}", "fail") for i in range(1, 121)))

    with patch("app.infra_health._send_alert", return_value=True) as send:
        infra_health._alert_on_changes(
            results,
            state,
            alert_to="ops@example.test",
            now=1.0,
            resend_seconds=_RESEND,
            save=lambda: saves.append(1),
            smtp_config=None,
        )

    assert send.call_count == 3  # 50 + 50 + 20 rows
    assert [call.kwargs["body"].count("\n- ") + 1 for call in send.call_args_list] == [50, 50, 20]
    assert len(saves) == 3
    assert all(v["last_status"] == "bad" for v in state.values()) and len(state) == 120


def test_a_batch_that_could_not_be_sent_is_retried_and_the_others_are_not() -> None:
    from app import infra_health

    state: dict = {}
    results = _results(*((f"192.0.2.{i}", "fail") for i in range(1, 4)))
    outcomes = iter([True, False])

    with (
        patch("app.infra_health.MAX_ROWS_PER_MAIL", 2),
        patch("app.infra_health._send_alert", side_effect=lambda **kw: next(outcomes)),
    ):
        infra_health._alert_on_changes(
            results, state, alert_to="ops@example.test", now=1.0, resend_seconds=_RESEND, smtp_config=None
        )

    bad = sorted(k for k, v in state.items() if v.get("last_status") == "bad")
    assert bad == ["ntp:192.0.2.1", "ntp:192.0.2.2"]  # the failed mail's row is not recorded, so the next run retries


def test_new_failures_go_out_before_recoveries_and_resends() -> None:
    from app import infra_health

    state = {
        "ntp:192.0.2.1": {"last_status": "bad", "last_alert_epoch": 0.0},
        "ntp:192.0.2.2": {"last_status": "bad", "last_alert_epoch": 100.0},
    }
    results = _results(("192.0.2.1", "ok"), ("192.0.2.2", "fail"), ("192.0.2.3", "fail"))
    subjects: list[str] = []

    with patch("app.infra_health._send_alert", side_effect=lambda **kw: subjects.append(kw["subject"]) or True):
        infra_health._alert_on_changes(
            results,
            state,
            alert_to="ops@example.test",
            now=100.0 + _RESEND + 1,
            resend_seconds=_RESEND,
            smtp_config=None,
        )

    assert [s.split(": ", 1)[1] for s in subjects] == [
        "ntp 192.0.2.3 is failing",
        "ntp 192.0.2.1 recovered",
        "ntp 192.0.2.2 is failing",
    ]


def test_several_resolved_catalog_problems_are_one_mail_with_a_readable_line_each() -> None:
    from app import infra_health

    state = {
        "catalog::first problem": {"last_status": "bad", "detail": "first problem"},
        "catalog::second problem": {"last_status": "bad", "detail": "second problem"},
    }
    with patch("app.infra_health._send_alert", return_value=True) as send:
        infra_health._alert_on_changes(
            [], state, alert_to="ops@example.test", now=1.0, resend_seconds=_RESEND, smtp_config=None
        )

    assert send.call_count == 1
    assert (
        send.call_args.kwargs["subject"]
        == "home-warden infrastructure: 2 problems reading the served config are resolved"
    )
    body = send.call_args.kwargs["body"]
    assert "- catalog: first problem" in body and "- catalog: second problem" in body
    assert "catalog::" not in body
    assert state == {}


def test_several_resends_are_one_mail_that_says_they_are_still_failing() -> None:
    from app import infra_health

    state = {f"ntp:192.0.2.{i}": {"last_status": "bad", "last_alert_epoch": 0.0} for i in (1, 2)}
    with patch("app.infra_health._send_alert", return_value=True) as send:
        infra_health._alert_on_changes(
            _results(("192.0.2.1", "fail"), ("192.0.2.2", "fail")),
            state,
            alert_to="ops@example.test",
            now=_RESEND + 1,
            resend_seconds=_RESEND,
            smtp_config=None,
        )

    assert send.call_count == 1
    assert send.call_args.kwargs["subject"] == "home-warden infrastructure: 2 checks are still failing"


def test_identical_catalog_problems_are_one_notice() -> None:
    from app import infra_health
    from app.infra_health import ROLE_CATALOG

    state: dict = {}
    problems = [InfraResult("", "the same problem", ROLE_CATALOG, "fail") for _ in range(51)]

    with patch("app.infra_health._send_alert", return_value=True) as send:
        infra_health._alert_on_changes(
            problems, state, alert_to="ops@example.test", now=1.0, resend_seconds=_RESEND, smtp_config=None
        )

    assert send.call_count == 1
    assert send.call_args.kwargs["subject"] == "home-warden infrastructure: catalog is failing"
    assert len(state) == 1


def test_the_rpz_provision_results_are_part_of_the_pass(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    finding = InfraResult("rpz-directory", "mode is 0700, want 2755", "rpz-provision", "fail")
    with (
        patch("app.infra_health.probe_catalog", return_value=[]),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_rpz_provision", return_value=[finding]) as provisioning,
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
        patch("app.infra_health.probe_wardenette", return_value=[]),
    ):
        results = run_infra_health(
            home,
            alert=False,
            alert_to=None,
            now=1000.0,
            resend_seconds=_RESEND,
            smtp_config=None,
            state_path=state,
            timeout=1.0,
        )
    assert provisioning.call_count == 1
    assert finding in results


def test_a_full_disk_is_mailed_once_and_the_scheduled_pass_records_the_counters(tmp_path: Path) -> None:
    home = make_home(tmp_path / "home")
    full = [InfraResult("disk:/", "201.0 MB free of 30.0 GB (0.7%)", "host-resources", "fail")]
    for alert, mails in ((True, 1), (False, 0)):
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", return_value=[]),
            patch("app.infra_health.probe_wardenette", return_value=[]),
            patch("app.infra_health.probe_host_resources_with", return_value=full) as probe,
            patch("app.infra_health._send_alert") as send,
        ):
            run_infra_health(
                home,
                alert=alert,
                alert_to="ops@example.test",
                now=1000.0,
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=tmp_path / f"state-{alert}.json",
                timeout=1.0,
            )
        assert send.call_count == mails
        assert probe.call_args.kwargs["record"] is alert
        if mails:
            assert "host-resources disk:/ is failing" in send.call_args.kwargs["subject"]


def test_an_unreadable_mount_table_keeps_the_alert_state_of_a_failing_disk(tmp_path: Path) -> None:
    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    full = [InfraResult("disk:/", "201.0 MB free of 30.0 GB (0.7%)", "host-resources", "fail")]
    unreadable = [InfraResult("disk", "cannot read /proc/mounts", "host-resources", "skip")]
    for rows, mails in ((full, 1), (unreadable, 0), (full, 0)):
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", return_value=[]),
            patch("app.infra_health.probe_wardenette", return_value=[]),
            patch("app.infra_health.probe_host_resources_with", return_value=rows),
            patch("app.infra_health._send_alert") as send,
        ):
            run_infra_health(
                home,
                alert=True,
                alert_to="ops@example.test",
                now=1000.0,
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=state,
                timeout=1.0,
            )
        # The failing disk is mailed once; a pass that could not read the table forgets nothing, so the disk that is
        # still full afterwards is not announced as a new failure.
        assert send.call_count == mails


def _host_run(
    tmp_path: Path,
    rows: Sequence[InfraResult],
    now: float,
    *,
    host_to: str | None = None,
    extra: Sequence[InfraResult] = (),
) -> MagicMock:
    from app.host_health_config import HostHealthSettings

    home, state = make_home(tmp_path / "home"), tmp_path / "state.json"
    with (
        patch("app.infra_health.probe_catalog", return_value=list(extra)),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
        patch("app.infra_health.probe_wardenette", return_value=[]),
        patch("app.infra_health.probe_host_resources_with", return_value=rows),
        patch("app.infra_health.load_host_health_settings", return_value=HostHealthSettings(alert_to=host_to)),
        patch("app.infra_health._send_alert") as send,
    ):
        run_infra_health(
            home,
            alert=True,
            alert_to="ops@example.test",
            now=now,
            resend_seconds=_RESEND,
            smtp_config=None,
            state_path=state,
            timeout=1.0,
        )
    return send


def _disk(level: str) -> list[InfraResult]:
    from app.infra_host_resources import HostResult

    seconds = {"warning": 86400.0, "high": 43200.0, "critical": 3600.0}.get(level, 0.0)
    status = "fail" if level else "ok"
    return [
        HostResult(
            "disk:/", f"{level or 'fine'}: 9x% used", "host-resources", status, level=level, resend_seconds=seconds
        )
    ]


def test_a_warning_repeats_daily_a_high_twice_a_day_and_a_critical_every_hour(tmp_path: Path) -> None:
    day, half, hour = 86400.0, 43200.0, 3600.0
    for level, interval in (("warning", day), ("high", half), ("critical", hour)):
        folder = tmp_path / level
        assert _host_run(folder, _disk(level), 1000.0).call_count == 1
        assert _host_run(folder, _disk(level), 1000.0 + interval - 1).call_count == 0
        again = _host_run(folder, _disk(level), 1000.0 + interval)
        assert again.call_count == 1
        assert level in again.call_args.kwargs["subject"]


def test_a_rise_in_level_mails_at_once_and_an_easing_off_is_quiet(tmp_path: Path) -> None:
    assert _host_run(tmp_path, _disk("warning"), 1000.0).call_count == 1
    rise = _host_run(tmp_path, _disk("critical"), 1100.0)
    assert rise.call_count == 1
    assert "got worse" in rise.call_args.kwargs["subject"] and "(critical)" in rise.call_args.kwargs["subject"]
    # Back to a warning: still bad, not a recovery, and not due again before the warning interval.
    assert _host_run(tmp_path, _disk("warning"), 1200.0).call_count == 0
    assert _host_run(tmp_path, _disk("warning"), 1300.0).call_count == 0
    # A new rise to the old level is a rise again.
    assert _host_run(tmp_path, _disk("critical"), 1400.0).call_count == 1


def test_only_a_return_to_ok_mails_a_recovery_and_it_clears_the_level(tmp_path: Path) -> None:
    _host_run(tmp_path, _disk("high"), 1000.0)
    recovered = _host_run(tmp_path, _disk(""), 1100.0)
    assert recovered.call_count == 1 and "recovered" in recovered.call_args.kwargs["subject"]
    assert _host_run(tmp_path, _disk("warning"), 1200.0).call_count == 1  # a new failure, not a repeat


def test_host_alarms_go_to_their_own_address_and_the_rest_to_the_pass_recipient(tmp_path: Path) -> None:
    other = _results(("192.0.2.10", "fail"))
    send = _host_run(tmp_path, _disk("critical"), 1000.0, host_to="host-alarms@example.test", extra=other)
    recipients = sorted(call.kwargs["alert_to"] for call in send.call_args_list)
    assert recipients == ["host-alarms@example.test", "ops@example.test"]
    fallback = _host_run(tmp_path / "again", _disk("critical"), 1000.0, host_to=None)
    assert [call.kwargs["alert_to"] for call in fallback.call_args_list] == ["ops@example.test"]


def test_host_alarms_and_other_notices_to_the_same_address_share_a_mail(tmp_path: Path) -> None:
    send = _host_run(tmp_path, _disk("critical"), 1000.0, host_to=None, extra=_results(("192.0.2.10", "fail")))
    assert send.call_count == 1


def test_a_drop_in_level_stays_quiet_even_when_a_reminder_is_due(tmp_path: Path) -> None:
    from app.infra_host_resources import HostResult

    same = [
        HostResult("disk:/", "x", "host-resources", "fail", level=level, resend_seconds=3600.0)
        for level in ("critical", "warning")
    ]
    assert _host_run(tmp_path, [same[0]], 1000.0).call_count == 1
    assert _host_run(tmp_path, [same[1]], 4700.0).call_count == 0  # eased off: quiet, next reminder an hour on
    assert _host_run(tmp_path, [same[1]], 8300.0).call_count == 1


def test_fixing_the_settings_recovers_the_configuration_alarm(tmp_path: Path) -> None:
    from app.infra_host_resources import HostResult

    bad = [HostResult("configuration", "bad", "host-resources", "fail", level="", resend_seconds=0.0)]
    good = [HostResult("configuration", "ok", "host-resources", "ok")]
    assert _host_run(tmp_path, bad, 1000.0).call_count == 1
    recovered = _host_run(tmp_path, good, 1100.0)
    assert recovered.call_count == 1 and "recovered" in recovered.call_args.kwargs["subject"]


def test_next_alarm_is_the_last_mail_plus_the_interval_of_the_level(tmp_path: Path) -> None:
    from app.infra_health import next_alarm_epochs

    rows = _disk("critical")
    _host_run(tmp_path, rows, 1000.0)
    state = tmp_path / "state.json"
    assert next_alarm_epochs(rows, state) == {"disk:/": 1000.0 + 3600.0}
    # An eased-off row is due one interval of its new level after it eased off.
    warning = _disk("warning")
    _host_run(tmp_path, warning, 2000.0)
    assert next_alarm_epochs(warning, state) == {"disk:/": 2000.0 + 86400.0}
    assert next_alarm_epochs(_disk(""), state) == {}
    assert next_alarm_epochs(rows, tmp_path / "missing.json") == {}
