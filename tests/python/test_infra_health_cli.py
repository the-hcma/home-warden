"""app.infra_health_cli: exit codes, the JSON report, and when the SMTP settings are read (#276)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app import infra_health_cli
from app.infra_alert_config import save_infra_alert_to
from app.infra_health import NO_ALERT_RECIPIENT
from app.infra_probes import InfraResult
from app.smtp_config import SmtpConfigUpdate, save_smtp_config
from tests.python.infra_fixtures import make_home


def _main(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, argv: list[str], results: list[InfraResult], *, guard=True):
    home = make_home(tmp_path / "home")
    monkeypatch.setenv("HOME_REPO_DIR", str(home))
    monkeypatch.setenv("INFRA_HEALTH_STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setattr("sys.argv", ["infra-health-check", *argv])
    with (
        patch("app.infra_health_cli.enforce_host_guard", return_value=guard),
        patch("app.infra_health.probe_catalog", return_value=results),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
        patch("app.infra_health_cli.load_smtp_config", return_value=None) as load_smtp,
        patch("app.infra_health._send_alert", return_value=True),
    ):
        return infra_health_cli.main(), load_smtp


def test_exit_0_and_a_json_report_when_everything_answers(monkeypatch, tmp_path: Path, capsys) -> None:
    code, _ = _main(monkeypatch, tmp_path, [], [InfraResult("192.0.2.10", "ok", "ntp", "ok")])
    assert code == 0
    assert json.loads(capsys.readouterr().out) == [
        {"address": "192.0.2.10", "detail": "ok", "role": "ntp", "status": "ok"}
    ]


def test_exit_1_when_any_probe_fails(monkeypatch, tmp_path: Path, capsys) -> None:
    code, _ = _main(monkeypatch, tmp_path, [], [InfraResult("192.0.2.10", "down", "ntp", "fail")])
    assert code == 1


def test_a_skip_alone_is_exit_0(monkeypatch, tmp_path: Path, capsys) -> None:
    code, _ = _main(monkeypatch, tmp_path, [], [InfraResult("", "not probed", "dhcp4", "skip")])
    assert code == 0


def test_a_catalog_problem_is_in_the_report_and_makes_the_exit_1(monkeypatch, tmp_path: Path, capsys) -> None:
    home = make_home(tmp_path / "home", zones=None)
    monkeypatch.setenv("HOME_REPO_DIR", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr("sys.argv", ["infra-health-check"])
    with (
        patch("app.infra_health_cli.enforce_host_guard", return_value=True),
        patch("app.infra_health.probe_catalog", return_value=[]),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
    ):
        code = infra_health_cli.main()
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert [r["role"] for r in report] == ["catalog"] and "zones.yml" in report[0]["detail"]


def test_exit_2_when_the_host_guard_refuses(monkeypatch, tmp_path: Path) -> None:
    code, _ = _main(monkeypatch, tmp_path, [], [], guard=False)
    assert code == 2


@pytest.mark.parametrize("variable", ["CATALOG_HEALTH_TIMEOUT_SEC", "INFRA_HEALTH_RESEND_SEC"])
def test_exit_2_on_a_bad_number_in_the_environment(monkeypatch, tmp_path: Path, capsys, variable: str) -> None:
    monkeypatch.setenv(variable, "ten")
    monkeypatch.setenv("HOME_REPO_DIR", str(make_home(tmp_path / "home")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr("sys.argv", ["infra-health-check", "--alert"])
    with patch("app.infra_health_cli.enforce_host_guard", return_value=True):
        code = infra_health_cli.main()
    assert code == 2
    assert "could not convert" in capsys.readouterr().err


def test_alert_uses_the_saved_recipient(monkeypatch, tmp_path: Path) -> None:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    save_infra_alert_to("ops@example.com", config_dir / "config.toml")
    home = make_home(tmp_path / "home")
    monkeypatch.setenv("HOME_REPO_DIR", str(home))
    monkeypatch.setenv("INFRA_HEALTH_STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setattr("sys.argv", ["infra-health-check", "--alert"])
    seen: list[str | None] = []

    def capture(*_args, **kwargs):
        seen.append(kwargs.get("alert_to"))
        return []

    with (
        patch("app.infra_health_cli.enforce_host_guard", return_value=True),
        patch("app.infra_health_cli.run_infra_health", side_effect=capture),
        patch("app.infra_health_cli.load_smtp_config", return_value=None),
    ):
        assert infra_health_cli.main() == 0
    assert seen == ["ops@example.com"]


def _alert_cli(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    results: list[InfraResult],
    *,
    save_recipient: bool,
) -> tuple[int, MagicMock]:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True, exist_ok=True)
    config = config_dir / "config.toml"
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="alerts@example.com",
            host="smtp.example.com",
            mail_domain="example.com",
            password="s3cret",
            port=587,
            username="alerts",
        ),
        config,
    )
    if save_recipient:
        save_infra_alert_to("ops@example.com", config)
    home = make_home(tmp_path / "home")
    monkeypatch.setenv("HOME_REPO_DIR", str(home))
    monkeypatch.setenv("INFRA_HEALTH_STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("INFRA_HEALTH_ALERT_TO", raising=False)
    monkeypatch.setattr("sys.argv", ["infra-health-check", "--alert"])
    with (
        patch("app.infra_health_cli.enforce_host_guard", return_value=True),
        patch("app.infra_health.probe_catalog", return_value=results),
        patch("app.infra_health.probe_rpz_feeds", return_value=[]),
        patch("app.infra_health.probe_rpz_provision", return_value=[]),
        patch("app.infra_health.probe_dynamic_dns", return_value=[]),
        patch("app.infra_health.probe_wardenette", return_value=[]),
        patch("app.infra_health.probe_remote", return_value=[]),
        patch("app.infra_health.send_email") as send_email,
    ):
        code = infra_health_cli.main()
    return code, send_email


def test_a_failed_check_mails_the_saved_recipient_through_smtp(monkeypatch, tmp_path: Path) -> None:
    code, send_email = _alert_cli(
        monkeypatch,
        tmp_path,
        [InfraResult("192.0.2.10", "down", "ntp", "fail")],
        save_recipient=True,
    )
    assert code == 1
    assert send_email.call_count == 1
    message = send_email.call_args.args[1]
    assert message["To"] == "ops@example.com"
    assert "failing" in str(message["Subject"])


def test_a_recovery_mails_the_same_saved_recipient(monkeypatch, tmp_path: Path) -> None:
    failed, first = _alert_cli(
        monkeypatch,
        tmp_path,
        [InfraResult("192.0.2.10", "down", "ntp", "fail")],
        save_recipient=True,
    )
    assert failed == 1
    assert first.call_count == 1
    recovered, second = _alert_cli(
        monkeypatch,
        tmp_path,
        [InfraResult("192.0.2.10", "ok", "ntp", "ok")],
        save_recipient=True,
    )
    assert recovered == 0
    assert second.call_count == 1
    message = second.call_args.args[1]
    assert message["To"] == "ops@example.com"
    assert "recovered" in str(message["Subject"])


def test_alert_without_a_recipient_logs_and_does_not_send(monkeypatch, tmp_path: Path, capsys) -> None:
    code, send_email = _alert_cli(
        monkeypatch,
        tmp_path,
        [InfraResult("192.0.2.10", "down", "ntp", "fail")],
        save_recipient=False,
    )
    err = capsys.readouterr().err
    assert code == 1
    assert send_email.call_count == 0
    assert NO_ALERT_RECIPIENT in err
    assert "ALERT SEND" not in err


def test_the_smtp_settings_are_read_only_with_alert(monkeypatch, tmp_path: Path) -> None:
    _, load_smtp = _main(monkeypatch, tmp_path, [], [])
    assert load_smtp.call_count == 0
    _, load_smtp = _main(monkeypatch, tmp_path, ["--alert"], [])
    assert load_smtp.call_count == 1


def test_a_report_only_run_writes_no_state(monkeypatch, tmp_path: Path) -> None:
    _main(monkeypatch, tmp_path, [], [InfraResult("192.0.2.10", "down", "ntp", "fail")])
    assert not (tmp_path / "state.json").exists()


def test_an_explicit_timeout_wins_over_an_invalid_environment_default(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CATALOG_HEALTH_TIMEOUT_SEC", "ten")
    code, _ = _main(monkeypatch, tmp_path, ["--timeout", "1"], [InfraResult("192.0.2.10", "ok", "ntp", "ok")])
    assert code == 0


def test_an_invalid_environment_timeout_without_the_flag_is_exit_2(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CATALOG_HEALTH_TIMEOUT_SEC", "ten")
    code, _ = _main(monkeypatch, tmp_path, [], [InfraResult("192.0.2.10", "ok", "ntp", "ok")])
    assert code == 2


def test_an_unexpected_error_is_exit_2_never_the_interpreters_exit_1(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setenv("HOME_REPO_DIR", str(make_home(tmp_path / "home")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr("sys.argv", ["infra-health-check"])
    with (
        patch("app.infra_health_cli.enforce_host_guard", return_value=True),
        patch("app.infra_health_cli.run_infra_health", side_effect=KeyError("boom")),
    ):
        assert infra_health_cli.main() == 2
    assert "KeyError" in capsys.readouterr().err
