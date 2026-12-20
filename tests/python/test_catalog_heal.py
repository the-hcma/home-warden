"""Tests for app.catalog_heal. Every dependency (catalog_checks' run_all/
sync_dns_record, catalog_register's ensure_cert, smtp_service's send_email)
is mocked -- see AGENTS.md's Python Conventions ("tests must not depend on
live infrastructure or credentials").
"""

from __future__ import annotations

import fcntl
import json
import os
import subprocess
import threading
import time
from email.utils import parseaddr
from pathlib import Path
from unittest.mock import patch

from app.catalog_checks import CheckResult, SyncResult
from app.catalog_coverage import CONFIG_COVERAGE_SERVICE
from app.catalog_heal import HealStepResult, _heal_dns, _load_state, _save_state, _send_alert, heal_catalog
from app.catalog_register import RegisterStepResult
from app.dynamic_dns import DynamicDnsStorageError
from app.smtp_config import SmtpConfig

CATALOG = {"services": [{"name": "svc", "kind": "proxy", "server_name": "app.example.com"}]}

CERT_OK = CheckResult("svc", "cert", "ok", "valid")
CERT_FAIL = CheckResult("svc", "cert", "fail", "expires soon")
DNS_OK = CheckResult("svc", "dns", "ok", "resolves")
DNS_FAIL = CheckResult("svc", "dns", "fail", "missing record")
LOCAL_DNS_FAIL = CheckResult("svc", "local_dns", "fail", "no local record")
LOCAL_DNS_SKIP = CheckResult("svc", "local_dns", "skip", "not our zone")
UPSTREAM_FAIL = CheckResult("svc", "upstream", "fail", "unreachable")

SMTP_READY = SmtpConfig(from_address="warden@example.com", host="smtp.example.com", mail_domain="example.com", port=587)


def _heal(
    checks: list[CheckResult],
    *,
    apply_cert: bool,
    apply_dns: bool,
    state_path: Path,
    apply_runtime: bool = False,
    catalog: dict | None = None,
    dns_target: str | None = "203.0.113.10",
    cooldown_seconds: float = 3600,
    max_attempts_per_window: int = 3,
    attempt_window_seconds: float = 86400,
    resend_seconds: float = 21600,
    smtp_config: SmtpConfig | None = None,
    alert_to: str | None = "ops@example.com",
    certbot_domains_file: Path = Path("/tmp/certbot-domains"),
) -> list[HealStepResult]:
    with patch("app.catalog_heal.run_all", return_value=checks):
        return heal_catalog(
            CATALOG if catalog is None else catalog,
            certs_live_dir=Path("/tmp/certs"),
            alert_days=10,
            cf_headers={"X-Auth-Email": "x"},
            dns_target=dns_target,
            local_dns_port=853,
            timeout=5,
            max_retries=3,
            apply_cert=apply_cert,
            apply_dns=apply_dns,
            apply_runtime=apply_runtime,
            cloudflare_credentials=Path("/tmp/cloudflare.ini"),
            certbot_domains_file=certbot_domains_file,
            cert_renewer=Path("/tmp/cert-renewer"),
            state_path=state_path,
            cooldown_seconds=cooldown_seconds,
            max_attempts_per_window=max_attempts_per_window,
            attempt_window_seconds=attempt_window_seconds,
            resend_seconds=resend_seconds,
            smtp_config=smtp_config,
            alert_to=alert_to,
        )


def _heal_nginx(state_path: Path, conf: Path) -> list[HealStepResult]:
    return heal_catalog(
        CATALOG,
        certs_live_dir=Path("/tmp/certs"),
        alert_days=10,
        cf_headers={"X-Auth-Email": "x"},
        dns_target="203.0.113.10",
        local_dns_port=853,
        timeout=5,
        max_retries=3,
        apply_cert=True,
        apply_dns=False,
        cloudflare_credentials=Path("/tmp/cloudflare.ini"),
        certbot_domains_file=Path("/tmp/certbot-domains"),
        cert_renewer=Path("/tmp/cert-renewer"),
        state_path=state_path,
        cooldown_seconds=3600,
        max_attempts_per_window=3,
        attempt_window_seconds=86400,
        resend_seconds=21600,
        smtp_config=SMTP_READY,
        alert_to="ops@example.com",
        nginx_conf=conf,
    )


def _hold_state_lock(lock_path: str, ready_path: str, release_path: str) -> None:
    """Hold the heal state lock until the test asks for it back."""
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        Path(ready_path).write_text("ready")
        while not Path(release_path).exists():
            time.sleep(0.02)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _runtime_service(
    *,
    host: str = "box.example",
    scope: str | None = "system",
    unit: str = "example.service",
) -> dict:
    managed: dict[str, object] = {"host": host, "unit": unit}
    if scope is not None:
        managed["scope"] = scope
    return {
        "services": [
            {
                "name": "svc",
                "kind": "proxy",
                "server_name": "app.example.com",
                "managed_by": managed,
            }
        ]
    }


def _systemctl_script(
    commands: list[list[str]],
    *,
    active: str = "inactive",
    show_code: int = 0,
    show_stderr: str = "",
    start_code: int = 0,
    start_stderr: str = "",
    start_timeout: bool = False,
):
    started: set[str] = set()

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(list(command))
        if "start" in command:
            if start_timeout:
                timeout = kwargs.get("timeout", 5)
                if not isinstance(timeout, int | float):
                    timeout = 5
                raise subprocess.TimeoutExpired(command, timeout)
            if start_code == 0:
                started.add(command[-1])
            return subprocess.CompletedProcess(command, start_code, "", start_stderr)
        shown = "active" if command[-1] in started else active
        stdout = f"ActiveState={shown}\nLoadState=loaded\n"
        return subprocess.CompletedProcess(command, show_code, stdout, show_stderr)

    return run


# --- pass-through / alert-only dimensions ------------------------------------


def test_ok_and_skip_checks_pass_through_unchanged(tmp_path: Path) -> None:
    results = _heal([CERT_OK, LOCAL_DNS_SKIP], apply_cert=False, apply_dns=False, state_path=tmp_path / "state.json")
    assert results == [
        HealStepResult("svc", "cert", "ok", "valid"),
        HealStepResult("svc", "local_dns", "skip", "not our zone"),
    ]


def test_client_cert_failure_is_alert_only_never_heals(tmp_path: Path) -> None:
    check = CheckResult("svc", "client_cert", "fail", "CRL expired")
    results = _heal([check], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "client_cert", "alert-only", "CRL expired")]


def test_local_dns_failure_is_alert_only_never_heals(tmp_path: Path) -> None:
    results = _heal([LOCAL_DNS_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "local_dns", "alert-only", "no local record")]


def test_coverage_failure_is_alert_only_never_heals(tmp_path: Path) -> None:
    check = CheckResult("forgotten.example.com", "coverage", "fail", "not in the catalog")
    results = _heal([check], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("forgotten.example.com", "coverage", "alert-only", "not in the catalog")]


def test_coverage_failures_in_one_run_share_one_notice(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    missing = [
        CheckResult("a.example.com", "coverage", "fail", "not in the catalog"),
        CheckResult("b.example.com", "coverage", "fail", "not in the catalog"),
    ]
    with patch("app.catalog_heal.send_email") as mock_send:
        results = _heal(missing, apply_cert=True, apply_dns=False, state_path=state_path, smtp_config=SMTP_READY)
    mock_send.assert_called_once()
    sent = mock_send.call_args.args[1]
    body = sent.get_content()
    display_name, envelope = parseaddr(str(sent["From"]))
    assert display_name.startswith("Home Warden (")
    assert envelope == "warden@example.com"
    assert "a.example.com" in body
    assert "b.example.com" in body
    assert "Sent by: Home Warden on " in body
    assert "catalog-heal (needs attention)" in body
    assert [result.service for result in results] == ["a.example.com", "b.example.com"]
    state = _load_state(state_path)
    assert state["a.example.com:coverage:alert"]["last_status"] == "bad"
    assert state["b.example.com:coverage:alert"]["last_status"] == "bad"


def test_nginx_conf_is_compared_without_aborting_run_all(tmp_path: Path) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text("events {}\n")
    with (
        patch("app.catalog_heal.run_all", return_value=[CERT_FAIL]) as mock_run_all,
        patch("app.catalog_coverage.check_coverage", return_value=[]) as mock_coverage,
    ):
        results = heal_catalog(
            CATALOG,
            certs_live_dir=Path("/tmp/certs"),
            alert_days=10,
            cf_headers={"X-Auth-Email": "x"},
            dns_target="203.0.113.10",
            local_dns_port=853,
            timeout=5,
            max_retries=3,
            apply_cert=False,
            apply_dns=False,
            cloudflare_credentials=Path("/tmp/cloudflare.ini"),
            certbot_domains_file=Path("/tmp/certbot-domains"),
            cert_renewer=Path("/tmp/cert-renewer"),
            state_path=tmp_path / "state.json",
            cooldown_seconds=3600,
            max_attempts_per_window=3,
            attempt_window_seconds=86400,
            resend_seconds=21600,
            smtp_config=None,
            alert_to=None,
            nginx_conf=conf,
        )
    assert "nginx_conf" not in mock_run_all.call_args.kwargs
    assert mock_coverage.call_args.args == (CATALOG, conf)
    assert results == [HealStepResult("svc", "cert", "would-heal", "expires soon")]


def test_coverage_permission_error_does_not_drop_cert_healing(tmp_path: Path) -> None:
    conf = tmp_path / "secret.conf"
    with (
        patch("app.catalog_heal.run_all", return_value=[CERT_FAIL]),
        patch("app.catalog_coverage.check_coverage", side_effect=PermissionError("Permission denied")),
        patch(
            "app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")
        ) as mock_cert,
    ):
        results = heal_catalog(
            CATALOG,
            certs_live_dir=Path("/tmp/certs"),
            alert_days=10,
            cf_headers={"X-Auth-Email": "x"},
            dns_target="203.0.113.10",
            local_dns_port=853,
            timeout=5,
            max_retries=3,
            apply_cert=True,
            apply_dns=False,
            cloudflare_credentials=Path("/tmp/cloudflare.ini"),
            certbot_domains_file=Path("/tmp/certbot-domains"),
            cert_renewer=Path("/tmp/cert-renewer"),
            state_path=tmp_path / "state.json",
            cooldown_seconds=3600,
            max_attempts_per_window=3,
            attempt_window_seconds=86400,
            resend_seconds=21600,
            smtp_config=None,
            alert_to=None,
            nginx_conf=conf,
        )
    mock_cert.assert_called_once()
    assert results == [
        HealStepResult("svc", "cert", "healed", "renewed"),
        HealStepResult(CONFIG_COVERAGE_SERVICE, "coverage", "alert-only", "Permission denied"),
    ]


def test_coverage_parse_error_does_not_drop_cert_healing(tmp_path: Path) -> None:
    conf = tmp_path / "broken.conf"
    with (
        patch("app.catalog_heal.run_all", return_value=[CERT_FAIL]),
        patch("app.catalog_coverage.check_coverage", side_effect=ValueError("cannot parse nginx.conf")),
        patch(
            "app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")
        ) as mock_cert,
    ):
        results = heal_catalog(
            CATALOG,
            certs_live_dir=Path("/tmp/certs"),
            alert_days=10,
            cf_headers={"X-Auth-Email": "x"},
            dns_target="203.0.113.10",
            local_dns_port=853,
            timeout=5,
            max_retries=3,
            apply_cert=True,
            apply_dns=False,
            cloudflare_credentials=Path("/tmp/cloudflare.ini"),
            certbot_domains_file=Path("/tmp/certbot-domains"),
            cert_renewer=Path("/tmp/cert-renewer"),
            state_path=tmp_path / "state.json",
            cooldown_seconds=3600,
            max_attempts_per_window=3,
            attempt_window_seconds=86400,
            resend_seconds=21600,
            smtp_config=None,
            alert_to=None,
            nginx_conf=conf,
        )
    mock_cert.assert_called_once()
    assert results == [
        HealStepResult("svc", "cert", "healed", "renewed"),
        HealStepResult(CONFIG_COVERAGE_SERVICE, "coverage", "alert-only", "cannot parse nginx.conf"),
    ]


def test_coverage_recovery_when_the_name_joins_the_catalog(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    missing = CheckResult("forgotten.example.com", "coverage", "fail", "not in the catalog")
    with patch("app.catalog_heal.send_email"):
        _heal([missing], apply_cert=True, apply_dns=False, state_path=state_path, smtp_config=SMTP_READY)
    with patch("app.catalog_heal.send_email") as mock_send:
        results = _heal(
            [CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    assert results[-1] == HealStepResult(
        "forgotten.example.com",
        "coverage",
        "ok",
        "forgotten.example.com is no longer served outside the catalog",
    )
    message = mock_send.call_args.args[1]
    assert "recovered" in message["Subject"]
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()


def test_parse_error_then_ok_recovers_once_without_a_second_nginx_row(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    conf = tmp_path / "nginx.conf"
    ok = CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")
    with (
        patch("app.catalog_heal.run_all", return_value=[]),
        patch("app.catalog_coverage.check_coverage", side_effect=ValueError("cannot parse nginx.conf")),
        patch("app.catalog_heal.send_email"),
    ):
        _heal_nginx(state_path, conf)
    with (
        patch("app.catalog_heal.run_all", return_value=[]),
        patch("app.catalog_coverage.check_coverage", return_value=[ok]),
        patch("app.catalog_heal.send_email") as mock_send,
    ):
        results = _heal_nginx(state_path, conf)
    assert results == [
        HealStepResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")
    ]
    assert "recovered" in mock_send.call_args.args[1]["Subject"]


def test_a_readable_config_that_still_omits_a_name_recovers_the_nginx_read(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    conf = tmp_path / "nginx.conf"
    missing = CheckResult("forgotten.example.com", "coverage", "fail", "not in the catalog")
    with (
        patch("app.catalog_heal.run_all", return_value=[]),
        patch("app.catalog_coverage.check_coverage", side_effect=ValueError("cannot parse nginx.conf")),
        patch("app.catalog_heal.send_email"),
    ):
        _heal_nginx(state_path, conf)
    with (
        patch("app.catalog_heal.run_all", return_value=[]),
        patch("app.catalog_coverage.check_coverage", return_value=[missing]),
        patch("app.catalog_heal.send_email") as mock_send,
    ):
        results = _heal_nginx(state_path, conf)
    assert results == [
        HealStepResult("forgotten.example.com", "coverage", "alert-only", "not in the catalog"),
        HealStepResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "the served nginx config can be read again"),
    ]
    assert "recovered" in mock_send.call_args.args[1]["Subject"]


def test_a_missing_hostname_nginx_does_not_block_another_names_recovery(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    both = [
        CheckResult("a.example.com", "coverage", "fail", "not in the catalog"),
        CheckResult("nginx", "coverage", "fail", "not in the catalog"),
    ]
    with patch("app.catalog_heal.send_email"):
        _heal(both, apply_cert=True, apply_dns=False, state_path=state_path, smtp_config=SMTP_READY)
    with patch("app.catalog_heal.send_email"):
        results = _heal(
            [CheckResult("nginx", "coverage", "fail", "not in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    assert (
        HealStepResult(
            "a.example.com",
            "coverage",
            "ok",
            "a.example.com is no longer served outside the catalog",
        )
        in results
    )
    assert any(result.service == "nginx" and result.action == "alert-only" for result in results)


def test_a_coverage_skip_does_not_clear_the_nginx_alert(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    unreadable = CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "fail", "cannot read nginx.conf")
    with patch("app.catalog_heal.send_email"):
        _heal([unreadable], apply_cert=True, apply_dns=False, state_path=state_path, smtp_config=SMTP_READY)
    with patch("app.catalog_heal.send_email") as mock_send:
        results = _heal(
            [CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "skip", "no served nginx config to compare")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()
    assert [result.action for result in results] == ["skip"]
    assert _load_state(state_path)[f"{CONFIG_COVERAGE_SERVICE}:coverage:alert"]["last_status"] == "bad"


def test_a_case_change_keeps_the_same_coverage_alert(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.send_email"):
        _heal(
            [CheckResult("APP.example.com", "coverage", "fail", "not in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    with patch("app.catalog_heal.send_email") as mock_send:
        results = _heal(
            [CheckResult("app.example.com", "coverage", "fail", "not in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()
    assert not any(result.action == "ok" for result in results)
    state = _load_state(state_path)
    assert [key for key in state if key.endswith(":coverage:alert")] == ["app.example.com:coverage:alert"]
    assert state["app.example.com:coverage:alert"]["last_status"] == "bad"


def test_an_old_mixed_case_coverage_key_folds_into_the_same_alert(tmp_path: Path) -> None:
    # A state file written before alerts were stored casefolded. The name is still missing.
    state_path = tmp_path / "state.json"
    noticed = time.time()
    _save_state(
        state_path,
        {"APP.example.com:coverage:alert": {"last_status": "bad", "last_alert_epoch": noticed}},
    )
    with patch("app.catalog_heal.send_email") as mock_send:
        results = _heal(
            [CheckResult("app.example.com", "coverage", "fail", "not in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()
    assert not any(result.action == "ok" for result in results)
    state = _load_state(state_path)
    assert [key for key in state if key.endswith(":coverage:alert")] == ["app.example.com:coverage:alert"]
    assert state["app.example.com:coverage:alert"]["last_status"] == "bad"
    assert state["app.example.com:coverage:alert"]["last_alert_epoch"] == noticed


def test_a_bad_coverage_spelling_wins_and_the_later_notice_wins(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    noticed = time.time()
    _save_state(
        state_path,
        {
            "app.example.com:coverage:alert": {"last_status": "good", "last_alert_epoch": noticed + 10},
            "APP.example.com:coverage:alert": {"last_status": "bad", "last_alert_epoch": noticed},
        },
    )
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult("app.example.com", "coverage", "fail", "not in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()
    state = _load_state(state_path)
    assert state["app.example.com:coverage:alert"]["last_status"] == "bad"
    assert state["app.example.com:coverage:alert"]["last_alert_epoch"] == noticed

    # Both spellings are bad. The later notice is the old key, so keeping the new key's epoch would resend.
    _save_state(
        state_path,
        {
            "app.example.com:coverage:alert": {"last_status": "bad", "last_alert_epoch": 0},
            "APP.example.com:coverage:alert": {"last_status": "bad", "last_alert_epoch": noticed},
        },
    )
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult("app.example.com", "coverage", "fail", "not in the catalog")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()
    assert _load_state(state_path)["app.example.com:coverage:alert"]["last_alert_epoch"] == noticed


def test_coverage_skip_does_not_count_as_recovery(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    missing = CheckResult("forgotten.example.com", "coverage", "fail", "not in the catalog")
    with patch("app.catalog_heal.send_email"):
        _heal([missing], apply_cert=True, apply_dns=False, state_path=state_path, smtp_config=SMTP_READY)
    with patch("app.catalog_heal.send_email") as mock_send:
        results = _heal(
            [CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "skip", "no served nginx config to compare")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    assert [result.service for result in results] == [CONFIG_COVERAGE_SERVICE]
    mock_send.assert_not_called()


def test_runtime_without_apply_runtime_does_not_start(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("app.catalog_heal.socket.gethostname", lambda: "box.example")
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    state_path = tmp_path / "state.json"
    with (
        patch("app.catalog_heal.send_email") as mock_send,
        patch("app.catalog_runtime.subprocess.run") as run,
    ):
        dry_run = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            catalog=_runtime_service(),
            state_path=state_path,
        )
    mock_send.assert_not_called()
    run.assert_not_called()
    assert dry_run == [HealStepResult("svc", "runtime", "would-heal", "example.service is inactive")]
    assert not state_path.exists()

    with patch("app.catalog_runtime.subprocess.run") as run:
        cert_run = _heal(
            [check],
            apply_cert=True,
            apply_dns=False,
            catalog=_runtime_service(),
            state_path=state_path,
        )
    run.assert_not_called()
    assert cert_run == [HealStepResult("svc", "runtime", "alert-only", "example.service is inactive")]

    with patch("app.catalog_runtime.subprocess.run") as run:
        dns_run = _heal(
            [check],
            apply_cert=False,
            apply_dns=True,
            catalog=_runtime_service(),
            state_path=tmp_path / "dns.json",
        )
    run.assert_not_called()
    assert dns_run == [HealStepResult("svc", "runtime", "alert-only", "example.service is inactive")]


def test_runtime_dry_run_of_a_bad_declaration_is_alert_only(tmp_path: Path) -> None:
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    cases = [
        (_runtime_service(scope=None), "example.service has no scope"),
        (
            {"services": [{"name": "svc", "managed_by": {"scope": "system", "unit": "example.service"}}]},
            "declaration does not name a host",
        ),
        ({"services": [{"name": "svc", "managed_by": "nope"}]}, "managed_by must be an object"),
    ]
    for index, (catalog, detail) in enumerate(cases):
        state_path = tmp_path / f"state-{index}.json"
        with (
            patch("app.catalog_heal.send_email") as mock_send,
            patch("app.catalog_runtime.subprocess.run") as run,
        ):
            results = _heal(
                [check],
                apply_cert=False,
                apply_dns=False,
                catalog=catalog,
                state_path=state_path,
            )
        mock_send.assert_not_called()
        run.assert_not_called()
        assert results == [HealStepResult("svc", "runtime", "alert-only", detail)]
        assert not state_path.exists()


def test_apply_runtime_does_not_renew_a_cert_or_write_dns(tmp_path: Path) -> None:
    runtime = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands)),
        patch("app.catalog_heal.ensure_cert") as mock_cert,
        patch("app.catalog_heal.sync_dns_record") as mock_dns,
    ):
        results = _heal(
            [CERT_FAIL, DNS_FAIL, runtime],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=tmp_path / "state.json",
        )
    mock_cert.assert_not_called()
    mock_dns.assert_not_called()
    assert results == [
        HealStepResult("svc", "cert", "alert-only", "expires soon"),
        HealStepResult("svc", "dns", "alert-only", "missing record"),
        HealStepResult("svc", "runtime", "healed", "started example.service"),
    ]
    assert [command for command in commands if "start" in command] == [
        ["systemctl", "start", "--no-ask-password", "--no-pager", "--", "example.service"]
    ]


def test_apply_runtime_starts_a_down_unit_then_the_cooldown_blocks(tmp_path: Path) -> None:
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    state_path = tmp_path / "state.json"
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands)),
        patch("app.catalog_heal.send_email") as mock_send,
    ):
        first = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
        second = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    starts = [command for command in commands if "start" in command]
    assert starts == [["systemctl", "start", "--no-ask-password", "--no-pager", "--", "example.service"]]
    assert "restart" not in starts[0]
    assert first == [HealStepResult("svc", "runtime", "healed", "started example.service")]
    assert second[0].action == "cooldown"
    assert "cooldown" in second[0].detail
    assert _load_state(state_path)["svc:runtime"]["attempts"] == 1
    mock_send.assert_called_once()


def test_apply_runtime_attempt_cap_blocks_a_second_start(tmp_path: Path) -> None:
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    state_path = tmp_path / "state.json"
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands)),
    ):
        _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            cooldown_seconds=0,
            max_attempts_per_window=1,
        )
        second = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            cooldown_seconds=0,
            max_attempts_per_window=1,
        )
    assert len([command for command in commands if "start" in command]) == 1
    assert second[0].action == "cooldown"
    assert "attempt cap" in second[0].detail


def test_failed_runtime_start_counts_as_an_attempt(tmp_path: Path) -> None:
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    state_path = tmp_path / "state.json"
    commands: list[list[str]] = []
    script = _systemctl_script(commands, start_code=1, start_stderr="Access denied\n")
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=script),
        patch("app.catalog_heal.send_email") as mock_send,
    ):
        first = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
        second = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    assert first == [
        HealStepResult("svc", "runtime", "failed", "example.service: systemctl start failed: Access denied")
    ]
    assert second[0].action == "cooldown"
    assert len([command for command in commands if "start" in command]) == 1
    assert _load_state(state_path)["svc:runtime"]["attempts"] == 1
    mock_send.assert_called()


def test_runtime_partial_start_counts_as_one_attempt(tmp_path: Path) -> None:
    catalog = {
        "services": [
            {
                "name": "svc",
                "managed_by": {
                    "host": "box.example",
                    "units": [
                        {"scope": "system", "unit": "a.service"},
                        {"scope": "system", "unit": "b.service"},
                    ],
                },
            }
        ]
    }

    started: set[str] = set()

    def run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if "start" in command:
            if command[-1] == "b.service":
                return subprocess.CompletedProcess(command, 1, "", "Access denied\n")
            started.add(command[-1])
            return subprocess.CompletedProcess(command, 0, "", "")
        shown = "active" if command[-1] in started else "inactive"
        return subprocess.CompletedProcess(command, 0, f"ActiveState={shown}\nLoadState=loaded\n", "")

    state_path = tmp_path / "state.json"
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=run),
    ):
        results = _heal(
            [CheckResult("svc", "runtime", "fail", "b.service is inactive")],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=catalog,
            state_path=state_path,
        )
    assert results == [
        HealStepResult(
            "svc",
            "runtime",
            "failed",
            "started a.service; b.service: systemctl start failed: Access denied",
        )
    ]
    assert _load_state(state_path)["svc:runtime"]["attempts"] == 1


def test_two_entries_start_a_shared_unit_once(tmp_path: Path) -> None:
    catalog = {
        "services": [
            {
                "name": "one",
                "kind": "proxy",
                "server_name": "one.example.com",
                "managed_by": {"host": "box.example", "scope": "system", "unit": "shared.service"},
            },
            {
                "name": "two",
                "kind": "proxy",
                "server_name": "two.example.com",
                "managed_by": {"host": "box.example", "scope": "system", "unit": "shared.service"},
            },
            {
                "name": "three",
                "kind": "proxy",
                "server_name": "three.example.com",
                "managed_by": {"host": "box.example", "scope": "system", "unit": "other.service"},
            },
        ]
    }
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch(
            "app.catalog_runtime.subprocess.run",
            side_effect=_systemctl_script(commands, start_code=1, start_stderr="Access denied\n"),
        ),
    ):
        results = _heal(
            [
                CheckResult("one", "runtime", "fail", "shared.service is inactive"),
                CheckResult("two", "runtime", "fail", "shared.service is inactive"),
                CheckResult("three", "runtime", "fail", "other.service is inactive"),
            ],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=catalog,
            state_path=tmp_path / "state.json",
        )
    starts = [command for command in commands if "start" in command]
    assert [command[-1] for command in starts] == ["shared.service", "other.service"]
    assert results[0].action == "failed"
    assert results[1] == HealStepResult("two", "runtime", "failed", results[0].detail)
    assert results[2].detail == "other.service: systemctl start failed: Access denied"


def test_a_cert_file_error_keeps_an_earlier_runtime_attempt(tmp_path: Path) -> None:
    blocked = tmp_path / "blocked"
    blocked.write_text("not a directory")
    state_path = tmp_path / "state.json"
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands)),
    ):
        results = _heal(
            [
                CheckResult("svc", "runtime", "fail", "example.service is inactive"),
                CheckResult("svc", "cert", "fail", "expires soon"),
            ],
            apply_cert=True,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            certbot_domains_file=blocked / "certbot-domains",
        )
    assert results[0].action == "healed"
    assert results[1].action == "failed"
    assert "could not update" in results[1].detail
    assert len([command for command in commands if "start" in command]) == 1
    assert _load_state(state_path)["svc:runtime"]["attempts"] == 1


def test_a_later_step_that_raises_keeps_the_runtime_attempt(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    raised = False
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script([])),
        patch("app.catalog_heal.ensure_cert", side_effect=OSError("domains file")),
    ):
        try:
            _heal(
                [
                    CheckResult("svc", "runtime", "fail", "example.service is inactive"),
                    CheckResult("svc", "cert", "fail", "expires soon"),
                ],
                apply_cert=True,
                apply_dns=False,
                apply_runtime=True,
                catalog=_runtime_service(),
                state_path=state_path,
            )
        except OSError as error:
            raised = True
            assert str(error) == "domains file"
    assert raised
    assert _load_state(state_path)["svc:runtime"]["attempts"] == 1


def test_runtime_start_timeout_says_timed_out(tmp_path: Path) -> None:
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands, start_timeout=True)),
    ):
        results = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=tmp_path / "state.json",
        )
    assert results[0].action == "failed"
    assert "timed out" in results[0].detail
    assert len([command for command in commands if "start" in command]) == 1


def test_runtime_already_active_does_not_call_start(tmp_path: Path) -> None:
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    state_path = tmp_path / "state.json"
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands, active="active")),
    ):
        results = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
        )
    assert results == [HealStepResult("svc", "runtime", "ok", "already active")]
    assert [command for command in commands if "start" in command] == []
    assert "svc:runtime" not in _load_state(state_path)

    later: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(later)),
    ):
        started = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
        )
    assert started == [HealStepResult("svc", "runtime", "healed", "started example.service")]
    assert _load_state(state_path)["svc:runtime"]["attempts"] == 1


def test_runtime_attempt_is_timed_after_an_earlier_cert(tmp_path: Path, monkeypatch) -> None:
    clock = {"t": 1_000.0}
    monkeypatch.setattr("app.catalog_heal.time.time", lambda: clock["t"])
    state_path = tmp_path / "state.json"
    runtime = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    starts: list[tuple[object, ...]] = []

    def slow_cert(*_args: object, **_kwargs: object) -> RegisterStepResult:
        clock["t"] = 1_120.0
        return RegisterStepResult("cert", "applied", "renewed")

    def start(*args: object, **_kwargs: object) -> tuple[str, str]:
        clock["t"] = 1_121.0
        starts.append(args)
        return "healed", "started example.service"

    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_heal.ensure_cert", side_effect=slow_cert),
        patch("app.catalog_heal.start_down_units", side_effect=start),
    ):
        first = _heal(
            [CERT_FAIL, runtime],
            apply_cert=True,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            cooldown_seconds=60,
        )
        second = _heal(
            [CERT_FAIL, runtime],
            apply_cert=True,
            apply_dns=False,
            apply_runtime=True,
            catalog=_runtime_service(),
            state_path=state_path,
            cooldown_seconds=60,
        )
    assert first[1] == HealStepResult("svc", "runtime", "healed", "started example.service")
    assert _load_state(state_path)["svc:runtime"]["last_attempt_epoch"] == 1_121.0
    assert second[1].action == "cooldown"
    assert len(starts) == 1


def test_runtime_declaration_problems_do_not_start_or_count_an_attempt(tmp_path: Path) -> None:
    check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
    cases = [
        (_runtime_service(scope=None), "example.service has no scope"),
        (_runtime_service(host="other.example"), "units run on other.example, not this machine"),
        ({"services": [{"name": "svc"}]}, "no unit declared"),
        ({"services": [{"name": "svc", "managed_by": "nope"}]}, "managed_by must be an object"),
    ]
    for index, (catalog, detail) in enumerate(cases):
        commands: list[list[str]] = []
        state_path = tmp_path / f"state-{index}.json"
        with (
            patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
            patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands)),
        ):
            results = _heal(
                [check],
                apply_cert=False,
                apply_dns=False,
                apply_runtime=True,
                catalog=catalog,
                state_path=state_path,
            )
        assert commands == []
        assert results == [HealStepResult("svc", "runtime", "alert-only", detail)]
        assert "svc:runtime" not in _load_state(state_path)


def test_runtime_stream_on_this_host_is_started(tmp_path: Path) -> None:
    catalog = {
        "services": [],
        "streams": [
            {
                "name": "mqtt",
                "managed_by": {"host": "box.example", "scope": "user", "unit": "mqtt.service"},
            }
        ],
    }
    check = CheckResult("stream:mqtt", "runtime", "fail", "mqtt.service is inactive")
    commands: list[list[str]] = []
    with (
        patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script(commands)),
    ):
        results = _heal(
            [check],
            apply_cert=False,
            apply_dns=False,
            apply_runtime=True,
            catalog=catalog,
            state_path=tmp_path / "state.json",
        )
    assert results == [HealStepResult("stream:mqtt", "runtime", "healed", "started mqtt.service")]
    assert [command for command in commands if "start" in command] == [
        ["systemctl", "--user", "start", "--no-ask-password", "--no-pager", "--", "mqtt.service"]
    ]


def test_runtime_ok_after_a_failure_sends_recovery(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult("svc", "runtime", "fail", "example.service is inactive")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_called_once()
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult("svc", "runtime", "ok", "example.service is active")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_called_once()
    assert _load_state(state_path)["svc:runtime:alert"]["last_status"] == "good"


def test_runtime_skip_does_not_clear_a_failure_alert(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.send_email"):
        _heal(
            [CheckResult("svc", "runtime", "fail", "example.service is inactive")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult("svc", "runtime", "skip", "units run on other.example, not this machine")],
            apply_cert=True,
            apply_dns=False,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()
    assert _load_state(state_path)["svc:runtime:alert"]["last_status"] == "bad"


def test_upstream_failure_is_alert_only_never_heals(tmp_path: Path) -> None:
    results = _heal([UPSTREAM_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "upstream", "alert-only", "unreachable")]


def test_stream_failures_are_alert_only_though_no_service_matches_them(tmp_path: Path) -> None:
    # run_all names a stream's checks "stream:<name>" (#289), which is not an entry in catalog["services"].
    checks = [
        CheckResult("stream:mqtt", "local_dns", "fail", "no local record"),
        CheckResult("stream:mqtt", "upstream", "fail", "TCP connect failed"),
    ]
    results = _heal(checks, apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [
        HealStepResult("stream:mqtt", "local_dns", "alert-only", "no local record"),
        HealStepResult("stream:mqtt", "upstream", "alert-only", "TCP connect failed"),
    ]


# --- dry run -------------------------------------------------------------


def test_dry_run_reports_would_heal_without_acting(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.ensure_cert") as mock_cert, patch("app.catalog_heal.sync_dns_record") as mock_dns:
        results = _heal([CERT_FAIL, DNS_FAIL], apply_cert=False, apply_dns=False, state_path=state_path)
    mock_cert.assert_not_called()
    mock_dns.assert_not_called()
    assert [r.action for r in results] == ["would-heal", "would-heal"]
    assert not state_path.exists()


def test_dry_run_never_sends_alerts(tmp_path: Path) -> None:
    with patch("app.catalog_heal._send_alert") as mock_alert:
        _heal([LOCAL_DNS_FAIL], apply_cert=False, apply_dns=False, state_path=tmp_path / "state.json")
    mock_alert.assert_not_called()


# --- cert heal -------------------------------------------------------------


def test_cert_heal_applied_reports_healed(tmp_path: Path) -> None:
    with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")):
        results = _heal([CERT_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "cert", "healed", "renewed")]


def test_cert_heal_failure_reported(tmp_path: Path) -> None:
    with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "failed", "certbot error")):
        results = _heal([CERT_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "cert", "failed", "certbot error")]


def test_cert_heal_skip_reported(tmp_path: Path) -> None:
    with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "skip", "no server_name")):
        results = _heal([CERT_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "cert", "skip", "no server_name")]


# --- external DNS heal -------------------------------------------------------


def test_dns_heal_created_reports_healed(tmp_path: Path) -> None:
    with patch("app.catalog_heal.sync_dns_record", return_value=SyncResult("svc", "created", "A record created")):
        results = _heal([DNS_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "dns", "healed", "A record created")]


def test_dns_heal_failed_reported(tmp_path: Path) -> None:
    with patch("app.catalog_heal.sync_dns_record", return_value=SyncResult("svc", "failed", "zone not found")):
        results = _heal([DNS_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json")
    assert results == [HealStepResult("svc", "dns", "failed", "zone not found")]


def test_dns_heal_without_target_fails_without_calling_sync(tmp_path: Path) -> None:
    with patch("app.catalog_heal.sync_dns_record") as mock_dns:
        results = _heal(
            [DNS_FAIL], apply_cert=True, apply_dns=True, dns_target=None, state_path=tmp_path / "state.json"
        )
    mock_dns.assert_not_called()
    assert results[0].action == "failed"
    assert "dns_target" in results[0].detail


# --- per-dimension apply split (the timer passes apply_cert alone) ----------


def test_apply_cert_without_apply_dns_heals_cert_but_alerts_dns(tmp_path: Path) -> None:
    # This is the systemd timer's exact invocation shape: cert renewal
    # is safe to run unattended, external-DNS repair is not, so the timer
    # never sets apply_dns. A real DNS write here would be the bug this
    # test exists to catch.
    with (
        patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")),
        patch("app.catalog_heal.sync_dns_record") as mock_dns,
    ):
        results = _heal([CERT_FAIL, DNS_FAIL], apply_cert=True, apply_dns=False, state_path=tmp_path / "state.json")
    mock_dns.assert_not_called()
    assert results == [
        HealStepResult("svc", "cert", "healed", "renewed"),
        HealStepResult("svc", "dns", "alert-only", "missing record"),
    ]


def test_apply_dns_without_apply_cert_heals_dns_but_alerts_cert(tmp_path: Path) -> None:
    with (
        patch("app.catalog_heal.ensure_cert") as mock_cert,
        patch("app.catalog_heal.sync_dns_record", return_value=SyncResult("svc", "created", "A record created")),
    ):
        results = _heal([CERT_FAIL, DNS_FAIL], apply_cert=False, apply_dns=True, state_path=tmp_path / "state.json")
    mock_cert.assert_not_called()
    assert results == [
        HealStepResult("svc", "cert", "alert-only", "expires soon"),
        HealStepResult("svc", "dns", "healed", "A record created"),
    ]


def test_apply_cert_alone_is_a_real_run_and_sends_alerts(tmp_path: Path) -> None:
    # apply_cert alone still counts as a real run (not a dry preview): the
    # DNS alert-only result above must actually reach the operator, not
    # silently no-op the way a dry run would.
    with patch("app.catalog_heal.send_email") as mock_send:
        with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")):
            _heal(
                [CERT_FAIL, DNS_FAIL],
                apply_cert=True,
                apply_dns=False,
                state_path=tmp_path / "state.json",
                smtp_config=SMTP_READY,
            )
    mock_send.assert_called_once()


# --- flap protection ---------------------------------------------------------


def test_cooldown_blocks_repeat_heal_within_window(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")) as mc:
        first = _heal([CERT_FAIL], apply_cert=True, apply_dns=True, state_path=state_path, cooldown_seconds=3600)
        second = _heal([CERT_FAIL], apply_cert=True, apply_dns=True, state_path=state_path, cooldown_seconds=3600)
    assert first[0].action == "healed"
    assert second[0].action == "cooldown"
    assert mc.call_count == 1


def test_attempt_cap_blocks_further_heals_in_window(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")) as mc:
        first = _heal(
            [CERT_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            cooldown_seconds=0,
            max_attempts_per_window=1,
        )
        second = _heal(
            [CERT_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            cooldown_seconds=0,
            max_attempts_per_window=1,
        )
    assert first[0].action == "healed"
    assert second[0].action == "cooldown"
    assert "attempt cap" in second[0].detail
    assert mc.call_count == 1


def test_attempt_window_reset_allows_heal_again(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(
        json.dumps({"svc:cert": {"window_start_epoch": 0.0, "attempts": 5, "last_attempt_epoch": 0.0}})
    )
    with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")) as mc:
        results = _heal(
            [CERT_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            cooldown_seconds=10,
            max_attempts_per_window=1,
            attempt_window_seconds=1,
        )
    assert results[0].action == "healed"
    mc.assert_called_once()


# --- alerting -----------------------------------------------------------


def test_alert_sent_on_new_failure(tmp_path: Path) -> None:
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [LOCAL_DNS_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=tmp_path / "state.json",
            smtp_config=SMTP_READY,
        )
    mock_send.assert_called_once()


def test_alert_sent_on_cooldown_block(tmp_path: Path) -> None:
    # _ALERT_WORTHY_ACTIONS includes "cooldown" alongside "alert-only" and
    # "failed" -- exercise it explicitly (both prior heal-flow tests run
    # with smtp_config=None) so dropping "cooldown" from that set can't
    # keep the whole suite green while silencing a real flap alert.
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.ensure_cert", return_value=RegisterStepResult("cert", "applied", "renewed")):
        with patch("app.catalog_heal.send_email") as mock_send:
            _heal(
                [CERT_FAIL],
                apply_cert=True,
                apply_dns=True,
                state_path=state_path,
                smtp_config=SMTP_READY,
                cooldown_seconds=3600,
            )
        mock_send.assert_not_called()  # first attempt heals cleanly, nothing to alert on yet
        with patch("app.catalog_heal.send_email") as mock_send:
            _heal(
                [CERT_FAIL],
                apply_cert=True,
                apply_dns=True,
                state_path=state_path,
                smtp_config=SMTP_READY,
                cooldown_seconds=3600,
            )
    mock_send.assert_called_once()
    state = _load_state(state_path)
    assert state["svc:cert:alert"]["last_status"] == "bad"


def test_alert_not_resent_before_resend_window(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [LOCAL_DNS_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            smtp_config=SMTP_READY,
            resend_seconds=3600,
        )
        _heal(
            [LOCAL_DNS_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            smtp_config=SMTP_READY,
            resend_seconds=3600,
        )
    assert mock_send.call_count == 1


def test_alert_resent_after_resend_window_elapses(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [LOCAL_DNS_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            smtp_config=SMTP_READY,
            resend_seconds=3600,
        )
    state = _load_state(state_path)
    state["svc:local_dns:alert"]["last_alert_epoch"] = 0.0  # pretend the last alert was long ago
    _save_state(state_path, state)
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [LOCAL_DNS_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            smtp_config=SMTP_READY,
            resend_seconds=3600,
        )
    assert mock_send.call_count == 1


def test_recovery_alert_sent_once_when_fixed(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal([LOCAL_DNS_FAIL], apply_cert=True, apply_dns=True, state_path=state_path, smtp_config=SMTP_READY)
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult("svc", "local_dns", "ok", "fixed")],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
        mock_send.assert_called_once()
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CheckResult("svc", "local_dns", "ok", "fixed")],
            apply_cert=True,
            apply_dns=True,
            state_path=state_path,
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()


def test_no_alert_when_always_healthy(tmp_path: Path) -> None:
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [CERT_OK, DNS_OK],
            apply_cert=True,
            apply_dns=True,
            state_path=tmp_path / "state.json",
            smtp_config=SMTP_READY,
        )
    mock_send.assert_not_called()


def test_alert_without_recipient_logs_to_stderr_not_email(tmp_path: Path, capsys) -> None:
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal(
            [LOCAL_DNS_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=tmp_path / "state.json",
            smtp_config=SMTP_READY,
            alert_to=None,
        )
    mock_send.assert_not_called()
    assert "no CATALOG_HEAL_ALERT_TO" in capsys.readouterr().err


def test_alert_without_smtp_configured_logs_to_stderr(tmp_path: Path, capsys) -> None:
    with patch("app.catalog_heal.send_email") as mock_send:
        _heal([LOCAL_DNS_FAIL], apply_cert=True, apply_dns=True, state_path=tmp_path / "state.json", smtp_config=None)
    mock_send.assert_not_called()
    assert "SMTP not configured" in capsys.readouterr().err


def test_alert_send_exception_does_not_propagate(tmp_path: Path, capsys) -> None:
    with patch("app.catalog_heal.send_email", side_effect=OSError("connection refused")):
        results = _heal(
            [LOCAL_DNS_FAIL],
            apply_cert=True,
            apply_dns=True,
            state_path=tmp_path / "state.json",
            smtp_config=SMTP_READY,
        )
    assert results == [HealStepResult("svc", "local_dns", "alert-only", "no local record")]
    assert "ALERT SEND FAILED" in capsys.readouterr().err


def test_alert_with_a_from_address_that_has_no_mailbox_does_not_raise(capsys) -> None:
    config = SmtpConfig(from_address="warden", host="smtp.example.com", mail_domain="example.com", port=587)
    _send_alert(
        subject="s",
        body="b",
        smtp_config=config,
        alert_to="ops@example.com",
        trigger="needs attention",
    )
    assert "ALERT SEND FAILED" in capsys.readouterr().err


# --- state file I/O -----------------------------------------------------


def test_load_state_missing_file_is_empty(tmp_path: Path) -> None:
    assert _load_state(tmp_path / "missing.json") == {}


def test_load_state_corrupt_file_is_empty(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("{not json")
    assert _load_state(path) == {}


def test_save_state_finishes_a_short_write(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "state.json"
    original = os.write

    def one_byte(fd: int, data: bytes) -> int:
        return original(fd, bytes(data[:1]))

    monkeypatch.setattr(os, "write", one_byte)
    _save_state(path, {"svc:runtime": {"attempts": 1}})
    assert json.loads(path.read_text()) == {"svc:runtime": {"attempts": 1}}


def test_heal_dns_does_not_write_a_name_dynamic_dns_owns() -> None:
    refusal = "app.example.com is kept current by dynamic DNS; this command will not write it"
    with (
        patch("app.catalog_heal.refused_owned_name", return_value=refusal),
        patch("app.catalog_heal.sync_dns_record") as sync,
    ):
        result = _heal_dns(
            DNS_FAIL, {"server_name": "app.example.com"}, "203.0.113.10", {"Authorization": "Bearer t"}, 1.0, 1, False
        )
    sync.assert_not_called()
    assert result.action == "alert-only" and result.detail == refusal


def test_a_refused_dns_heal_does_not_spend_the_attempt_budget(tmp_path: Path) -> None:
    refusal = "app.example.com is kept current by dynamic DNS; this command will not write it"
    state = tmp_path / "state.json"
    with (
        patch("app.catalog_heal.refused_owned_name", return_value=refusal),
        patch("app.catalog_heal.sync_dns_record") as sync,
    ):
        first = _heal([DNS_FAIL], apply_cert=False, apply_dns=True, state_path=state)
        second = _heal([DNS_FAIL], apply_cert=False, apply_dns=True, state_path=state)
    sync.assert_not_called()
    assert first == [HealStepResult("svc", "dns", "alert-only", refusal)]
    assert second == first
    assert json.loads(state.read_text()).get("svc:dns", {}).get("attempts", 0) == 0


def test_a_second_real_run_waits_for_the_state_lock(tmp_path: Path) -> None:
    # flock is per process, so the holder has to be one. A thread in this process would not block.
    import multiprocessing

    state_path = tmp_path / "state.json"
    lock_path = state_path.with_name(f"{state_path.name}.lock")
    ready = tmp_path / "ready"
    release = tmp_path / "release"
    holder = multiprocessing.Process(target=_hold_state_lock, args=(str(lock_path), str(ready), str(release)))
    holder.start()
    try:
        deadline = time.monotonic() + 5
        while not ready.exists():
            assert time.monotonic() < deadline
            time.sleep(0.02)

        def let_go() -> None:
            time.sleep(0.4)
            release.write_text("go")

        threading.Thread(target=let_go, daemon=True).start()
        check = CheckResult("svc", "runtime", "fail", "example.service is inactive")
        started = time.monotonic()
        with (
            patch("app.catalog_heal.socket.gethostname", return_value="box.example"),
            patch("app.catalog_runtime.subprocess.run", side_effect=_systemctl_script([])),
        ):
            _heal(
                [check],
                apply_cert=False,
                apply_dns=False,
                apply_runtime=True,
                catalog=_runtime_service(),
                state_path=state_path,
            )
        assert time.monotonic() - started >= 0.3
        holder.join(timeout=5)
        assert holder.exitcode == 0
        assert _load_state(state_path)["svc:runtime"]["attempts"] == 1
    finally:
        if holder.is_alive():
            release.write_text("go")
            holder.join(timeout=2)
            if holder.is_alive():
                holder.terminate()
                holder.join(timeout=2)


def test_heal_dns_fails_when_the_dynamic_dns_config_cannot_be_read() -> None:
    with (
        patch("app.catalog_heal.refused_owned_name", side_effect=DynamicDnsStorageError("config.toml cannot be read")),
        patch("app.catalog_heal.sync_dns_record") as sync,
    ):
        result = _heal_dns(
            DNS_FAIL, {"server_name": "app.example.com"}, "203.0.113.10", {"Authorization": "Bearer t"}, 1.0, 1, False
        )
    sync.assert_not_called()
    assert result.action == "failed" and "cannot be read" in result.detail


def test_an_unreadable_dynamic_dns_config_does_not_spend_the_attempt_budget(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    with (
        patch(
            "app.catalog_heal.refused_owned_name",
            side_effect=DynamicDnsStorageError("config.toml cannot be read"),
        ),
        patch("app.catalog_heal.sync_dns_record") as sync,
    ):
        first = _heal([DNS_FAIL], apply_cert=False, apply_dns=True, state_path=state)
        second = _heal([DNS_FAIL], apply_cert=False, apply_dns=True, state_path=state)
    sync.assert_not_called()
    assert first == [HealStepResult("svc", "dns", "alert-only", "config.toml cannot be read")]
    assert second == first
    assert json.loads(state.read_text()).get("svc:dns", {}).get("attempts", 0) == 0


def test_save_and_load_state_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "state.json"
    state = {"svc:cert": {"attempts": 1}}
    _save_state(path, state)
    assert _load_state(path) == state
    assert oct(path.stat().st_mode)[-3:] == "600"


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__]))
