"""Offline tests for the ads RPZ fetcher (thehcma/home#143)."""

from __future__ import annotations

import email.message
import email.policy
import json
import subprocess
import urllib.error
from dataclasses import replace
from pathlib import Path

import pytest

from app.rpz_ads_fetch import (
    FetchConfig,
    FetchResult,
    _outage_mail_body,
    _reject_incomplete_body,
    _send_mail,
    build_arg_parser,
    config_from_env,
    run_fetch,
    validate_ads_rpz,
)

GOOD_ZONE = b"""\
; HaGeZi's Multi NORMAL
$TTL 300
@ SOA localhost. root.localhost. 1 43200 3600 86400 300
@ NS localhost.
tracker.example.test CNAME .
ads.example.test CNAME .
"""


def _config(
    tmp_path: Path,
    *,
    url: str = "https://example.test/rpz/multi.txt",
    timeout_sec: float = 5.0,
    connect_timeout_sec: float = 2.0,
    retries: int = 1,
    min_ratio: float = 0.5,
    reload_cmd: tuple[str, ...] = (),
    mail_cmd: tuple[str, ...] = ("sendmail", "-t"),
    alert_to: str = "root@example.test",
) -> FetchConfig:
    path = tmp_path / "rpz" / "ads.rpz"
    path.parent.mkdir(parents=True, exist_ok=True)
    return FetchConfig(
        url=url,
        path=path,
        timeout_sec=timeout_sec,
        connect_timeout_sec=connect_timeout_sec,
        retries=retries,
        min_ratio=min_ratio,
        reload_cmd=reload_cmd,
        mail_cmd=mail_cmd,
        alert_to=alert_to,
        state_file=tmp_path / "state.json",
    )


def test_validate_accepts_a_minimal_hagezi_shaped_zone() -> None:
    assert validate_ads_rpz(GOOD_ZONE, previous_size=0, min_ratio=0.5) is None


def test_validate_accepts_blank_owner_ns_continuation() -> None:
    body = b"""\
$TTL 300
@ SOA localhost. root.localhost. 1 43200 3600 86400 300
  NS localhost.
tracker.example.test CNAME .
"""
    assert validate_ads_rpz(body, previous_size=0, min_ratio=0.5) is None


def test_validate_rejects_malformed_soa_ns_and_owner() -> None:
    assert "SOA" in (validate_ads_rpz(b"@ SOA broken\n@ NS localhost.\n", previous_size=0, min_ratio=0.5) or "")
    assert "NS" in (
        validate_ads_rpz(
            b"@ SOA localhost. root.localhost. 1 2 3 4 5\n@ NS broken..\n",
            previous_size=0,
            min_ratio=0.5,
        )
        or ""
    )
    assert "invalid owner" in (
        validate_ads_rpz(
            b"@ SOA localhost. root.localhost. 1 2 3 4 5\n@ NS localhost.\nfoo..example CNAME .\n",
            previous_size=0,
            min_ratio=0.5,
        )
        or ""
    )


def test_validate_rejects_empty_and_truncated_and_non_nxdomain() -> None:
    assert validate_ads_rpz(b"", previous_size=0, min_ratio=0.5) == "download is empty"
    assert "truncated" in (validate_ads_rpz(GOOD_ZONE.rstrip(b"\n"), previous_size=0, min_ratio=0.5) or "")
    bad = GOOD_ZONE + b"evil.example.test CNAME other.example.test.\n"
    assert "NXDOMAIN" in (validate_ads_rpz(bad, previous_size=0, min_ratio=0.5) or "")


def test_validate_rejects_a_far_smaller_download() -> None:
    problem = validate_ads_rpz(GOOD_ZONE, previous_size=len(GOOD_ZONE) * 10, min_ratio=0.5)
    assert problem is not None and "far smaller" in problem


def test_validate_rejects_duplicate_cname_owners() -> None:
    body = GOOD_ZONE + b"tracker.example.test CNAME .\n"
    assert "duplicate" in (validate_ads_rpz(body, previous_size=0, min_ratio=0.5) or "")


def test_reject_incomplete_body_when_content_length_disagrees() -> None:
    _reject_incomplete_body(b"abc", {"Content-Length": "3"})
    with pytest.raises(ValueError, match="incomplete download"):
        _reject_incomplete_body(b"ab", {"Content-Length": "3"})
    # No Content-Length → nothing to enforce.
    _reject_incomplete_body(b"ab", {})


def test_validate_rejects_soa_with_extra_rdata_fields() -> None:
    header = b"@ SOA localhost. root.localhost. 1 2 3 4 5 garbage\n@ NS localhost.\n"
    problem = validate_ads_rpz(header + b"tracker.example.test CNAME .\n", previous_size=0, min_ratio=0.5)
    assert problem is not None and "SOA" in problem and "exactly" in problem


def test_validate_rejects_malformed_directives_and_dotdot_cname() -> None:
    bad_ttl = b"$TTL not-a-number\n" + GOOD_ZONE
    assert "malformed $TTL" in (validate_ads_rpz(bad_ttl, previous_size=0, min_ratio=0.5) or "")
    unknown = b"$TTL_BROKEN 300\n" + GOOD_ZONE
    assert "unknown directive" in (validate_ads_rpz(unknown, previous_size=0, min_ratio=0.5) or "")
    bad_origin = b"$ORIGIN !!!\n" + GOOD_ZONE
    assert "malformed $ORIGIN" in (validate_ads_rpz(bad_origin, previous_size=0, min_ratio=0.5) or "")
    # rstrip(".") would turn ".." into "" and wrongly accept it as NXDOMAIN.
    header = b"@ SOA localhost. root.localhost. 1 2 3 4 5\n@ NS localhost.\n"
    assert "NXDOMAIN" in (
        validate_ads_rpz(header + b"evil.example.test CNAME ..\n", previous_size=0, min_ratio=0.5) or ""
    )


def test_run_fetch_installs_atomically_and_is_mode_0644(tmp_path: Path) -> None:
    config = _config(tmp_path)
    result = run_fetch(config, fetch=lambda url, timeout: GOOD_ZONE)
    assert result.ok and result.code == "UPDATED"
    assert config.path.read_bytes() == GOOD_ZONE
    assert config.path.stat().st_mode & 0o777 == 0o644
    state = json.loads(config.state_file.read_text(encoding="utf-8"))
    assert state["outage"] is False
    assert isinstance(state["last_ok_epoch"], float) and state["last_ok_epoch"] > 0


def test_run_fetch_fails_when_last_ok_epoch_cannot_be_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config(tmp_path)
    monkeypatch.setattr("app.rpz_ads_fetch._save_state", lambda path, data: False)
    mails: list[tuple[str, str]] = []
    result = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        mail=lambda subject, body: mails.append((subject, body)) or True,
    )
    assert not result.ok and result.code == "STATE_FAILED"
    assert config.path.read_bytes() == GOOD_ZONE
    assert len(mails) == 1 and "STATE_FAILED" in mails[0][1]
    marker = config.path.parent / f".{config.path.name}.outage-mailed"
    assert marker.is_file()
    # Once-per-outage must not depend on the unwritable state file.
    again = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        mail=lambda subject, body: mails.append((subject, body)) or True,
    )
    assert again.code == "STATE_FAILED"
    assert len(mails) == 1


def test_run_fetch_preserves_last_ok_epoch_across_outage(tmp_path: Path) -> None:
    config = _config(tmp_path)
    run_fetch(config, fetch=lambda url, timeout: GOOD_ZONE)
    first_ok = json.loads(config.state_file.read_text(encoding="utf-8"))["last_ok_epoch"]

    def boom(url: str, timeout: float) -> bytes:
        raise TimeoutError("slow")

    bad = run_fetch(config, fetch=boom, mail=lambda subject, body: True)
    assert not bad.ok
    state = json.loads(config.state_file.read_text(encoding="utf-8"))
    assert state["outage"] is True
    assert state["last_ok_epoch"] == first_ok


def test_run_fetch_keeps_the_last_good_file_on_a_bad_download(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.path.write_bytes(GOOD_ZONE)
    mails: list[tuple[str, str]] = []
    result = run_fetch(
        config,
        fetch=lambda url, timeout: b"not a zone",
        mail=lambda subject, body: mails.append((subject, body)) or True,
    )
    assert not result.ok and result.code == "VALIDATE_FAILED"
    assert config.path.read_bytes() == GOOD_ZONE
    assert len(mails) == 1


def test_outage_mail_uses_the_display_name_from_and_a_provenance_line(tmp_path: Path) -> None:
    captured = tmp_path / "mail.eml"
    stub = tmp_path / "sendmail"
    stub.write_text(
        f"#!/usr/bin/env python3\nimport sys\nopen({str(captured)!r}, 'wb').write(sys.stdin.buffer.read())\n"
    )
    stub.chmod(0o755)
    config = replace(_config(tmp_path), mail_cmd=(str(stub),))
    assert _send_mail(config, "home-warden: ads RPZ fetch failing", "TIMEOUT: slow\n") is True
    message = email.message_from_bytes(captured.read_bytes(), policy=email.policy.default)
    assert "Home Warden (" in str(message["From"])
    assert "<home-warden@" in str(message["From"])
    assert message["To"] == "root@example.test"
    text = message.get_content()
    assert "TIMEOUT: slow" in text
    assert "Sent by: Home Warden on " in text
    assert "RPZ fetch (outage)" in text


def test_run_fetch_mails_once_per_outage(tmp_path: Path) -> None:
    config = _config(tmp_path)
    mails: list[str] = []

    def boom(url: str, timeout: float) -> bytes:
        raise TimeoutError("slow")

    first = run_fetch(config, fetch=boom, mail=lambda subject, body: mails.append(subject) or True)
    second = run_fetch(config, fetch=boom, mail=lambda subject, body: mails.append(subject) or True)
    assert not first.ok and not second.ok
    assert len(mails) == 1
    assert json.loads(config.state_file.read_text())["outage"] is True


def test_run_fetch_retries_outage_mail_after_a_failed_send(tmp_path: Path) -> None:
    config = _config(tmp_path)
    mails: list[str] = []
    attempts = {"n": 0}

    def boom(url: str, timeout: float) -> bytes:
        raise TimeoutError("slow")

    def flaky_mail(subject: str, body: str) -> bool:
        attempts["n"] += 1
        mails.append(subject)
        return attempts["n"] >= 2

    first = run_fetch(config, fetch=boom, mail=flaky_mail)
    second = run_fetch(config, fetch=boom, mail=flaky_mail)
    third = run_fetch(config, fetch=boom, mail=flaky_mail)
    assert not first.ok and not second.ok and not third.ok
    assert len(mails) == 2
    state = json.loads(config.state_file.read_text())
    assert state["outage"] is True and state["mailed"] is True


def test_run_fetch_dry_run_does_not_write(tmp_path: Path) -> None:
    config = _config(tmp_path)
    result = run_fetch(config, dry_run=True, fetch=lambda url, timeout: GOOD_ZONE)
    assert result.ok and result.code == "DRY_RUN_OK"
    assert not config.path.exists()


def test_run_fetch_dry_run_does_not_touch_outage_state(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.state_file.write_text(json.dumps({"outage": True, "mailed": True}) + "\n")
    mails: list[str] = []
    ok = run_fetch(
        config,
        dry_run=True,
        fetch=lambda url, timeout: GOOD_ZONE,
        mail=lambda subject, body: mails.append(subject) or True,
    )
    assert ok.ok and ok.code == "DRY_RUN_OK"
    assert json.loads(config.state_file.read_text()) == {"outage": True, "mailed": True}
    assert mails == []

    bad = run_fetch(
        config,
        dry_run=True,
        fetch=lambda url, timeout: b"not a zone",
        mail=lambda subject, body: mails.append(subject) or True,
    )
    assert not bad.ok and bad.code == "VALIDATE_FAILED"
    assert json.loads(config.state_file.read_text()) == {"outage": True, "mailed": True}
    assert mails == []
    assert not config.path.exists()


def test_run_fetch_runs_reload_after_install(tmp_path: Path) -> None:
    seen: list[tuple[str, ...]] = []
    config = _config(tmp_path, reload_cmd=("rec_control", "reload-lua-config"))
    result = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        reload=lambda cmd: seen.append(cmd),
    )
    assert result.ok
    assert seen == [("rec_control", "reload-lua-config")]


def test_a_reload_that_times_out_once_is_retried_after_a_pause_and_the_run_succeeds(tmp_path: Path) -> None:
    calls: list[tuple[str, ...]] = []
    sleeps: list[float] = []
    mails: list[tuple[str, str]] = []

    def flaky_reload(cmd: tuple[str, ...]) -> None:
        calls.append(cmd)
        if len(calls) == 1:
            raise subprocess.TimeoutExpired(cmd, 60)

    config = replace(
        _config(tmp_path, reload_cmd=("rec_control", "reload-lua-config")), reload_retries=2, reload_retry_delay_sec=0.5
    )
    result = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        reload=flaky_reload,
        mail=lambda subject, body: mails.append((subject, body)) or True,
        sleep=sleeps.append,
    )
    assert result.ok and result.code == "UPDATED"
    assert len(calls) == 2
    assert sleeps == [0.5]
    assert mails == []


def test_a_reload_that_keeps_failing_stops_at_the_budget_and_mails_one_outage(tmp_path: Path) -> None:
    calls: list[tuple[str, ...]] = []
    sleeps: list[float] = []
    mails: list[tuple[str, str]] = []

    def dead_reload(cmd: tuple[str, ...]) -> None:
        calls.append(cmd)
        raise subprocess.CalledProcessError(1, cmd)

    config = replace(
        _config(tmp_path, reload_cmd=("rec_control", "reload-lua-config")), reload_retries=2, reload_retry_delay_sec=0.5
    )
    result = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        reload=dead_reload,
        mail=lambda subject, body: mails.append((subject, body)) or True,
        sleep=sleeps.append,
    )
    assert not result.ok and result.code == "RELOAD_FAILED"
    assert "after 3 attempt(s)" in result.detail
    assert len(calls) == 3
    assert sleeps == [0.5, 1.0]
    assert len(mails) == 1
    assert json.loads(config.state_file.read_text()) == {"outage": True, "mailed": True, "code": "RELOAD_FAILED"}
    # The new feed is already installed; a failed reload does not roll it back.
    assert config.path.read_bytes() == GOOD_ZONE


def test_with_no_reload_retries_a_failing_reload_is_tried_once_without_a_pause(tmp_path: Path) -> None:
    calls: list[tuple[str, ...]] = []
    sleeps: list[float] = []

    def dead_reload(cmd: tuple[str, ...]) -> None:
        calls.append(cmd)
        raise subprocess.CalledProcessError(1, cmd)

    config = replace(_config(tmp_path, reload_cmd=("rec_control", "reload-lua-config")), reload_retries=0)
    result = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        reload=dead_reload,
        mail=lambda subject, body: True,
        sleep=sleeps.append,
    )
    assert result.code == "RELOAD_FAILED" and "after 1 attempt(s)" in result.detail
    assert len(calls) == 1 and sleeps == []


def test_the_pause_between_reload_attempts_never_exceeds_the_cap(tmp_path: Path) -> None:
    sleeps: list[float] = []

    def dead_reload(cmd: tuple[str, ...]) -> None:
        raise subprocess.CalledProcessError(1, cmd)

    config = replace(
        _config(tmp_path, reload_cmd=("rec_control", "reload-lua-config")), reload_retries=4, reload_retry_delay_sec=30
    )
    result = run_fetch(
        config, fetch=lambda url, timeout: GOOD_ZONE, reload=dead_reload, mail=lambda s, b: True, sleep=sleeps.append
    )
    assert result.code == "RELOAD_FAILED" and "after 5 attempt(s)" in result.detail
    assert sleeps == [30.0, 60.0, 60.0, 60.0]


def test_a_reload_that_cannot_be_started_is_not_retried(tmp_path: Path) -> None:
    calls: list[tuple[str, ...]] = []
    sleeps: list[float] = []
    mails: list[tuple[str, str]] = []

    def missing_command(cmd: tuple[str, ...]) -> None:
        calls.append(cmd)
        raise FileNotFoundError("rec_control")

    config = replace(_config(tmp_path, reload_cmd=("rec_control", "reload-lua-config")), reload_retries=4)
    result = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        reload=missing_command,
        mail=lambda subject, body: mails.append((subject, body)) or True,
        sleep=sleeps.append,
    )
    assert result.code == "RELOAD_FAILED" and "after 1 attempt(s)" in result.detail
    assert len(calls) == 1 and sleeps == [] and len(mails) == 1


def test_the_next_fetch_reinstalls_and_reloads_after_a_failed_reload_and_clears_the_outage(tmp_path: Path) -> None:
    mails: list[tuple[str, str]] = []
    config = replace(
        _config(tmp_path, reload_cmd=("rec_control", "reload-lua-config")), reload_retries=0, reload_retry_delay_sec=0
    )

    def dead_reload(cmd: tuple[str, ...]) -> None:
        raise subprocess.CalledProcessError(1, cmd)

    failed = run_fetch(
        config,
        fetch=lambda url, timeout: GOOD_ZONE,
        reload=dead_reload,
        mail=lambda subject, body: mails.append((subject, body)) or True,
    )
    assert failed.code == "RELOAD_FAILED" and config.path.read_bytes() == GOOD_ZONE
    reloads: list[tuple[str, ...]] = []
    # The upstream feed returns the very same bytes the next day: the run still installs and reloads them.
    again = run_fetch(
        config, fetch=lambda url, timeout: GOOD_ZONE, reload=reloads.append, mail=lambda subject, body: True
    )
    assert again.ok and again.code == "UPDATED" and reloads == [("rec_control", "reload-lua-config")]
    assert json.loads(config.state_file.read_text())["outage"] is False


def test_the_reload_retry_settings_come_from_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RPZ_ADS_PATH", str(tmp_path / "ads.rpz"))
    default = config_from_env(build_arg_parser().parse_args([]))
    assert (default.reload_retries, default.reload_retry_delay_sec) == (2, 5.0)

    monkeypatch.setenv("RPZ_ADS_RELOAD_RETRIES", "4")
    monkeypatch.setenv("RPZ_ADS_RELOAD_RETRY_DELAY_SEC", "0")
    tuned = config_from_env(build_arg_parser().parse_args([]))
    assert (tuned.reload_retries, tuned.reload_retry_delay_sec) == (4, 0.0)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("RPZ_ADS_RELOAD_RETRIES", "-1"),
        ("RPZ_ADS_RELOAD_RETRIES", "two"),
        ("RPZ_ADS_RELOAD_RETRY_DELAY_SEC", "-1"),
        ("RPZ_ADS_RELOAD_RETRY_DELAY_SEC", "nan"),
        ("RPZ_ADS_RELOAD_RETRY_DELAY_SEC", "inf"),
        ("RPZ_ADS_RELOAD_RETRIES", "6"),
        ("RPZ_ADS_RELOAD_RETRY_DELAY_SEC", "31"),
    ],
)
def test_a_bad_reload_retry_setting_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv("RPZ_ADS_PATH", str(tmp_path / "ads.rpz"))
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        config_from_env(build_arg_parser().parse_args([]))


def test_run_fetch_retries_transient_then_succeeds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}
    sleeps: list[float] = []

    def flaky(url: str, timeout: float) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            raise TimeoutError("once")
        return GOOD_ZONE

    monkeypatch.setattr("app.rpz_ads_fetch.time.sleep", sleeps.append)
    result = run_fetch(_config(tmp_path, retries=2), fetch=flaky)
    assert result.ok and calls["n"] == 2
    assert sleeps == [1]


def test_permanent_http_error_does_not_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}
    sleeps: list[float] = []

    def bad(url: str, timeout: float) -> bytes:
        calls["n"] += 1
        raise urllib.error.HTTPError(url, 404, "Not Found", email.message.Message(), None)

    monkeypatch.setattr("app.rpz_ads_fetch.time.sleep", sleeps.append)
    result = run_fetch(
        _config(tmp_path, retries=3),
        fetch=bad,
        mail=lambda subject, body: True,
    )
    assert not result.ok and result.code == "FETCH_FAILED" and calls["n"] == 1
    assert "HTTP 404" in result.detail
    assert sleeps == []


def test_save_state_returns_false_on_oserror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.rpz_ads_fetch import _save_state

    path = tmp_path / "state.json"

    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("app.rpz_ads_fetch.tempfile.mkstemp", boom)
    assert _save_state(path, {"outage": False}) is False
    assert not path.exists()


def test_save_state_unlinks_temp_when_replace_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.rpz_ads_fetch import _save_state

    path = tmp_path / "state.json"
    leftover: list[Path] = []

    real_mkstemp = __import__("tempfile").mkstemp

    def tracking_mkstemp(*args: object, **kwargs: object) -> tuple[int, str]:
        fd, name = real_mkstemp(*args, **kwargs)
        leftover.append(Path(name))
        return fd, name

    def boom(_src: object, _dst: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr("app.rpz_ads_fetch.tempfile.mkstemp", tracking_mkstemp)
    monkeypatch.setattr("app.rpz_ads_fetch.os.replace", boom)
    assert _save_state(path, {"outage": False}) is False
    assert not path.exists()
    assert leftover and not leftover[0].exists()


def test_save_state_writes_0644_atomically(tmp_path: Path) -> None:
    from app.rpz_ads_fetch import _save_state

    path = tmp_path / "state.json"
    assert _save_state(path, {"outage": False, "last_ok_epoch": 12.0}) is True
    assert path.stat().st_mode & 0o777 == 0o644
    assert json.loads(path.read_text(encoding="utf-8")) == {"outage": False, "last_ok_epoch": 12.0}


def test_transient_http_408_and_429_are_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}
    sleeps: list[float] = []

    def flaky(url: str, timeout: float) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            raise urllib.error.HTTPError(url, 429, "Too Many", email.message.Message(), None)
        if calls["n"] == 2:
            raise urllib.error.HTTPError(url, 408, "Timeout", email.message.Message(), None)
        return GOOD_ZONE

    monkeypatch.setattr("app.rpz_ads_fetch.time.sleep", sleeps.append)
    result = run_fetch(_config(tmp_path, retries=3), fetch=flaky)
    assert result.ok and calls["n"] == 3
    assert sleeps == [1, 2]


def _config_for_mail(tmp_path: Path, **overrides: object) -> FetchConfig:
    base = _config(tmp_path)
    return replace(base, **overrides)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("FETCH_FAILED", "curl --max-time 20 --connect-timeout 5 --head https://feed.example.test/ads.rpz"),
        ("VALIDATE_FAILED", "RPZ_ADS_MIN_RATIO"),
        ("INSTALL_FAILED", "df --human-readable"),
        ("RELOAD_FAILED", "rec_control reload-lua-config"),
        ("STATE_FAILED", "state.json"),
    ],
)
def test_outage_mail_says_what_happened_and_what_to_do(tmp_path: Path, code: str, expected: str) -> None:
    config = _config_for_mail(
        tmp_path, url="https://feed.example.test/ads.rpz", reload_cmd=("rec_control", "reload-lua-config")
    )
    body = _outage_mail_body(config, FetchResult(False, code, "detail text"))
    assert body.startswith(f"{code}: detail text\n")
    assert "What happened:" in body and "Impact:" in body
    assert expected in body
    assert "Needs an administrator" in body and "Read-only checks" in body
    assert "journalctl --unit=rpz-ads-fetch.service" in body
    assert "sudo systemctl start rpz-ads-fetch.service" in body
    assert "{" not in body and "}" not in body


def test_outage_mail_names_the_threat_feed_unit_and_setting(tmp_path: Path) -> None:
    config = _config_for_mail(
        tmp_path,
        feed_label="threat",
        unit_name="rpz-tif-fetch",
        env_prefix="RPZ_TIF",
        url="https://feed.example.test/t",
    )
    body = _outage_mail_body(config, FetchResult(False, "VALIDATE_FAILED", "too small"))
    assert "RPZ_TIF_MIN_RATIO" in body
    assert "sudo systemctl start rpz-tif-fetch.service" in body
    assert "live threat file was not replaced" in body
    assert "rpz-ads-fetch" not in body


def test_outage_mail_for_an_unknown_code_still_gives_the_generic_steps(tmp_path: Path) -> None:
    body = _outage_mail_body(_config_for_mail(tmp_path), FetchResult(False, "SOMETHING_NEW", "odd"))
    assert body.startswith("SOMETHING_NEW: odd\n")
    assert "does not recognise" in body
    assert "journalctl --unit=rpz-ads-fetch.service" in body


def test_outage_subject_carries_the_code(tmp_path: Path) -> None:
    config = _config_for_mail(tmp_path)
    mails: list[tuple[str, str]] = []

    def boom(url: str, timeout: float) -> bytes:
        raise OSError("down")

    run_fetch(config, fetch=boom, mail=lambda subject, body: mails.append((subject, body)) or True)
    assert mails and mails[0][0] == "home-warden: ads RPZ fetch failing (FETCH_FAILED)"


def test_each_feed_config_names_its_own_unit_and_setting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import rpz_tif_fetch

    monkeypatch.setenv("RPZ_ADS_PATH", str(tmp_path / "ads.rpz"))
    monkeypatch.setenv("RPZ_TIF_PATH", str(tmp_path / "tif.rpz"))
    ads = config_from_env(build_arg_parser().parse_args([]))
    tif = rpz_tif_fetch.config_from_env(rpz_tif_fetch.build_arg_parser().parse_args([]))
    assert (ads.unit_name, ads.env_prefix) == ("rpz-ads-fetch", "RPZ_ADS")
    assert (tif.unit_name, tif.env_prefix) == ("rpz-tif-fetch", "RPZ_TIF")


def test_outage_mail_quotes_values_and_names_the_reload_command(tmp_path: Path) -> None:
    config = _config_for_mail(
        tmp_path,
        url="https://feed.example.test/a b.rpz",
        reload_cmd=("rec_control", "--socket-dir=/run/x y", "reload-lua-config"),
    )
    reload_body = _outage_mail_body(config, FetchResult(False, "RELOAD_FAILED", "x"))
    assert "rec_control '--socket-dir=/run/x y' reload-lua-config" in reload_body
    fetch_body = _outage_mail_body(config, FetchResult(False, "FETCH_FAILED", "x"))
    assert "'https://feed.example.test/a b.rpz'" in fetch_body


def test_outage_impact_matches_how_far_the_run_got(tmp_path: Path) -> None:
    config = _config_for_mail(
        tmp_path, state_file=tmp_path / "elsewhere" / "state.json", reload_cmd=("rec_control", "reload-lua-config")
    )
    early = _outage_mail_body(config, FetchResult(False, "FETCH_FAILED", "x"))
    assert "was not replaced" in early and "marks it stale" in early
    reload = _outage_mail_body(config, FetchResult(False, "RELOAD_FAILED", "x"))
    assert (
        "is on disk" in reload
        and "unconfirmed" in reload
        and "was not replaced" not in reload
        and "last fully successful run" in reload
    )
    state = _outage_mail_body(config, FetchResult(False, "STATE_FAILED", "x"))
    assert "is in place" in state and "was not replaced" not in state
    assert f"df --human-readable {tmp_path / 'elsewhere'}" in state


def test_outage_mail_diagnostic_download_follows_redirects_and_uses_a_unique_file(tmp_path: Path) -> None:
    body = _outage_mail_body(
        _config_for_mail(tmp_path, url="https://feed.example.test/a"), FetchResult(False, "VALIDATE_FAILED", "x")
    )
    assert "mktemp" in body and "--location" in body and "--fail" in body and "/tmp/feed.rpz" not in body
    assert "--max-time 60" in body and "--connect-timeout 5" in body
