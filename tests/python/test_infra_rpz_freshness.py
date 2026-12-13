"""Offline tests for live RPZ feed freshness (thehcma/home#154)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from app.infra_health import run_infra_health
from app.infra_rpz_freshness import ROLE_RPZ_ADS, ROLE_RPZ_TIF, probe_rpz_feeds
from tests.python.infra_fixtures import make_home


def test_both_feeds_skip_when_paths_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RPZ_ADS_PATH", raising=False)
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    results = _by_role(probe_rpz_feeds(now=1_000_000.0))
    assert results[ROLE_RPZ_ADS].status == "skip"
    assert results[ROLE_RPZ_TIF].status == "skip"


def test_falls_back_to_mtime_when_no_stamp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    os.utime(path, (999_900.0, 999_900.0))
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.delenv("RPZ_ADS_STATE_FILE", raising=False)
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "mtime" in result.detail


def test_fresh_via_last_ok_epoch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text(json.dumps({"outage": False, "last_ok_epoch": 1_000_000.0 - 60}) + "\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "last_ok_epoch" in result.detail


def test_future_last_ok_epoch_falls_back_to_mtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    os.utime(path, (999_900.0, 999_900.0))
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text(json.dumps({"last_ok_epoch": 9_999_999.0}) + "\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "mtime" in result.detail


def test_future_mtime_without_stamp_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    os.utime(path, (2_000_000.0, 2_000_000.0))
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.delenv("RPZ_ADS_STATE_FILE", raising=False)
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "fail"
    assert "in the future" in result.detail


def test_huge_integer_last_ok_epoch_falls_back_to_mtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    os.utime(path, (999_900.0, 999_900.0))
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text('{"last_ok_epoch": ' + ("9" * 400) + "}\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "mtime" in result.detail


def test_missing_live_file_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "ads.rpz"
    monkeypatch.setenv("RPZ_ADS_PATH", str(missing))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    results = _by_role(probe_rpz_feeds(now=1_000_000.0))
    assert results[ROLE_RPZ_ADS].status == "fail"
    assert "missing" in results[ROLE_RPZ_ADS].detail
    assert results[ROLE_RPZ_TIF].status == "skip"


def test_nan_last_ok_epoch_falls_back_to_mtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    os.utime(path, (999_900.0, 999_900.0))
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text('{"last_ok_epoch": NaN}\n', encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "mtime" in result.detail


def test_non_finite_max_age_falls_back_to_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text(json.dumps({"last_ok_epoch": 1_000_000.0 - 200_000}) + "\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "nan")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "fail"
    assert "stale" in result.detail


def test_non_object_state_json_falls_back_to_mtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    os.utime(path, (999_900.0, 999_900.0))
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text("[]\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "mtime" in result.detail


def test_oversized_json_integer_last_ok_epoch_falls_back_to_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """json.loads raises ValueError past Python's int digit limit (~4300)."""
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    os.utime(path, (999_900.0, 999_900.0))
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text('{"last_ok_epoch": ' + ("9" * 5000) + "}\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "mtime" in result.detail


def test_prefers_last_ok_epoch_over_mtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    # Make the file look ancient while the stamp is fresh.
    os.utime(path, (1_000.0, 1_000.0))
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text(json.dumps({"last_ok_epoch": 999_900.0}) + "\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "ok"
    assert "last_ok_epoch" in result.detail


def test_run_infra_health_includes_rpz_rows_and_mails_on_stale(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    state = tmp_path / ".ads-fetch-state.json"
    state.write_text(json.dumps({"last_ok_epoch": 1.0}) + "\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.setenv("RPZ_ADS_STATE_FILE", str(state))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "3600")
    home = make_home(tmp_path / "home")
    alert_state = tmp_path / "infra-health.state.json"
    with (
        patch("app.infra_health.probe_catalog", return_value=[]),
        patch("app.infra_health._send_alert") as send,
    ):
        results = run_infra_health(
            home,
            alert=True,
            alert_to="ops@example.test",
            now=100_000.0,
            resend_seconds=3600.0,
            smtp_config=None,
            state_path=alert_state,
            timeout=1.0,
        )
    by_role = {r.role: r for r in results}
    assert by_role[ROLE_RPZ_ADS].status == "fail"
    assert by_role[ROLE_RPZ_TIF].status == "skip"
    assert send.call_count == 1
    assert "rpz-ads" in send.call_args.kwargs["subject"]


def test_stale_via_last_ok_epoch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "tif.rpz"
    path.write_text("zone\n", encoding="utf-8")
    state = tmp_path / ".tif-fetch-state.json"
    state.write_text(json.dumps({"last_ok_epoch": 1_000_000.0 - 200_000}) + "\n", encoding="utf-8")
    monkeypatch.delenv("RPZ_ADS_PATH", raising=False)
    monkeypatch.setenv("RPZ_TIF_PATH", str(path))
    monkeypatch.setenv("RPZ_TIF_STATE_FILE", str(state))
    monkeypatch.setenv("RPZ_FEED_MAX_AGE_SEC", "129600")
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_TIF]
    assert result.status == "fail"
    assert "stale" in result.detail


def test_stat_permission_error_is_not_reported_as_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ads.rpz"
    path.write_text("zone\n", encoding="utf-8")
    monkeypatch.setenv("RPZ_ADS_PATH", str(path))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)

    def boom(_self: Path) -> None:
        raise PermissionError("Permission denied")

    monkeypatch.setattr(Path, "stat", boom)
    result = _by_role(probe_rpz_feeds(now=1_000_000.0))[ROLE_RPZ_ADS]
    assert result.status == "fail"
    assert "could not stat" in result.detail
    assert "missing" not in result.detail


def _by_role(results: list) -> dict:
    return {r.role: r for r in results}
