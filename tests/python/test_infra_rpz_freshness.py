"""Offline tests for live RPZ feed freshness (thehcma/home#154)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from app.infra_rpz_freshness import ROLE_RPZ_ADS, ROLE_RPZ_TIF, probe_rpz_feeds


def _by_role(results: list) -> dict:
    return {r.role: r for r in results}


def test_both_feeds_skip_when_paths_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RPZ_ADS_PATH", raising=False)
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    results = _by_role(probe_rpz_feeds(now=1_000_000.0))
    assert results[ROLE_RPZ_ADS].status == "skip"
    assert results[ROLE_RPZ_TIF].status == "skip"


def test_missing_live_file_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "ads.rpz"
    monkeypatch.setenv("RPZ_ADS_PATH", str(missing))
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    results = _by_role(probe_rpz_feeds(now=1_000_000.0))
    assert results[ROLE_RPZ_ADS].status == "fail"
    assert "missing" in results[ROLE_RPZ_ADS].detail
    assert results[ROLE_RPZ_TIF].status == "skip"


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
