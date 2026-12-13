"""Offline tests for the threat RPZ fetcher defaults (thehcma/home#154)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from app.rpz_ads_fetch import run_fetch
from app.rpz_tif_fetch import DEFAULT_URL, config_from_env

GOOD_ZONE = b"""\
; HaGeZi's TIF Mini
$TTL 300
@ SOA localhost. root.localhost. 1 43200 3600 86400 300
@ NS localhost.
malware.example.test CNAME .
"""


def test_successful_tif_fetch_stamps_last_ok_epoch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "tif.rpz"
    monkeypatch.setenv("RPZ_TIF_PATH", str(path))
    monkeypatch.delenv("RPZ_TIF_STATE_FILE", raising=False)
    monkeypatch.delenv("RPZ_TIF_RELOAD_CMD", raising=False)
    args = argparse.Namespace(url=None, path=None, dry_run=False)
    config = config_from_env(args)
    assert config.state_file == tmp_path / ".tif-fetch-state.json"
    assert config.reload_cmd == ()
    result = run_fetch(config, fetch=lambda url, timeout: GOOD_ZONE, reload=lambda cmd: None)
    assert result.ok and result.code == "UPDATED"
    state = json.loads(config.state_file.read_text(encoding="utf-8"))
    assert state["outage"] is False
    assert isinstance(state["last_ok_epoch"], float)
    assert state["last_ok_epoch"] > 0


def test_tif_config_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "tif.rpz"
    monkeypatch.setenv("RPZ_TIF_PATH", str(path))
    monkeypatch.delenv("RPZ_TIF_URL", raising=False)
    monkeypatch.delenv("RPZ_TIF_STATE_FILE", raising=False)
    monkeypatch.delenv("RPZ_TIF_RELOAD_CMD", raising=False)
    args = argparse.Namespace(url=None, path=None, dry_run=False)
    config = config_from_env(args)
    assert config.url == DEFAULT_URL
    assert config.path == path
    assert config.state_file == path.parent / ".tif-fetch-state.json"
    assert config.reload_cmd == ()
    assert config.feed_label == "threat"
    assert "tif" in config.user_agent


def test_tif_config_requires_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RPZ_TIF_PATH", raising=False)
    args = argparse.Namespace(url=None, path=None, dry_run=False)
    with pytest.raises(ValueError, match="RPZ_TIF_PATH"):
        config_from_env(args)
