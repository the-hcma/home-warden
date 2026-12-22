"""home-wardenette --report: run local checks and send them (#382, #383)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from app.home_wardenette_cli import main
from app.wardenette_report_cli import report


def _checks(tmp_path: Path) -> Path:
    path = tmp_path / "checks.yml"
    path.write_text(
        f"checks:\n  - id: disk-tmp\n    kind: disk\n    path: {tmp_path}\n    min_free_percent: 0.1\n",
        encoding="utf-8",
    )
    return path


def test_dry_run_prints_the_report_and_does_not_send(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    with patch("app.wardenette_report_cli._post") as post:
        assert report(dry_run=True) == 0
    post.assert_not_called()
    payload = json.loads(capsys.readouterr().out)
    assert payload["host"] == "alpha"
    assert payload["schema"] == 1
    assert payload["checks"][0]["id"] == "disk-tmp"
    assert payload["checks"][0]["status"] == "ok"


def test_a_missing_report_url_is_a_configuration_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_URL", raising=False)
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_CERT", raising=False)
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_KEY", raising=False)
    assert report() == 2
    assert "HOME_WARDENETTE_REPORT_URL" in capsys.readouterr().out


def test_report_does_not_need_the_gate_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.delenv("HOME_WARDENETTE_GIT_DIR", raising=False)
    assert main(["--report", "--dry-run"]) == 0


def test_dry_run_without_report_is_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--dry-run"]) == 2
    assert "--dry-run is only valid with --report" in capsys.readouterr().out
