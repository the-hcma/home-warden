"""home-wardenette --report: run local checks and print or refuse them (#382, #383)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from app.home_wardenette_cli import main
from app.wardenette_report_cli import report


def test_a_dangling_parent_directory_is_not_treated_as_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mirror = tmp_path / "mirror"
    checkout = tmp_path / "checkout"
    mirror.mkdir()
    (mirror / "hosts").symlink_to(tmp_path / "missing-hosts")
    fallback = checkout / "hosts" / "alpha" / "home-wardenette" / "checks.yml"
    fallback.parent.mkdir(parents=True)
    fallback.write_text("checks: []\n", encoding="utf-8")
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_MIRROR", str(mirror))
    monkeypatch.setenv("HOME_WARDENETTE_PULL_CHECKOUT", str(checkout))
    monkeypatch.delenv("HOME_WARDENETTE_CHECKS", raising=False)
    assert report(dry_run=True) == 2


def test_a_broken_check_list_is_not_treated_as_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mirror = tmp_path / "mirror"
    checkout = tmp_path / "checkout"
    declared = mirror / "hosts" / "alpha" / "home-wardenette" / "checks.yml"
    declared.parent.mkdir(parents=True)
    declared.symlink_to(tmp_path / "missing.yml")
    fallback = checkout / "hosts" / "alpha" / "home-wardenette" / "checks.yml"
    fallback.parent.mkdir(parents=True)
    fallback.write_text("checks: []\n", encoding="utf-8")
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_MIRROR", str(mirror))
    monkeypatch.setenv("HOME_WARDENETTE_PULL_CHECKOUT", str(checkout))
    monkeypatch.delenv("HOME_WARDENETTE_CHECKS", raising=False)
    assert report(dry_run=True) == 2


def test_a_malformed_report_url_is_a_configuration_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cert = tmp_path / "client.pem"
    key = tmp_path / "client.key"
    cert.write_text("not a certificate\n", encoding="utf-8")
    key.write_text("not a key\n", encoding="utf-8")
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", "https://[bad")
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key))
    assert report() == 2
    assert "https URL" in capsys.readouterr().out


def test_a_report_url_with_an_ip_literal_is_a_configuration_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cert = tmp_path / "client.pem"
    key = tmp_path / "client.key"
    cert.write_text("not a certificate\n", encoding="utf-8")
    key.write_text("not a key\n", encoding="utf-8")
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_URL", "https://127.0.0.1/report")
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_CERT", str(cert))
    monkeypatch.setenv("HOME_WARDENETTE_REPORT_KEY", str(key))
    assert report() == 2
    assert "https URL" in capsys.readouterr().out


def test_a_missing_report_url_is_a_configuration_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_URL", raising=False)
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_CERT", raising=False)
    monkeypatch.delenv("HOME_WARDENETTE_REPORT_KEY", raising=False)
    assert report() == 2
    assert "HOME_WARDENETTE_REPORT_URL" in capsys.readouterr().out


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


def test_dry_run_without_report_is_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--dry-run"]) == 2
    assert "--dry-run is only valid with --report" in capsys.readouterr().out


def test_report_does_not_need_the_gate_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME_WARDENETTE_HOST", "alpha")
    monkeypatch.setenv("HOME_WARDENETTE_CHECKS", str(_checks(tmp_path)))
    monkeypatch.delenv("HOME_WARDENETTE_GIT_DIR", raising=False)
    assert main(["--report", "--dry-run"]) == 0


def _checks(tmp_path: Path) -> Path:
    path = tmp_path / "checks.yml"
    path.write_text(
        f"checks:\n  - id: disk-tmp\n    kind: disk\n    path: {tmp_path}\n    min_free_percent: 0.1\n",
        encoding="utf-8",
    )
    return path
