"""Review fixes for the dynamic DNS watcher and the host report path."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from app.catalog_report_vhost import report_sni_pattern
from app.dynamic_dns import DynamicDnsNameResult, _with_watch_history
from app.infra_dynamic_dns import probe_dynamic_dns
from app.wardenette_checks import load_checks, run_checks
from app.wardenette_report import MAX_BODY_BYTES
from app.wardenette_report_cli import _fit_body


def test_a_wildcard_server_name_matches_one_label() -> None:
    assert report_sni_pattern("*.example.com") == "^[^.]+\\.example\\.com$"
    assert report_sni_pattern("files.example.com.") == "^files\\.example\\.com$"
    with pytest.raises(ValueError, match="cannot be matched"):
        report_sni_pattern("~^files")


def test_history_only_names_do_not_look_like_a_settings_mismatch(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[dynamic_dns]\nenabled = true\nnames = ["ny.example.com", "vpn.example.com"]\nipv6 = true\nttl = 120\n',
        encoding="utf-8",
    )
    os.utime(config, (1_000, 1_000))
    state = tmp_path / "state.json"
    state.write_text(
        json.dumps(
            {
                "adopted": True,
                "checked_at": "2026-12-16T20:00:00Z",
                "enabled": True,
                "error": "discovery failed",
                "ipv4": "",
                "ipv6": "",
                "ipv6_note": "",
                "names": [
                    {"a": "", "aaaa": "", "changes": [], "detail": "", "name": "ny.example.com"},
                    {"a": "", "aaaa": "", "changes": [], "detail": "", "name": "vpn.example.com"},
                ],
                "ok": False,
                "ttl": 120,
            }
        ),
        encoding="utf-8",
    )
    now = 1_766_000_000.0
    results = probe_dynamic_dns(
        now=now,
        state_path=state,
        config_path=config,
        drift_path=tmp_path / "drift.json",
        resolver=lambda _name, _kind: [],
    )
    configuration = next(row for row in results if row.address == "configuration")
    assert configuration.status == "skip"
    assert "failed before any name" in configuration.detail


def test_an_accepted_write_counts_even_when_the_result_is_failed() -> None:
    item = DynamicDnsNameResult(a="failed", aaaa="skipped", detail="", name="ny.example.com", a_wrote=True)
    kept = _with_watch_history((item,), None, "2026-12-16T20:00:00Z")
    assert kept[0].changes == ("2026-12-16T20:00:00Z",)


def test_public_dns_changes_count_toward_the_flap_limit(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[dynamic_dns]\nenabled = true\nnames = ["ny.example.com"]\nipv6 = false\nttl = 120\n',
        encoding="utf-8",
    )
    state = tmp_path / "state.json"
    state.write_text(
        json.dumps(
            {
                "adopted": True,
                "checked_at": "2026-12-22T17:00:00Z",
                "enabled": True,
                "error": "",
                "ipv4": "203.0.113.7",
                "ipv6": "",
                "ipv6_note": "",
                "names": [{"a": "unchanged", "aaaa": "skipped", "detail": "", "name": "ny.example.com"}],
                "ok": True,
                "ttl": 120,
            }
        ),
        encoding="utf-8",
    )
    now = 1_797_958_800.0
    drift = tmp_path / "drift.json"

    def answer(address: str):
        def resolve(_name: str, kind: str) -> list[str]:
            return [address] if kind == "A" else []

        return resolve

    probe_dynamic_dns(
        now=now, record=True, resolver=answer("203.0.113.7"), drift_path=drift, state_path=state, config_path=config
    )
    for step in range(1, 6):
        address = "198.51.100.1" if step % 2 else "203.0.113.7"
        results = probe_dynamic_dns(
            now=now + step,
            record=True,
            resolver=answer(address),
            drift_path=drift,
            state_path=state,
            config_path=config,
        )
    flap = next(row for row in results if row.address == "ny.example.com flap")
    assert flap.status == "fail"
    assert "5 record changes" in flap.detail


def test_a_future_file_stamp_fails(tmp_path: Path) -> None:
    recording = tmp_path / "show.mkv"
    recording.write_bytes(b"x" * 20)
    future = time.time() + 3600
    os.utime(recording, (future, future))
    path = tmp_path / "checks.yml"
    path.write_text(
        "checks:\n"
        f"  - id: rec\n    kind: file-fresh\n    path: {recording}\n"
        "    max_age_sec: 60\n    min_size_bytes: 1\n",
        encoding="utf-8",
    )
    result = run_checks(load_checks(path), now=time.time())[0]
    assert result.status == "fail"
    assert "future" in result.detail


def test_a_hung_filesystem_check_fails(tmp_path: Path) -> None:
    fifo = tmp_path / "mdstat"
    os.mkfifo(fifo)
    path = tmp_path / "checks.yml"
    path.write_text(f"checks:\n  - id: raid\n    kind: raid-scrub\n    path: {fifo}\n", encoding="utf-8")
    started = time.monotonic()
    result = run_checks(load_checks(path))[0]
    assert result.status == "fail"
    assert "did not finish" in result.detail
    assert time.monotonic() - started < 20


def test_a_large_report_keeps_every_check_and_fits() -> None:
    checks = [{"detail": "x" * 500, "id": f"check-{index}", "status": "ok"} for index in range(500)]
    payload = {"checks": checks, "host": "alpha", "interval_s": 300, "schema": 1, "sent_at": "2026-12-22T17:00:00Z"}
    body = _fit_body(payload)
    assert body is not None
    assert len(body) <= MAX_BODY_BYTES
    loaded = json.loads(body)
    assert len(loaded["checks"]) == 500
    assert {item["id"] for item in loaded["checks"]} == {item["id"] for item in checks}
