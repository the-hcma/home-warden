"""Tests for app.timefmt and scripts/lib/timestamp: local time zone first, UTC in parentheses (#290)."""

from __future__ import annotations

import datetime
import os
import subprocess
import time
from pathlib import Path

import pytest

from app.timefmt import format_timestamp, to_utc_iso

REPO = Path(__file__).resolve().parents[2]


SUMMER = datetime.datetime(2026, 7, 4, 16, 30, 0, tzinfo=datetime.timezone.utc)


TIMESTAMP_LIB = REPO / "scripts" / "lib" / "timestamp"


# 2026-11-30T14:17:42Z (winter in New York) and 2026-07-04T16:30:00Z (summer).
WINTER = datetime.datetime(2026, 11, 30, 14, 17, 42, tzinfo=datetime.timezone.utc)


@pytest.fixture
def new_york(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TZ", "America/New_York")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_bash_timestamp_lib_defaults_to_now() -> None:
    out = _bash_format("now", "America/New_York")
    assert out.endswith("Z)")
    assert " (" in out


def test_bash_timestamp_lib_matches_the_python_format() -> None:
    epoch = str(int(WINTER.timestamp()))
    assert _bash_format(epoch, "America/New_York") == "2026-11-30 09:17:42 EST (2026-11-30T14:17:42Z)"
    assert _bash_format(epoch, "Asia/Kolkata") == "2026-11-30 19:47:42 IST (2026-11-30T14:17:42Z)"
    assert (
        _bash_format(str(int(SUMMER.timestamp())), "America/New_York")
        == "2026-07-04 12:30:00 EDT (2026-07-04T16:30:00Z)"
    )


def test_format_timestamp_accepts_other_zones_epoch_and_iso_strings(new_york) -> None:
    other_zone = datetime.datetime(
        2026, 11, 30, 19, 47, 42, tzinfo=datetime.timezone(datetime.timedelta(hours=5, minutes=30))
    )
    expected = "2026-11-30 09:17:42 EST (2026-11-30T14:17:42Z)"
    assert format_timestamp(other_zone) == expected
    assert format_timestamp(WINTER.timestamp()) == expected
    assert format_timestamp("2026-11-30T14:17:42Z") == expected
    assert format_timestamp("2026-11-30T14:17:42+00:00") == expected


def test_format_timestamp_follows_daylight_saving(new_york) -> None:
    assert format_timestamp(SUMMER) == "2026-07-04 12:30:00 EDT (2026-07-04T16:30:00Z)"


def test_format_timestamp_half_hour_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_tz(monkeypatch, "Asia/Kolkata")
    try:
        assert format_timestamp(WINTER) == "2026-11-30 19:47:42 IST (2026-11-30T14:17:42Z)"
    finally:
        monkeypatch.undo()
        time.tzset()


def test_format_timestamp_in_utc_host_still_shows_both(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_tz(monkeypatch, "UTC")
    try:
        assert format_timestamp(WINTER) == "2026-11-30 14:17:42 UTC (2026-11-30T14:17:42Z)"
    finally:
        monkeypatch.undo()
        time.tzset()


def test_format_timestamp_local_first_then_utc(new_york) -> None:
    assert format_timestamp(WINTER) == "2026-11-30 09:17:42 EST (2026-11-30T14:17:42Z)"


def test_format_timestamp_reads_naive_datetimes_as_utc(new_york) -> None:
    assert format_timestamp(datetime.datetime(2026, 11, 30, 14, 17, 42)) == (
        "2026-11-30 09:17:42 EST (2026-11-30T14:17:42Z)"
    )


def test_format_timestamp_returns_an_unparsable_string_unchanged() -> None:
    assert format_timestamp("(unknown)") == "(unknown)"


def test_to_utc_iso_is_machine_readable_utc(new_york) -> None:
    assert to_utc_iso(WINTER.astimezone()) == "2026-11-30T14:17:42Z"


def _bash_format(epoch: str, zone: str) -> str:
    result = subprocess.run(
        ["bash", "-c", f'source "{TIMESTAMP_LIB}"; hw_format_timestamp {epoch}'],
        capture_output=True,
        check=True,
        env={**os.environ, "TZ": zone},
        text=True,
        timeout=10,
    )
    return result.stdout


def _set_tz(monkeypatch: pytest.MonkeyPatch, zone: str) -> None:
    monkeypatch.setenv("TZ", zone)
    time.tzset()
