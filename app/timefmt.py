"""Display timestamps: the host's local time zone first, UTC in parentheses (#290).

    2026-11-30 09:17:42 EST (2026-11-30T14:17:42Z)

Every human-facing timestamp (check details, CLI and mail text) goes through `format_timestamp`. Machine-readable
values (API JSON fields, state files, snapshot names) stay UTC ISO-8601 and do not use it. The local zone is the
host's (`TZ` or the system zone). The web UI and the Bash scripts have their own formatters with the same shape
(`formatTimestamp` in web/src/main.ts, `hw_format_timestamp` in scripts/lib/timestamp).
"""

from __future__ import annotations

import datetime


def format_timestamp(value: datetime.datetime | float | int | str) -> str:
    """Local time with UTC in parentheses. A naive datetime and a number (epoch seconds) are read as UTC; an
    ISO-8601 string is parsed, and returned unchanged when it is not one."""
    moment = _to_utc(value)
    if moment is None:
        return str(value)
    return f"{moment.astimezone():{_LOCAL_FORMAT}} ({moment:{_UTC_FORMAT}})"


def to_utc_iso(value: datetime.datetime) -> str:
    """The machine-readable form: UTC ISO-8601 with a `Z` suffix."""
    return value.astimezone(datetime.timezone.utc).strftime(_UTC_FORMAT)


_LOCAL_FORMAT = "%Y-%m-%d %H:%M:%S %Z"


_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _to_utc(value: datetime.datetime | float | int | str) -> datetime.datetime | None:
    if isinstance(value, datetime.datetime):
        moment = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
    elif isinstance(value, str):
        try:
            moment = datetime.datetime.fromisoformat(value.strip())
        except ValueError:
            return None
    else:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.astimezone(datetime.timezone.utc)
