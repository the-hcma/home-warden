"""Live RPZ feed freshness for infra-health (thehcma/home#154).

The house's ads and threat Response Policy Zone files are written by daily fetchers (`rpz-ads-fetch`,
`rpz-tif-fetch`). This module only asks whether each configured live file was successfully installed recently:
it never downloads a feed. Prefer `last_ok_epoch` in the fetcher state file (stamped on every successful
install); fall back to the live file's mtime when the stamp is absent (older installs).

Skip when the path env is unset (feed not adopted on this host). Fail when the path is set but the file is
missing or older than `RPZ_FEED_MAX_AGE_SEC` (default 36 hours). A missing, non-finite, or non-positive
`RPZ_FEED_MAX_AGE_SEC` falls back to that default rather than failing the check.
"""

from __future__ import annotations

import json
import math
import os
import stat
import time
from pathlib import Path

from app.infra_probes import InfraResult
from app.timefmt import format_timestamp

ROLE_RPZ_ADS = "rpz-ads"
ROLE_RPZ_TIF = "rpz-tif"

DEFAULT_MAX_AGE_SEC = 36 * 3600


def probe_rpz_feeds(*, now: float | None = None) -> list[InfraResult]:
    """One result per feed (ads then threat), in a fixed order; `skip` when that feed's path env is unset."""
    moment = time.time() if now is None else now
    max_age = _max_age_sec()
    return [
        _check_feed(
            role=ROLE_RPZ_ADS,
            path_env="RPZ_ADS_PATH",
            state_env="RPZ_ADS_STATE_FILE",
            default_state_name=".ads-fetch-state.json",
            max_age_sec=max_age,
            now=moment,
        ),
        _check_feed(
            role=ROLE_RPZ_TIF,
            path_env="RPZ_TIF_PATH",
            state_env="RPZ_TIF_STATE_FILE",
            default_state_name=".tif-fetch-state.json",
            max_age_sec=max_age,
            now=moment,
        ),
    ]


def _check_feed(
    *,
    role: str,
    path_env: str,
    state_env: str,
    default_state_name: str,
    max_age_sec: float,
    now: float,
) -> InfraResult:
    path_raw = os.environ.get(path_env, "").strip()
    if not path_raw:
        return InfraResult("", f"{path_env} unset (feed not checked on this host)", role, "skip")
    path = Path(path_raw)
    try:
        st = path.stat()
    except FileNotFoundError:
        return InfraResult(str(path), f"live file missing ({path_env})", role, "fail")
    except OSError as exc:
        return InfraResult(str(path), f"could not stat live file: {exc}", role, "fail")
    if not stat.S_ISREG(st.st_mode):
        return InfraResult(str(path), f"live path is not a regular file ({path_env})", role, "fail")

    state_raw = os.environ.get(state_env, "").strip()
    state_path = Path(state_raw) if state_raw else path.parent / default_state_name
    ok_epoch = _last_ok_epoch(state_path)
    source = "last_ok_epoch"
    # A stamp ahead of the clock is not trustworthy (bad write or skew); fall back to mtime.
    if ok_epoch is None or ok_epoch > now + 300:
        ok_epoch = st.st_mtime
        source = "mtime"
    if ok_epoch > now + 300:
        return InfraResult(
            str(path),
            f"last ok timestamp is in the future ({format_timestamp(ok_epoch)} via {source})",
            role,
            "fail",
        )

    age = now - ok_epoch
    stamp = format_timestamp(ok_epoch)
    if age > max_age_sec:
        return InfraResult(
            str(path),
            f"stale: last ok {stamp} via {source} (age {int(age)}s > max {int(max_age_sec)}s)",
            role,
            "fail",
        )
    return InfraResult(
        str(path),
        f"fresh: last ok {stamp} via {source} (age {int(age)}s, max {int(max_age_sec)}s)",
        role,
        "ok",
    )


def _last_ok_epoch(state_path: Path) -> float | None:
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        # ValueError: Python's int digit limit (e.g. a 5000-digit JSON integer).
        return None
    if not isinstance(data, dict):
        return None
    raw = data.get("last_ok_epoch")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    try:
        value = float(raw)
    except OverflowError:
        # Valid JSON can hold an integer too large for float (e.g. 10**400).
        return None
    if not math.isfinite(value) or value <= 0:
        return None
    return value


def _max_age_sec() -> float:
    raw = os.environ.get("RPZ_FEED_MAX_AGE_SEC", str(DEFAULT_MAX_AGE_SEC))
    try:
        value = float(raw)
    except ValueError:
        return float(DEFAULT_MAX_AGE_SEC)
    if not math.isfinite(value) or value <= 0:
        return float(DEFAULT_MAX_AGE_SEC)
    return value
