"""Observed public DNS answers for the dynamic DNS flap check.

The job records only its own writes. A competing publisher can change a record and put it back while this job skips
Cloudflare, and the drift grace can hide a mismatch that reverts. The scheduled watcher therefore remembers the
answers it saw and counts each later change. The first sighting of a record is not a change. Only the scheduled
pass writes the file; the web page reads it.
"""

from __future__ import annotations

import datetime
import json
import os
import tempfile
from pathlib import Path

from app.catalog_health_settings import scratch_dir
from app.dynamic_dns import HISTORY_KEEP_SEC

# name and type -> last answer and the times that answer changed.
Observations = dict[str, dict[str, object]]


def dynamic_dns_observe_path(drift_path: Path | None = None) -> Path:
    override = os.environ.get("DYNAMIC_DNS_OBSERVE_FILE", "")
    if override:
        return Path(override)
    if drift_path is not None:
        return drift_path.with_name("dynamic-dns-observe.json")
    return scratch_dir() / "dynamic-dns-observe.json"


def flap_count(changes: tuple[str, ...], observed: int, now: float, window: float) -> int:
    """The larger of this job's writes and the answers the watcher saw change, so one update is not counted twice."""
    recent = 0
    for stamp in changes:
        epoch = _epoch(stamp)
        if epoch is not None and 0 <= now - epoch <= window:
            recent += 1
    return max(recent, observed)


def load_observations(path: Path) -> Observations:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    loaded: Observations = {}
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        answer = value.get("answer")
        raw_changes = value.get("changes")
        if not isinstance(answer, str) or not isinstance(raw_changes, list):
            continue
        changes = [item for item in raw_changes if isinstance(item, str)]
        loaded[str(key)] = {"answer": answer, "changes": changes}
    return loaded


def note_answers(
    seen: Observations,
    answers: list[tuple[str, str, list[str] | None]],
    now: float,
) -> Observations:
    """Record each answered lookup. A lookup with no answer leaves the previous observation alone."""
    stamp = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    updated: Observations = {}
    for key, value in seen.items():
        raw_changes = value["changes"]
        changes = [item for item in raw_changes if isinstance(item, str)] if isinstance(raw_changes, list) else []
        answer = value["answer"]
        updated[key] = {"answer": answer if isinstance(answer, str) else "", "changes": changes}
    for name, kind, found in answers:
        if found is None:
            continue
        key = f"{name} {kind}"
        answer = ",".join(sorted(found))
        previous = updated.get(key)
        if previous is None:
            updated[key] = {"answer": answer, "changes": []}
            continue
        raw_previous = previous["changes"]
        changes = [item for item in raw_previous if isinstance(item, str)] if isinstance(raw_previous, list) else []
        if previous["answer"] != answer:
            changes.append(stamp)
        kept = []
        for item in changes:
            epoch = _epoch(item)
            if epoch is not None and now - epoch <= HISTORY_KEEP_SEC:
                kept.append(item)
        updated[key] = {"answer": answer, "changes": kept}
    return updated


def observed_changes(seen: Observations, name: str, now: float, window: float) -> int:
    """How many times this name's A or AAAA answer changed inside the window. Each family counts on its own."""
    total = 0
    for kind in ("A", "AAAA"):
        entry = seen.get(f"{name} {kind}")
        if entry is None:
            continue
        changes = entry.get("changes")
        if not isinstance(changes, list):
            continue
        for stamp in changes:
            if not isinstance(stamp, str):
                continue
            epoch = _epoch(stamp)
            if epoch is not None and 0 <= now - epoch <= window:
                total += 1
    return total


def store_observations(path: Path, seen: Observations) -> str:
    """ "" when saved, else why not."""
    temp_name = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(seen, sort_keys=True))
        os.replace(temp_name, path)
        temp_name = ""
    except OSError as exc:
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        return f"could not save the observed answers to {path}: {exc}"
    return ""


def _epoch(text: str) -> float | None:
    try:
        return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
