"""Drift-clock storage for the dynamic DNS watcher."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


def load_drift(path: Path) -> dict[str, float]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): float(v) for k, v in data.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


def store_drift(path: Path, seen: dict[str, float]) -> str:
    """ "" when saved, else why not: a clock that cannot be saved would keep every mismatch inside its grace."""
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
        return f"could not save the drift clock to {path}: {exc}"
    return ""
