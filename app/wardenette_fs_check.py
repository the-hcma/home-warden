"""Run one filesystem check. The parent kills this process if a mount stops answering."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from app.wardenette_checks import CheckSpec, _cert_file, _disk, _file_fresh, _run
from app.wardenette_raid import raid_scrub


def main() -> None:
    data = json.load(sys.stdin)
    spec = CheckSpec(check_id=str(data["id"]), kind=str(data["kind"]), settings=dict(data["settings"]))
    now = float(data["now"])
    if spec.kind == "disk":
        result = _disk(spec)
    elif spec.kind == "file-fresh":
        result = _file_fresh(spec, now)
    elif spec.kind == "cert-file":
        result = _cert_file(spec, now, _run)
    elif spec.kind == "raid-scrub":
        result = raid_scrub(spec.check_id, Path(str(spec.settings["path"])))
    else:
        result = None
    if result is None:
        json.dump({"detail": f"unknown kind {spec.kind}", "status": "skip"}, sys.stdout)
        return
    json.dump({"detail": result.detail, "status": result.status}, sys.stdout)


if __name__ == "__main__":
    main()
