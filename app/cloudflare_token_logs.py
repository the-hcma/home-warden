"""Read certbot's logs for the proof that a dns-01 challenge ran (#317). The unit's own account wrote them, so it
chooses what they are: they are opened without following a symlink, only a regular file is read, and a read is
bounded."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

MAX_LOG_BYTES = 16 << 20  # 16 MiB


def challenge_logged(log_dir: Path, domain: str) -> bool:
    """True when a certbot log under `log_dir` records a dns-01 challenge for `domain` (a wildcard is logged under its
    base name)."""
    base = domain.removeprefix("*.")
    # certbot logs either the bare name or its Identifier object: Identifier(typ=IdentifierType(dns), value='name')
    name = re.escape(base)
    pattern = re.compile(rf"dns-01 challenge for (?:{name}(?!\S)|Identifier\([^\n]*?value='{name}')")
    if not log_dir.is_dir():
        return False
    for path in sorted(log_dir.iterdir()):
        text = _read_log(path)
        if text is not None and pattern.search(text):
            return True
    return False


def _read_log(path: Path) -> str | None:
    """Up to MAX_LOG_BYTES of a regular file, never through a symlink and never blocking on a pipe or device (the
    unit's account wrote these files, so it chooses what they are)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(MAX_LOG_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)
