"""Reading a unit for cloudflare-token-verify: `systemctl cat`, then refusing what the check does not mirror (#317)."""

from __future__ import annotations

import re
from collections.abc import Callable

from app.cloudflare_token_run import Runner
from app.cloudflare_token_unit import STATUS_FAIL, UnitSpec, logical_lines, parse_unit


def read_unit(unit: str, runner: Runner, add: Callable[[str, str, str, str], None]) -> UnitSpec | None:
    cat = runner(["systemctl", "cat", unit], 30.0)
    if cat.returncode != 0:
        add("unit", unit, STATUS_FAIL, f"systemctl cat exited {cat.returncode}")
        return None
    reload_state = runner(["systemctl", "show", "--property=NeedDaemonReload", "--value", unit], 30.0)
    answer = reload_state.stdout.strip() if reload_state.returncode == 0 else ""
    if answer != "no":
        why = "changed on disk since the last daemon-reload" if answer == "yes" else "could not be established"
        add("unit", unit, STATUS_FAIL, f"whether the running manager matches the unit files {why} (NeedDaemonReload)")
        return None
    text = "\n".join(logical_lines(cat.stdout, joiner=" "))
    if "%" in text:
        add("unit", unit, STATUS_FAIL, "the unit uses systemd specifiers (%x, %%), which this check does not expand")
        return None
    if re.search(r"^Environment\s*=.*\\", text, re.M):
        add("unit", unit, STATUS_FAIL, "Environment= uses a backslash escape, which this check does not decode")
        return None
    if re.search(r"^(UnsetEnvironment|PassEnvironment)\s*=", text, re.M):
        add("unit", unit, STATUS_FAIL, "UnsetEnvironment=/PassEnvironment= change the environment in ways not mirrored")
        return None
    spec = parse_unit(unit, cat.stdout)
    if not spec.user or not spec.working_directory:
        add("unit", unit, STATUS_FAIL, "the unit needs User= and WorkingDirectory= to be mirrored")
        return None
    if any(_overrides_inputs(line) for line in spec.exec_start):
        add("unit", unit, STATUS_FAIL, "ExecStart= overrides the credentials, catalog or domains file: not mirrored")
        return None
    if spec.working_directory.startswith("~"):
        add("unit", unit, STATUS_FAIL, "WorkingDirectory=~ is not resolved by this check; name the directory")
        return None
    return spec


_INPUT_OPTIONS = ("--cloudflare-credentials", "--services-json", "--certbot-domains-file")
_INPUT_VARIABLES = ("CLOUDFLARE_CREDENTIALS=", "SERVICES_JSON_PATH=", "CERTBOT_DOMAINS_FILE=")


def _overrides_inputs(line: str) -> bool:
    """An ExecStart= line that moves the credentials, catalog or domains file: one of those options, in full or as an
    unambiguous argparse abbreviation, or a command-local variable (`env NAME=...`)."""
    tokens = line.split()
    options = [t.split("=", 1)[0] for t in tokens if t.startswith("--") and len(t) > 2]
    return any(o.startswith(t) for t in options for o in _INPUT_OPTIONS) or any(
        t.startswith(v) for t in tokens for v in _INPUT_VARIABLES
    )
