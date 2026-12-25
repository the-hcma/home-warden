"""Run a command as a unit's account in a bounded transient systemd unit (#317): the identity and environment a
scheduled unit has, a runtime limit systemd itself enforces, and a stop when the caller's own timeout fires."""

from __future__ import annotations

import grp
import os
import pwd
import subprocess  # nosec B404 -- only the type of the injected runner is used here
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from app.cloudflare_token_unit import UnitSpec

Runner = Callable[[list[str], float], "subprocess.CompletedProcess[str]"]
STOP_TIMEOUT_S = 60.0
TIMED_OUT = 124
MAX_ID = 4294967294  # uid_t and gid_t are 32 bits; the all-ones value means "unset"
UNIT_NOT_LOADED = 5  # `systemctl stop` of a unit that is already gone

ENV_ALLOWED = frozenset(
    {
        "CATALOG_HEALTH_MAX_RETRIES",
        "CATALOG_HEALTH_TIMEOUT_SEC",
        "CERTBOT",
        "CERTBOT_CONFIG_DIR",
        "CERTBOT_ELLIPTIC_CURVE",
        "CERTBOT_EMAIL",
        "CERTBOT_KEY_TYPE",
        "CERTBOT_RSA_KEY_SIZE",
        "CERTBOT_TIMEOUT_SEC",
        "CLOUDFLARE_CREDENTIALS",
        "CONF_DIR",
        "DECLARED_DNS_FILE",
        "DNS_CLOUDFLARE_PROPAGATION_SECONDS",
        "DNS_SYNC_ANSWER_DELAY_S",
        "DNS_SYNC_ANSWER_TRIES",
        "DNS_SYNC_TARGET",
        "HOME",
        "PATH",
        "SERVICES_JSON_PATH",
        "SERVICE_GROUP",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
    }
)


class Account(NamedTuple):
    uid: int
    gid: int
    groups: tuple[int, ...] = ()


def ids(spec: UnitSpec) -> Account:
    """The uid and gid the unit runs as; `User=` and `Group=` may be names or numbers. A number with no account entry
    has no primary group to default to, so it needs an explicit `Group=` (KeyError otherwise)."""
    entry: pwd.struct_passwd | None
    if spec.user.isdecimal():
        uid = int(spec.user)
        try:
            entry = pwd.getpwuid(uid)
        except KeyError:
            entry = None
    else:
        entry = pwd.getpwnam(spec.user)
        uid = entry.pw_uid
    if spec.group:
        gid = int(spec.group) if spec.group.isdecimal() else grp.getgrnam(spec.group).gr_gid
    elif entry is None:
        raise KeyError(f"{spec.user} (a number with no account entry needs Group=)")
    else:
        gid = entry.pw_gid
    if max(uid, gid) > MAX_ID:
        raise KeyError(f"{spec.user}:{spec.group or gid} (an id beyond {MAX_ID})")
    groups = tuple(os.getgrouplist(entry.pw_name, gid)) if entry is not None else (gid,)
    return Account(uid, gid, groups)


@contextmanager
def as_account(account: Account) -> Iterator[None]:
    """Switch the effective ids and the supplementary groups for the block, so a path the unit's own account chose
    is read with that account's rights and not root's. Groups and gid go first (they need privilege) and come back
    last. Without root there is nothing to switch to, and the block runs as the caller."""
    old_uid, old_gid, old_groups = os.geteuid(), os.getegid(), os.getgroups()
    if old_uid != 0:
        yield
        return
    os.setgroups(list(account.groups))
    try:  # from the first change on, whatever fails part-way is still undone
        os.setegid(account.gid)
        os.seteuid(account.uid)
        yield
    finally:  # each restore is attempted even when an earlier one fails
        try:
            os.seteuid(old_uid)
        finally:
            try:
                os.setegid(old_gid)
            finally:
                os.setgroups(old_groups)


def systemd_run_prefix(
    spec: UnitSpec,
    env: dict[str, str],
    working_dir: Path,
    uid: int,
    gid: int,
    *,
    unit_name: str = "",
    max_runtime: float = 0.0,
    read_write: tuple[Path, ...] = (),
) -> list[str]:
    """`systemd-run` with the unit's identity and environment. `unit_name` and `max_runtime` bound a run so systemd
    itself stops it at the deadline even when this client is killed; `read_write` applies the certbot unit's
    `ProtectSystem=full` + `ReadWritePaths=` so the run cannot write where the scheduled one cannot."""
    prefix = [
        "systemd-run",
        "--quiet",
        "--wait",
        "--collect",
        "--pipe",
        "--no-ask-password",
        f"--uid={uid}",
        f"--gid={gid}",
        f"--working-directory={working_dir}",
    ]
    if unit_name:
        prefix.append(f"--unit={unit_name}")
    if max_runtime:
        prefix.append(f"--property=RuntimeMaxSec={int(max_runtime)}")
    if read_write:
        prefix += ["--property=ProtectSystem=full", "--property=NoNewPrivileges=true"]
        # Quoted like the unit's own ReadWritePaths=, and `-` so a directory that does not exist is ignored, not fatal.
        prefix.append("--property=ReadWritePaths=" + " ".join(f'"-{path}"' for path in read_write))
    for key in sorted(env):
        if key in ENV_ALLOWED:
            prefix.append(f"--setenv={key}={env[key]}")
    return prefix


def run_bounded(
    runner: Runner, command: list[str], timeout: float, unit_name: str
) -> tuple[subprocess.CompletedProcess[str], bool]:
    """Run `command`; after a client timeout stop the transient unit `unit_name`. The flag says whether the unit is
    known to be gone (always True when the client did not time out), so the caller knows if it may delete what the
    unit was using."""
    proc = runner(command, timeout)
    if proc.returncode != TIMED_OUT:
        return proc, True
    stop = runner(["systemctl", "stop", f"{unit_name}.service"], STOP_TIMEOUT_S)
    return proc, stop.returncode in (0, UNIT_NOT_LOADED)
