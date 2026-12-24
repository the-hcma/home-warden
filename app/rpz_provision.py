"""Verify and provision the unprivileged RPZ fetcher setup (thehcma/home-warden#376, thehcma/home#164).

`rpz-ads-fetch` and `rpz-tif-fetch` run as an unprivileged user that owns the RPZ directory, reloads the recursor
through its control socket and must not be able to rewrite the console scripts it is started through (the check
covers those scripts and every directory above them; the interpreter and the installed package files belong to the
package install, which is root's). This module checks that setup and, as root, brings it into shape. Two modes:

- `--check` (default): read-only. One line per check, `OK`, `FIX` (drift that `--provision` repairs), `FAIL` (needs a
  person), `SKIP` (could not be judged here) or `EXCEPTION` (documented, does not fail), then one summary line,
  `RPZ_PROVISION_SUMMARY ok=N fix=N fail=N skip=N exception=N`, for a script or monitor to read. Exit 1 on any `FIX`
  or `FAIL`. Infra-health runs the same checks in-process (`app.infra_rpz_provision`) and does not parse that line.
- `--provision` (root, idempotent): create the system group and user when missing, set the RPZ directory owner, group,
  mode and setgid bit, and let the recursor read every zone file. It prints what it changed, or `no changes`. The
  recursor setting that opens the control socket to the fetcher group changes a file the recursor owns, so it is only
  reported, and written with `--apply-recursor-config`.

The checks read permission bits and ownership; POSIX ACLs, file capabilities and security modules are not evaluated, so
a host that relies on them should say so with `RPZ_PROVISION_EXCEPTIONS` rather than read an `OK` as proof.

Configuration (a command-line option, else the environment, else the default; the repeatable `--compare` and
`--exception` add to `RPZ_PROVISION_COMPARE` and `RPZ_PROVISION_EXCEPTIONS` instead of replacing them):

- `RPZ_FETCH_USER` / `RPZ_FETCH_GROUP` — the fetcher account (default `rpz-fetch`, group = user).
- `RPZ_RECURSOR_USER` — the account the recursor runs as (default `pdns`); it must be able to read every zone file. With
  `RPZ_RECURSOR_ROOT` a number is taken as a uid and must have an entry in the chroot's passwd (its groups come from
  there); without it the value is an account name.
- `RPZ_RECURSOR_ROOT` — the root directory of a chroot the recursor runs in (`--recursor-root`; unset: the host). The
  recursor user and its groups are then looked up in `<root>/etc/passwd` and `<root>/etc/group`, not in the host's
  accounts, because the same name or number is usually a different account there. The control socket is also inside
  the chroot and `rec_control` is reachable only through a wrapper that needs root, so a failed control-socket check
  is reported as `SKIP` with that reason, not as `FIX` or `FAIL`: that layout cannot be made unprivileged by a setting.
  Likewise a reload command with execute bits set but none for the fetcher (a command kept for root) is a `SKIP` and is
  not run; a missing command, or a file with no execute bit at all, stays a `FAIL`. On a host recursor neither applies.
  The honest options are to keep the fetchers on root, or to give an unprivileged fetcher one narrow sudoers rule for
  the fixed reload command (thehcma/home-warden#395); that is a decision for the operator, not for this check.
- `RPZ_DIR` — the RPZ directory (default: the directory of `RPZ_ADS_PATH` / `RPZ_TIF_PATH`, which must then agree, else
  `/var/lib/pdns-recursor/rpz`).
- `RPZ_DIR_MODE` — its octal mode, setgid included (default `2755`).
- `RPZ_SCRIPTS` — `:`-separated console scripts that must be root-owned and not writable by the fetcher (default
  `rpz-ads-fetch` and `rpz-tif-fetch` beside the running Python).
- `RPZ_REC_CONTROL` — the `rec_control` command (default `rec_control`); `RPZ_SOCKET_DIR` adds `--socket-dir=`.
- `RPZ_RECURSOR_CONF` — the old-style `key=value` recursor configuration file `--apply-recursor-config` edits (unset, or
  a `.yml` / `.yaml` file: only reported).
- `RPZ_PROVISION_HOME` — the served-config checkout the installed-copies check compares against (`--home`).
- `RPZ_PROVISION_COMPARE` — `;`-separated `INSTALLED=REPO_RELATIVE` pairs compared with the copies under `--home`.
- `RPZ_PROVISION_EXCEPTIONS` — `;`-separated `CHECK=reason` pairs: a host that cannot be made unprivileged names the
  checks it cannot satisfy and why; they show as `EXCEPTION` and never fail (a chroot recursor needs none for its
  control socket: see `RPZ_RECURSOR_ROOT`).
"""

from __future__ import annotations

import argparse
import grp
import os
import pwd
import shlex
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CHECK_COMPARE = "installed-copies"
CHECK_FETCHER_USER = "fetcher-user"
CHECK_RPZ_DIR = "rpz-directory"
CHECK_SCRIPTS = "console-scripts"
CHECK_SOCKET = "control-socket"
CHECK_ZONE_FILES = "zone-files-readable"
DEFAULT_DIR = "/var/lib/pdns-recursor/rpz"
DEFAULT_DIR_MODE = 0o2755
DEFAULT_RECURSOR_USER = "pdns"
DEFAULT_USER = "rpz-fetch"
SOCKET_MODE = "0660"
SOCKET_TIMEOUT_SEC = 20.0
STATUS_EXCEPTION = "EXCEPTION"
STATUS_FAIL = "FAIL"
STATUS_FIX = "FIX"
STATUS_OK = "OK"
STATUS_SKIP = "SKIP"
SUMMARY_PREFIX = "RPZ_PROVISION_SUMMARY"


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class Config:
    rpz_dir: Path
    scripts: tuple[Path, ...]
    compare: tuple[tuple[Path, str], ...] = ()
    dir_mode: int = DEFAULT_DIR_MODE
    exceptions: dict[str, str] = field(default_factory=dict)
    feeds: tuple[Path, ...] = ()
    group: str = DEFAULT_USER
    home_dir: Path | None = None
    rec_control: tuple[str, ...] = ("rec_control",)
    recursor_conf: Path | None = None
    recursor_root: Path | None = None
    recursor_user: str = DEFAULT_RECURSOR_USER
    socket_dir: str = ""
    user: str = DEFAULT_USER


@dataclass(frozen=True)
class System:
    """What the checks ask of the host; every part is replaceable so the tests run offline and unprivileged."""

    euid: int
    getgrnam: Callable[[str], Any]
    getgrouplist: Callable[[str, int], list[int]]
    getpwnam: Callable[[str], Any]
    stat: Callable[[Path], os.stat_result]
    run: Callable[..., subprocess.CompletedProcess[str]]
    root_uid: int = 0  # the uid that must own the console scripts and that may run --provision (0 on a real host)
    lstat: Callable[[Path], os.stat_result] = os.lstat
    read_text: Callable[[Path], str] = Path.read_text  # the account files of a chroot (`RPZ_RECURSOR_ROOT`)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rpz-provision",
        description="Verify (default) or provision the unprivileged RPZ fetcher setup.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="read-only check (the default)")
    mode.add_argument("--provision", action="store_true", help="create and repair the setup (root, idempotent)")
    parser.add_argument(
        "--apply-recursor-config",
        action="store_true",
        help="with --provision, write socket-group and socket-mode into RPZ_RECURSOR_CONF (restart the recursor after)",
    )
    parser.add_argument("--home", help="checkout of the served-config repository, for the installed-copies check")
    parser.add_argument("--user", help="fetcher user (RPZ_FETCH_USER)")
    parser.add_argument("--group", help="fetcher group (RPZ_FETCH_GROUP)")
    parser.add_argument("--recursor-root", help="chroot the recursor runs in (RPZ_RECURSOR_ROOT)")
    parser.add_argument("--recursor-user", help="recursor user (RPZ_RECURSOR_USER)")
    parser.add_argument("--rpz-dir", help="RPZ directory (RPZ_DIR)")
    parser.add_argument("--dir-mode", help="octal RPZ directory mode, setgid included (RPZ_DIR_MODE)")
    parser.add_argument("--script", action="append", default=[], help="console script to check (repeatable)")
    parser.add_argument("--rec-control", help="rec_control command (RPZ_REC_CONTROL)")
    parser.add_argument("--socket-dir", help="recursor control-socket directory (RPZ_SOCKET_DIR)")
    parser.add_argument("--recursor-conf", help="recursor configuration file (RPZ_RECURSOR_CONF)")
    parser.add_argument("--compare", action="append", default=[], help="INSTALLED=REPO_RELATIVE (repeatable)")
    parser.add_argument("--exception", action="append", default=[], help="CHECK=reason (repeatable)")
    return parser


def check(config: Config, system: System | None = None) -> list[Check]:
    """Every check in a fixed order; a documented exception turns a problem into `EXCEPTION`."""
    host = system or system_from_os()
    results = [
        _check_fetcher_user(config, host),
        _check_rpz_dir(config, host),
        _check_zone_files(config, host),
        _check_socket(config, host),
        _check_scripts(config, host),
        _check_compare(config),
    ]
    return [_apply_exception(config, result) for result in results]


def check_names() -> tuple[str, ...]:
    """The checks, in the order they run and are reported."""
    return (
        CHECK_FETCHER_USER,
        CHECK_RPZ_DIR,
        CHECK_ZONE_FILES,
        CHECK_SOCKET,
        CHECK_SCRIPTS,
        CHECK_COMPARE,
    )


def config_from_env(
    args: argparse.Namespace, environ: Mapping[str, str] | None = None, *, default_scripts: bool = True
) -> Config:
    """Build the configuration from options, then environment, then defaults; a bad value raises ValueError.

    With `default_scripts` off (the infra-health probe, which runs from another virtualenv than the fetchers) an unset
    `RPZ_SCRIPTS` leaves the console-scripts check out instead of guessing a path.
    """
    env = os.environ if environ is None else environ

    def pick(option: str | None, name: str, default: str = "") -> str:
        return (option or env.get(name, "") or default).strip()

    user = pick(args.user, "RPZ_FETCH_USER", DEFAULT_USER)
    group = pick(args.group, "RPZ_FETCH_GROUP", user)
    feed_dirs = {
        Path(value).parent
        for value in (env.get("RPZ_ADS_PATH", "").strip(), env.get("RPZ_TIF_PATH", "").strip())
        if value
    }
    feeds = tuple(
        Path(value) for value in (env.get("RPZ_ADS_PATH", "").strip(), env.get("RPZ_TIF_PATH", "").strip()) if value
    )
    dir_raw = args.rpz_dir if args.rpz_dir is not None else env.get("RPZ_DIR")
    if len(feed_dirs) > 1 and dir_raw is None:
        raise ValueError("RPZ_ADS_PATH and RPZ_TIF_PATH are in different directories: set RPZ_DIR")
    default_dir = str(next(iter(feed_dirs))) if feed_dirs else DEFAULT_DIR
    if dir_raw is not None and not dir_raw.strip():
        raise ValueError("RPZ_DIR (or --rpz-dir) must not be blank")
    rpz_dir = Path((dir_raw if dir_raw is not None else default_dir).strip())
    if not rpz_dir.is_absolute():
        raise ValueError(f"RPZ_DIR must be an absolute path, got {str(rpz_dir)!r}")
    scripts_raw = ":".join(args.script) if args.script else env.get("RPZ_SCRIPTS", "").strip()
    scripts = tuple(Path(item) for item in scripts_raw.split(":") if item)
    if not scripts and default_scripts:
        scripts = _default_scripts()
    compare = _pairs(";".join([*args.compare, env.get("RPZ_PROVISION_COMPARE", "")]), "compare")
    exceptions = dict(_pairs(";".join([env.get("RPZ_PROVISION_EXCEPTIONS", ""), *args.exception]), "exception"))
    unknown = sorted(set(exceptions) - set(check_names()))
    if unknown:
        raise ValueError(f"exception names no known check: {', '.join(unknown)} (known: {', '.join(check_names())})")
    home_raw = pick(args.home, "RPZ_PROVISION_HOME")
    conf_raw = pick(args.recursor_conf, "RPZ_RECURSOR_CONF")
    root_raw = pick(args.recursor_root, "RPZ_RECURSOR_ROOT")
    if root_raw and not Path(root_raw).is_absolute():
        raise ValueError(f"RPZ_RECURSOR_ROOT must be an absolute path, got {root_raw!r}")
    return Config(
        rpz_dir=rpz_dir,
        scripts=scripts,
        compare=tuple((Path(installed), rel) for installed, rel in compare),
        dir_mode=_octal(pick(args.dir_mode, "RPZ_DIR_MODE", f"{DEFAULT_DIR_MODE:o}")),
        exceptions=exceptions,
        feeds=feeds,
        group=group,
        home_dir=Path(home_raw) if home_raw else None,
        rec_control=tuple(shlex.split(pick(args.rec_control, "RPZ_REC_CONTROL", "rec_control"))),
        recursor_conf=Path(conf_raw) if conf_raw else None,
        recursor_root=Path(root_raw) if root_raw else None,
        recursor_user=pick(args.recursor_user, "RPZ_RECURSOR_USER", DEFAULT_RECURSOR_USER),
        socket_dir=pick(args.socket_dir, "RPZ_SOCKET_DIR"),
        user=user,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        config = config_from_env(args)
    except ValueError as exc:
        print(f"rpz-provision: {exc}", file=sys.stderr)
        return 2
    system = system_from_os()
    if args.apply_recursor_config and config.recursor_root is not None:
        # Refused before anything changes: a partly provisioned host is worse than a refused request.
        print(
            "rpz-provision: --apply-recursor-config is not supported with RPZ_RECURSOR_ROOT (the group name is the "
            "host's, and the chroot's control socket is set up by hand); run --provision without it",
            file=sys.stderr,
        )
        return 2
    if args.provision:
        if system.euid != system.root_uid:
            print("rpz-provision: --provision must run as root", file=sys.stderr)
            return 2
        try:
            lines = provision(config, system, apply_recursor_config=args.apply_recursor_config)
        except (OSError, RuntimeError) as exc:
            print(f"rpz-provision: provisioning failed: {exc}", file=sys.stderr)
            return 2
        for line in lines:
            print(line)
        # A repair that could not be finished is not success, even when nothing else changed.
        return 1 if any(line.startswith("unfinished:") for line in lines) else 0
    results = check(config, system)
    print(render_report(results))
    return 0 if _passed(results) else 1


def provision(config: Config, system: System | None = None, *, apply_recursor_config: bool = False) -> list[str]:
    """Bring the setup into shape (root); the lines say what changed, or `no changes`. Safe to run again."""
    host = system or system_from_os()
    changes: list[str] = []
    notes: list[str] = []
    uid, gid = _provision_identity(config, host, changes)
    dir_fd = _provision_dir(config, host, uid, gid, changes)
    try:
        _provision_zone_files(config, host, changes, notes, dir_fd)
    finally:
        os.close(dir_fd)
    notes.extend(_provision_recursor_conf(config, apply_recursor_config, changes))
    lines = [f"changed: {change}" for change in changes] or ["no changes"]
    return [*lines, *notes]


def render_report(results: list[Check]) -> str:
    lines = [f"{result.status:<9} {result.name}: {result.detail}" for result in results]
    lines.append(summarize(results))
    return "\n".join(lines)


def summarize(results: list[Check]) -> str:
    counts = {status: 0 for status in (STATUS_OK, STATUS_FIX, STATUS_FAIL, STATUS_SKIP, STATUS_EXCEPTION)}
    for result in results:
        counts[result.status] += 1
    parts = " ".join(f"{status.lower()}={counts[status]}" for status in counts)
    return f"{SUMMARY_PREFIX} {parts}"


def system_from_os() -> System:
    return System(
        euid=os.geteuid(),
        getgrnam=grp.getgrnam,
        getgrouplist=os.getgrouplist,
        getpwnam=pwd.getpwnam,
        run=_run_command,
        stat=os.stat,
    )


_MAX_LINK_DEPTH = 8
_NOLOGIN = "/usr/sbin/nologin"


@dataclass(frozen=True)
class _Account:
    """The recursor's account as its own root sees it (see `_chroot_account`)."""

    pw_name: str
    pw_uid: int
    pw_gid: int
    groups: frozenset[int]


@dataclass(frozen=True)
class _ZoneView:
    """What the recursor can reach in the RPZ directory (see `_zone_view`)."""

    blocked: str
    links: list[str]
    unreadable: list[str]
    denied: bool = False
    outside: list[str] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)


def _allows(st: os.stat_result, uid: int, groups: set[int], *, group_bit: int, other_bit: int, owner_bit: int) -> bool:
    """POSIX access: only the first matching class (owner, then group, then other) decides."""
    if st.st_uid == uid:
        return bool(st.st_mode & owner_bit)
    if st.st_gid in groups:
        return bool(st.st_mode & group_bit)
    return bool(st.st_mode & other_bit)


def _ancestor_problem(script: Path, system: System, fetcher_uid: int | None, groups: set[int]) -> str:
    """A directory above the script's own that the fetcher could rewrite (and so swap the directory for another).

    Both the path as configured and the one it resolves to are walked: a symlinked script is reached through the first
    and runs from the second, and a fetcher-writable directory on either route lets it put its own file in place. A
    symlink on the configured route must be root's too, because its owner can replace it. The fetcher must also be able
    to search every directory on the way.
    """
    configured = script.absolute()
    pairs = _route_pairs(configured, system)
    if pairs is None:
        return f"the route to {script} has too many symlink hops (or a loop) to validate"
    for _, link in pairs:
        try:
            link_st = system.lstat(link)
        except OSError:
            continue
        if stat.S_ISLNK(link_st.st_mode) and link_st.st_uid not in (system.root_uid, 0):
            return f"symlink {link} is owned by uid {link_st.st_uid}, want root (its owner can replace it)"
    seen: set[Path] = set()
    hops = [directory for directory, _ in pairs]
    for directory in [*hops, *_resolve(script).parents[1:]]:
        if directory in seen:
            continue
        seen.add(directory)
        try:
            st = system.stat(directory)
        except OSError as exc:
            return f"{directory} unreadable ({exc.strerror or exc})"
        if st.st_uid not in (system.root_uid, 0):
            return f"directory {directory} is owned by uid {st.st_uid}, want root"
        writable = st.st_mode & stat.S_IWOTH or (st.st_mode & stat.S_IWGRP and st.st_gid in groups)
        if writable and not st.st_mode & stat.S_ISVTX:
            return f"directory {directory} is writable by the fetcher ({stat.S_IMODE(st.st_mode):04o})"
        if fetcher_uid is not None and not _allows(
            st, fetcher_uid, groups, group_bit=stat.S_IXGRP, other_bit=stat.S_IXOTH, owner_bit=stat.S_IXUSR
        ):
            return f"directory {directory} cannot be searched by the fetcher ({stat.S_IMODE(st.st_mode):04o})"
    return ""


def _apply_exception(config: Config, result: Check) -> Check:
    reason = config.exceptions.get(result.name)
    if reason is None or result.status == STATUS_OK:
        return result
    return Check(result.name, STATUS_EXCEPTION, f"{result.detail} (documented exception: {reason})")


def _check_compare(config: Config) -> Check:
    if config.home_dir is None and not config.compare:
        return Check(CHECK_COMPARE, STATUS_SKIP, "no checkout path or INSTALLED=REPO_RELATIVE pairs given")
    if config.home_dir is None:
        return Check(
            CHECK_COMPARE, STATUS_FAIL, "INSTALLED=REPO_RELATIVE pairs are given but no checkout path (--home)"
        )
    if not config.compare:
        return Check(
            CHECK_COMPARE,
            STATUS_FAIL,
            f"checkout {config.home_dir} is given but no INSTALLED=REPO_RELATIVE pairs "
            "(--compare, RPZ_PROVISION_COMPARE)",
        )
    problems: list[str] = []
    for installed, rel in config.compare:
        source = config.home_dir / rel
        try:
            have = installed.read_bytes()
        except OSError as exc:
            problems.append(f"{installed} unreadable ({exc.strerror or exc})")
            continue
        try:
            want = source.read_bytes()
        except OSError as exc:
            problems.append(f"{source} unreadable ({exc.strerror or exc})")
            continue
        if have != want:
            problems.append(f"{installed} differs from {rel}")
    if problems:
        return Check(CHECK_COMPARE, STATUS_FAIL, "; ".join(problems))
    return Check(CHECK_COMPARE, STATUS_OK, f"{len(config.compare)} installed file(s) match the checkout")


def _check_feeds(
    config: Config, groups: set[int], recursor: Any, links: list[str], unreadable: list[str]
) -> tuple[list[str], list[str]]:
    """Judge each configured feed file by itself, whatever its name; (those outside the RPZ directory, non-files).

    A feed named with a leading dot is skipped by the directory listing, and a feed in another directory is not in it
    at all, so each configured file is looked at directly. A feed's directory is judged whether or not the feed exists
    yet (the first fetch creates it), and a path that exists but is not a regular file cannot be replaced by the
    fetcher's atomic install.
    """
    outside: list[str] = []
    invalid: list[str] = []
    rpz_dir = _resolve(config.rpz_dir)
    for feed in config.feeds:
        if _resolve(feed.parent) != rpz_dir:
            outside.append(str(feed))
            continue
        try:
            st = feed.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink > 1):
            if feed.name not in links:
                links.append(feed.name)
        elif not stat.S_ISREG(st.st_mode):
            invalid.append(feed.name)
        elif not _allows(
            st, recursor.pw_uid, groups, group_bit=stat.S_IRGRP, other_bit=stat.S_IROTH, owner_bit=stat.S_IRUSR
        ):
            if feed.name not in unreadable:
                unreadable.append(feed.name)
    return outside, invalid


def _check_fetcher_user(config: Config, system: System) -> Check:
    group = _lookup(system.getgrnam, config.group)
    user = _lookup(system.getpwnam, config.user)
    if group is None or user is None:
        missing = []
        if group is None:
            missing.append(f"group {config.group} does not exist")
        if user is None:
            missing.append(f"user {config.user} does not exist")
        return Check(CHECK_FETCHER_USER, STATUS_FIX, "; ".join(missing))
    if user.pw_uid == 0:
        return Check(CHECK_FETCHER_USER, STATUS_FAIL, f"{config.user} is root; the fetchers must not run as root")
    if user.pw_gid != group.gr_gid and config.user not in group.gr_mem:
        return Check(CHECK_FETCHER_USER, STATUS_FIX, f"user {config.user} is not in group {config.group}")
    return Check(
        CHECK_FETCHER_USER,
        STATUS_OK,
        f"{config.user} (uid {user.pw_uid}) is in group {config.group} (gid {group.gr_gid})",
    )


def _check_rpz_dir(config: Config, system: System) -> Check:
    user = _lookup(system.getpwnam, config.user)
    group = _lookup(system.getgrnam, config.group)
    try:
        st = config.rpz_dir.stat()
    except FileNotFoundError:
        return Check(CHECK_RPZ_DIR, STATUS_FIX, f"{config.rpz_dir} does not exist")
    except OSError as exc:
        return Check(CHECK_RPZ_DIR, STATUS_FAIL, f"could not stat {config.rpz_dir}: {exc.strerror or exc}")
    if not stat.S_ISDIR(st.st_mode):
        return Check(CHECK_RPZ_DIR, STATUS_FAIL, f"{config.rpz_dir} is not a directory")
    if user is None or group is None:
        return Check(CHECK_RPZ_DIR, STATUS_FIX, "cannot compare owner and group until the fetcher user exists")
    route = _route_problem(config, system, user)
    if route:
        return Check(CHECK_RPZ_DIR, STATUS_FAIL, route)
    problems: list[str] = []
    if st.st_uid != user.pw_uid:
        problems.append(f"owner is uid {st.st_uid}, want {config.user} ({user.pw_uid})")
    if st.st_gid != group.gr_gid:
        problems.append(f"group is gid {st.st_gid}, want {config.group} ({group.gr_gid})")
    if stat.S_IMODE(st.st_mode) != config.dir_mode:
        problems.append(f"mode is {stat.S_IMODE(st.st_mode):04o}, want {config.dir_mode:04o}")
    if problems:
        return Check(CHECK_RPZ_DIR, STATUS_FIX, f"{config.rpz_dir}: " + "; ".join(problems))
    return Check(CHECK_RPZ_DIR, STATUS_OK, f"{config.rpz_dir} is {config.user}:{config.group} {config.dir_mode:04o}")


def _check_scripts(config: Config, system: System) -> Check:
    if not config.scripts:
        return Check(CHECK_SCRIPTS, STATUS_SKIP, "RPZ_SCRIPTS is unset; the console scripts are not checked here")
    user = _lookup(system.getpwnam, config.user)
    groups = set(system.getgrouplist(config.user, user.pw_gid)) if user is not None else set()
    uid = user.pw_uid if user is not None else None
    problems: list[str] = []
    for script in config.scripts:
        problem = (
            _script_problem(script, "script", system.root_uid, uid, groups)
            or _script_problem(script.parent, "directory", system.root_uid, uid, groups)
            or _script_problem(_resolve(script).parent, "directory", system.root_uid, uid, groups)
            or _ancestor_problem(script, system, uid, groups)
        )
        if problem:
            problems.append(problem)
    if problems:
        return Check(CHECK_SCRIPTS, STATUS_FAIL, "; ".join(problems))
    return Check(CHECK_SCRIPTS, STATUS_OK, f"{len(config.scripts)} script(s) are root-owned and not fetcher-writable")


def _check_socket(config: Config, system: System) -> Check:
    user = _lookup(system.getpwnam, config.user)
    if user is None:
        return Check(CHECK_SOCKET, STATUS_FIX, f"cannot test the control socket until {config.user} exists")
    if system.euid not in (system.root_uid, user.pw_uid):
        return Check(CHECK_SOCKET, STATUS_SKIP, f"needs root or {config.user} to run rec_control as {config.user}")
    argv = [*config.rec_control]
    if config.socket_dir:
        argv.append(f"--socket-dir={config.socket_dir}")
    argv.append("ping")
    groups = system.getgrouplist(config.user, user.pw_gid)
    blocked = _command_problem(config, system, user.pw_uid, set(groups)) if config.recursor_root is not None else ""
    if blocked:
        return Check(
            CHECK_SOCKET,
            STATUS_SKIP,
            f"{blocked}, so the control socket cannot be tested as {config.user}; if the reload command needs "
            "root, keep the fetchers on root or give them one narrow sudoers rule for the fixed reload command",
        )
    try:
        done = system.run(argv, uid=user.pw_uid, gid=user.pw_gid, groups=groups, timeout=SOCKET_TIMEOUT_SEC)
    except FileNotFoundError:
        return Check(CHECK_SOCKET, STATUS_FAIL, f"{argv[0]} not found")
    except subprocess.TimeoutExpired:
        return Check(CHECK_SOCKET, STATUS_FAIL, f"rec_control ping as {config.user} timed out")
    except OSError as exc:
        return Check(CHECK_SOCKET, STATUS_FAIL, f"could not run {argv[0]} as {config.user}: {exc.strerror or exc}")
    if done.returncode == 0:
        return Check(CHECK_SOCKET, STATUS_OK, f"rec_control ping as {config.user} answered")
    reason = _first_line(done.stderr or done.stdout) or f"exit {done.returncode}"
    if config.recursor_root is not None and done.returncode in (126, 127):
        # The shell's "cannot execute" / "not found": the command or what it wraps is broken, not root-only.
        return Check(CHECK_SOCKET, STATUS_FAIL, f"could not run {argv[0]} as {config.user} ({reason})")
    if config.recursor_root is not None:
        return Check(
            CHECK_SOCKET,
            STATUS_SKIP,
            f"the recursor runs in the chroot {config.recursor_root}: its control socket is inside it and reachable "
            f"only through a command that needs root, so a socket group or mode does not help {config.user} "
            f"(rec_control ping as {config.user} failed: {reason}; if that is a wrong command or RPZ_SOCKET_DIR, fix "
            "it; otherwise keep the fetchers on root or give them one narrow sudoers rule for the reload command)",
        )
    # --apply-recursor-config changes socket-group and socket-mode only: it cannot repair a wrong socket directory.
    repairable = (
        config.recursor_conf is not None
        and config.recursor_conf.suffix.lower() not in (".yml", ".yaml")
        and not config.socket_dir
    )
    return Check(
        CHECK_SOCKET,
        STATUS_FIX if repairable else STATUS_FAIL,
        f"rec_control ping as {config.user} failed ({reason}); open the socket to group {config.group}"
        f" ({_socket_hint(config)})",
    )


def _check_zone_files(config: Config, system: System) -> Check:
    recursor = _recursor_account(config, system)
    if recursor is None:
        return Check(CHECK_ZONE_FILES, STATUS_FAIL, _unknown_recursor(config, system))
    view = _zone_view(config, system, recursor)
    if view is None:
        return Check(CHECK_ZONE_FILES, STATUS_FIX, f"{config.rpz_dir} cannot be listed")
    if view.blocked:
        # Only the RPZ directory's own mode is something --provision sets; a parent that blocks the recursor is not.
        resolved_dir = str(_resolve(config.rpz_dir))
        fixable = view.blocked == resolved_dir and _mode_admits(config, system, recursor)
        status = STATUS_FIX if fixable else STATUS_FAIL
        detail = f"{config.recursor_user} cannot search {view.blocked}"
        if view.blocked == resolved_dir and not fixable:
            detail += f"; RPZ_DIR_MODE {config.dir_mode:04o} would not let it in either"
        return Check(CHECK_ZONE_FILES, status, detail)
    if view.denied:
        return Check(
            CHECK_ZONE_FILES,
            STATUS_SKIP,
            f"this account cannot list {config.rpz_dir}; run as root or {config.user} to judge the zone files",
        )
    if view.outside:
        return Check(
            CHECK_ZONE_FILES,
            STATUS_FAIL,
            f"feed file(s) outside {config.rpz_dir}: {', '.join(view.outside)} (the zone check covers only that "
            "directory; set RPZ_DIR to the directory they are in)",
        )
    if view.invalid:
        return Check(
            CHECK_ZONE_FILES,
            STATUS_FAIL,
            f"configured feed path(s) exist but are not regular files: {', '.join(view.invalid)} "
            "(the fetcher's install cannot replace them)",
        )
    if view.links:
        names = ", ".join(view.links)
        return Check(
            CHECK_ZONE_FILES,
            STATUS_FAIL,
            f"symlink or hard link(s) in {config.rpz_dir}: {names} (the fetcher could aim a repair run as root at "
            "another file)",
        )
    if view.unreadable:
        return Check(CHECK_ZONE_FILES, STATUS_FIX, f"{config.recursor_user} cannot read: {', '.join(view.unreadable)}")
    return Check(CHECK_ZONE_FILES, STATUS_OK, f"{config.recursor_user} can read every zone file in {config.rpz_dir}")


def _chroot_account(config: Config, system: System) -> _Account | None:
    """Look the recursor user up in the account files of `RPZ_RECURSOR_ROOT` (a number is a uid); None when absent."""
    root = config.recursor_root
    if root is None:
        return None
    try:
        passwd = _read_account_file(system, root, "passwd").splitlines()
        group = _read_account_file(system, root, "group").splitlines()
    except (OSError, ValueError):  # unreadable, or not text (UnicodeDecodeError is a ValueError)
        return None
    wanted = config.recursor_user
    found: tuple[str, int, int] | None = None
    for line in passwd:
        fields = line.split(":")
        if len(fields) < 4 or not (_digits(fields[2]) and _digits(fields[3])):
            continue
        if (int(fields[2]) == int(wanted)) if _digits(wanted) else (fields[0] == wanted):
            found = (fields[0], int(fields[2]), int(fields[3]))
            break
    if found is None:
        return None  # no entry means unknown groups, and they can change the answer: do not guess
    name, uid, gid = found
    groups = {gid}
    for line in group:
        fields = line.split(":")
        if len(fields) >= 4 and _digits(fields[2]) and name in fields[3].split(","):
            groups.add(int(fields[2]))
    return _Account(name, uid, gid, frozenset(groups))


def _command_problem(config: Config, system: System, uid: int, groups: set[int]) -> str:
    """Why the fetcher cannot even start the reload command (not executable for it), or an empty string."""
    name = config.rec_control[0] if config.rec_control else ""
    if not name:
        return ""
    search = os.environ.get("PATH", "")
    # An empty PATH component is the current directory, and PATH order decides which candidate runs first.
    candidates = [Path(name)] if "/" in name else [Path(d or ".") / name for d in search.split(":")] if search else []
    problem = ""
    for path in candidates:
        try:
            st = system.stat(path)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if _allows(st, uid, groups, group_bit=stat.S_IXGRP, other_bit=stat.S_IXOTH, owner_bit=stat.S_IXUSR):
            return (
                ""  # a later PATH entry is only a fallback when this one cannot be executed, so stop at a runnable one
            )
        if st.st_mode & 0o111 and not problem:
            # Some execute bit is set, just not for the fetcher: a command kept for root. A file with none is a broken
            # install, which running it reports as a failure.
            problem = f"{path} is not executable for {config.user}"
    return problem


def _conf_settings(text: str) -> dict[str, str]:
    settings: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if sep:
            settings[key.strip()] = value.strip()
    return settings


def _default_scripts() -> tuple[Path, ...]:
    bin_dir = Path(sys.executable).parent
    return (bin_dir / "rpz-ads-fetch", bin_dir / "rpz-tif-fetch")


def _digits(text: str) -> bool:
    """Only ASCII digits, at most ten: `str.isdigit` also accepts characters `int` rejects, and `int` caps its input."""
    return text.isascii() and text.isdigit() and len(text) <= 10  # a longer number is no uid and `int` may refuse it


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def _lookup(getter: Callable[[str], Any], name: str) -> Any | None:
    try:
        return getter(name)
    except KeyError:
        return None


def _mode_admits(config: Config, system: System, recursor: Any) -> bool:
    """Would the configured directory owner, group and mode let the recursor search it (what --provision sets)?"""
    user = _lookup(system.getpwnam, config.user)
    group = _lookup(system.getgrnam, config.group)
    if user is None or group is None:
        return True
    expected = os.stat_result((stat.S_IFDIR | config.dir_mode, 0, 0, 1, user.pw_uid, group.gr_gid, 0, 0, 0, 0))
    groups = _recursor_groups(config, system, recursor)
    return _allows(
        expected, recursor.pw_uid, groups, group_bit=stat.S_IXGRP, other_bit=stat.S_IXOTH, owner_bit=stat.S_IXUSR
    )


def _octal(raw: str) -> int:
    try:
        value = int(raw, 8)
    except ValueError as exc:
        raise ValueError(f"RPZ_DIR_MODE must be an octal mode, got {raw!r}") from exc
    if not 0 <= value <= 0o7777:
        raise ValueError(f"RPZ_DIR_MODE must be an octal mode, got {raw!r}")
    if value & 0o700 != 0o700:
        raise ValueError(
            f"RPZ_DIR_MODE {raw!r} must give the owner read, write and search (0700 bits): the fetcher installs files"
        )
    return value


def _pairs(raw: str, what: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for item in raw.split(";"):
        item = item.strip()
        if not item:
            continue
        key, sep, value = item.partition("=")
        if not sep or not key.strip() or not value.strip():
            raise ValueError(f"{what} must be NAME=VALUE, got {item!r}")
        pairs.append((key.strip(), value.strip()))
    return pairs


def _passed(results: list[Check]) -> bool:
    return not any(result.status in (STATUS_FIX, STATUS_FAIL) for result in results)


def _provision_dir(config: Config, system: System, uid: int | None, gid: int | None, changes: list[str]) -> int:
    """Create and set up the RPZ directory; the open descriptor of the directory that was verified and changed.

    The caller keeps working relative to this descriptor and closes it: once the fetcher owns the directory it can
    swap the path for a symlink, so nothing after this may be looked up by path again.
    """
    user = _lookup(system.getpwnam, config.user)
    route = _route_problem(config, system, user)
    if route:
        raise RuntimeError(f"refusing to change {config.rpz_dir}: {route}")
    if not config.rpz_dir.is_dir():
        config.rpz_dir.mkdir(parents=True, exist_ok=True)
        changes.append(f"created {config.rpz_dir}")
    # Change the directory through a descriptor opened without following a link: the path is checked above, and the
    # owner and mode then go to exactly the directory that was opened.
    fd = os.open(_resolve(config.rpz_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if uid is not None and gid is not None and (st.st_uid, st.st_gid) != (uid, gid):
            os.fchown(fd, uid, gid)
            changes.append(f"set {config.rpz_dir} owner to {config.user}:{config.group}")
        if stat.S_IMODE(st.st_mode) != config.dir_mode:
            os.fchmod(fd, config.dir_mode)
            changes.append(f"set {config.rpz_dir} mode to {config.dir_mode:04o}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _provision_identity(config: Config, system: System, changes: list[str]) -> tuple[int | None, int | None]:
    existing = _lookup(system.getpwnam, config.user)
    if existing is not None and existing.pw_uid == 0:
        # Before anything is created or changed, so the message is true.
        raise RuntimeError(f"{config.user} is root; the fetchers must not run as root, so nothing was changed")
    if _lookup(system.getgrnam, config.group) is None:
        _run_checked(system, ["groupadd", "--system", config.group])
        changes.append(f"created group {config.group}")
    if _lookup(system.getpwnam, config.user) is None:
        argv = ["useradd", "--system", "--no-create-home", "--shell", _NOLOGIN, "--gid", config.group, config.user]
        _run_checked(system, argv)
        changes.append(f"created user {config.user}")
    group = _lookup(system.getgrnam, config.group)
    user = _lookup(system.getpwnam, config.user)
    if group is None or user is None:
        return None, None
    if user.pw_uid == 0:
        raise RuntimeError(f"{config.user} is root; the fetchers must not run as root, so nothing was changed")
    if user.pw_gid != group.gr_gid and config.user not in group.gr_mem:
        _run_checked(system, ["usermod", "--append", "--groups", config.group, config.user])
        changes.append(f"added {config.user} to group {config.group}")
    return user.pw_uid, group.gr_gid


def _provision_recursor_conf(config: Config, apply: bool, changes: list[str]) -> list[str]:
    wanted = {"socket-group": config.group, "socket-mode": SOCKET_MODE}
    if config.recursor_root is not None:
        # The group name is the host's: the chroot's group database may lack it or map it to another gid, so the socket
        # setting is never written here (and a retry with --apply-recursor-config would be refused too).
        prefix = "unfinished" if apply else "note"
        return [
            f"{prefix}: --apply-recursor-config is not supported with RPZ_RECURSOR_ROOT; the chroot's control socket "
            "is reachable only through a root-only wrapper, so set it up by hand"
        ]
    if config.recursor_conf is None:
        prefix = "unfinished" if apply else "note"
        return [
            f"{prefix}: RPZ_RECURSOR_CONF is unset; open the recursor control socket to group {config.group} yourself"
        ]
    if config.recursor_conf.suffix.lower() in (".yml", ".yaml"):
        # The `key=value` editor below would append lines a YAML configuration does not understand (or breaks).
        prefix = "unfinished" if apply else "note"
        return [
            f"{prefix}: {config.recursor_conf} is YAML, which rpz-provision does not edit; set the recursor's "
            f"control-socket group to {config.group} and its socket mode to {SOCKET_MODE} there yourself"
        ]
    try:
        text = config.recursor_conf.read_text(encoding="utf-8")
    except FileNotFoundError:
        text = ""
    except OSError as exc:
        # An update that was asked for and cannot be made is unfinished, not a note.
        prefix = "unfinished" if apply else "note"
        return [f"{prefix}: could not read {config.recursor_conf}: {exc.strerror or exc}"]
    current = _conf_settings(text)
    missing = {key: value for key, value in wanted.items() if current.get(key) != value}
    if not missing:
        return []
    wanted_text = ", ".join(f"{key}={value}" for key, value in missing.items())
    if not apply:
        return [f"note: {config.recursor_conf} needs {wanted_text} (run again with --apply-recursor-config)"]
    _write_atomic(config.recursor_conf, _updated_conf(text, missing))
    changes.append(f"set {wanted_text} in {config.recursor_conf}")
    return ["note: restart the recursor for the control-socket setting to take effect"]


def _provision_zone_files(config: Config, system: System, changes: list[str], notes: list[str], dir_fd: int) -> None:
    recursor = _recursor_account(config, system)
    if recursor is None:
        notes.append(f"unfinished: {_unknown_recursor(config, system)}, so zone access was not checked")
        return
    view = _zone_view(config, system, recursor)
    if view is None or view.denied:
        notes.append(f"unfinished: could not inspect the zone files in {config.rpz_dir} (run the check as root)")
    elif view.blocked:
        notes.append(
            f"unfinished: {config.recursor_user} still cannot search {view.blocked}; provisioning cannot fix it"
        )
    elif view.links:
        notes.append(
            f"unfinished: symlink or hard link(s) in {config.rpz_dir} were not changed: {', '.join(view.links)}"
        )
    if view is not None and view.outside:
        notes.append(
            f"unfinished: configured feed(s) outside {config.rpz_dir} were not prepared: {', '.join(view.outside)}"
        )
    if view is not None and view.invalid:
        notes.append(f"unfinished: configured feed path(s) are not regular files: {', '.join(view.invalid)}")
    for name in view.unreadable if view else []:
        path = config.rpz_dir / name
        # The fetcher owns this directory: open each name relative to the directory descriptor that was verified
        # (never by path, which it can swap for a symlink), without following a link it may have put there, and
        # change the mode of the opened file, so a root-run repair can never reach a file outside the directory.
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except OSError as exc:
            notes.append(f"unfinished: could not repair {path}: {exc.strerror or exc} (run the check again)")
            continue
        try:
            st = os.fstat(fd)
            # A hard link to a root-only file looks like a regular file; a zone file has exactly one name.
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                notes.append(f"unfinished: {path} is no longer a plain single-name file and was not changed")
                continue
            os.fchmod(fd, stat.S_IMODE(st.st_mode) | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        finally:
            os.close(fd)
        changes.append(f"made {path} readable")


def _read_account_file(system: System, root: Path, name: str) -> str:
    """Read `<root>/etc/<name>`, refusing a symlinked file or `etc`: host and chroot would resolve it differently."""
    path = root / "etc" / name
    for part in (root / "etc", path):
        try:
            linked = stat.S_ISLNK(system.lstat(part).st_mode)
        except OSError:
            linked = False  # missing is reported by the read itself
        if linked:
            raise OSError(f"{part} is a symlink, which is not followed (the chroot would resolve it differently)")
    return system.read_text(path)


def _recursor_account(config: Config, system: System) -> Any | None:
    """The recursor's account: from the chroot's files when `RPZ_RECURSOR_ROOT` is set, else from the host."""
    if config.recursor_root is not None:
        return _chroot_account(config, system)
    return _lookup(system.getpwnam, config.recursor_user)


def _recursor_groups(config: Config, system: System, recursor: Any) -> set[int]:
    groups = getattr(recursor, "groups", None)
    if groups is not None:
        return set(groups)
    return set(system.getgrouplist(config.recursor_user, recursor.pw_gid))


def _resolve(path: Path) -> Path:
    """`path.resolve()`, or the absolute path when it cannot be resolved (a symlink loop raises RuntimeError)."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path.absolute()


def _route_directories(path: Path, system: System) -> list[Path] | None:
    """Every directory a walk of `path` passes through, each symlink hop included; None past the hop limit."""
    pairs = _route_pairs(path, system)
    if pairs is None:
        return None
    return [directory for directory, _ in pairs]


def _route_pairs(path: Path, system: System, depth: int = 0) -> list[tuple[Path, Path]] | None:
    """(directory, next component) for each step of a walk of `path`, following every symlink the way the kernel does.

    A symlink is expanded where it stands, so a link that sits in a directory the fetcher can write, or that points
    through one, is seen. None when links nest deeper than eight levels (or loop): such a route is not validated.
    """
    if depth > _MAX_LINK_DEPTH:
        return None
    pairs: list[tuple[Path, Path]] = []
    current = Path(path.anchor)
    for part in path.parts[1:]:
        child = current / part
        pairs.append((current, child))
        try:
            st = system.lstat(child)
        except OSError:
            current = child
            continue
        if not stat.S_ISLNK(st.st_mode):
            current = child
            continue
        try:
            target = Path(os.readlink(child))
        except OSError:
            return None
        if not target.is_absolute():
            target = current / target
        expanded = _route_pairs(target, system, depth + 1)
        if expanded is None:
            return None
        pairs.extend(expanded)
        current = _resolve(target)
    return pairs


def _route_problem(config: Config, system: System, user: Any) -> str:
    """A directory on the way to the RPZ directory that the fetcher could rewrite (and so swap it for another).

    The route is walked step by step, through every symlink on the configured path and in each link's target, and then
    the fully resolved path as well. A directory the fetcher owns is refused outright (it can chmod it). A sticky bit
    stops the fetcher replacing entries it does not own, not an entry it owns: the next component counts as protected
    only when the fetcher does not own it (read without following a link, since a link's own owner decides who may
    replace it). The fetcher must also be able to search each directory.
    """
    groups = set(system.getgrouplist(config.user, user.pw_gid)) if user is not None else set()
    configured = _route_pairs(config.rpz_dir.absolute(), system)
    if configured is None:
        return f"the route to {config.rpz_dir} has too many symlink hops (or a loop) to validate"
    resolved = _resolve(config.rpz_dir)
    chain = [*reversed(resolved.parents), resolved]
    seen: set[tuple[Path, Path]] = set()
    for directory, child in [*configured, *zip(chain, chain[1:], strict=False)]:
        if (directory, child) in seen:
            continue
        seen.add((directory, child))
        try:
            st = system.stat(directory)
        except OSError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        if user is not None and not _allows(
            st, user.pw_uid, groups, group_bit=stat.S_IXGRP, other_bit=stat.S_IXOTH, owner_bit=stat.S_IXUSR
        ):
            return (
                f"directory {directory} on the way to the RPZ directory cannot be searched by the fetcher ({mode:04o})"
            )
        owned = user is not None and st.st_uid == user.pw_uid
        if owned:
            # Its owner can chmod it writable (and replace the RPZ directory) whatever its mode is right now.
            return f"directory {directory} on the way to the RPZ directory is owned by the fetcher ({mode:04o})"
        if st.st_mode & stat.S_ISVTX and _sticky_protects(system, child, user):
            continue
        by_group = st.st_mode & stat.S_IWGRP and st.st_gid in groups
        if by_group or st.st_mode & stat.S_IWOTH:
            return f"directory {directory} on the way to the RPZ directory is writable by the fetcher ({mode:04o})"
    return ""


def _run_checked(system: System, argv: list[str]) -> None:
    done = system.run(argv, uid=None, gid=None, groups=None, timeout=60.0)
    if done.returncode != 0:
        detail = _first_line(done.stderr or done.stdout) or f"exit {done.returncode}"
        raise RuntimeError(f"{' '.join(argv)} failed: {detail}")


def _run_command(
    argv: list[str], *, uid: int | None, gid: int | None, groups: list[int] | None, timeout: float
) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, Any] = {}
    if uid is not None and uid != os.geteuid():
        kwargs.update(user=uid, group=gid, extra_groups=groups)
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, **kwargs)


def _script_problem(path: Path, kind: str, root_uid: int, fetcher_uid: int | None, groups: set[int]) -> str:
    try:
        st = path.stat()
    except OSError as exc:
        return f"{path} unreadable ({exc.strerror or exc})"
    if kind == "script" and not stat.S_ISREG(st.st_mode):
        return f"script {path} is not a regular file"
    if kind != "script" and not stat.S_ISDIR(st.st_mode):
        return f"{kind} {path} is not a directory"
    if st.st_uid != root_uid:
        return f"{kind} {path} is owned by uid {st.st_uid}, want root"
    if st.st_mode & stat.S_IWOTH or (st.st_mode & stat.S_IWGRP and st.st_gid in groups):
        return f"{kind} {path} is writable by the fetcher ({stat.S_IMODE(st.st_mode):04o})"
    if fetcher_uid is not None:
        runs = _allows(st, fetcher_uid, groups, group_bit=stat.S_IXGRP, other_bit=stat.S_IXOTH, owner_bit=stat.S_IXUSR)
        reads = _allows(st, fetcher_uid, groups, group_bit=stat.S_IRGRP, other_bit=stat.S_IROTH, owner_bit=stat.S_IRUSR)
        if kind == "script" and not (runs and reads):
            return f"script {path} cannot be read and run by the fetcher ({stat.S_IMODE(st.st_mode):04o})"
        if kind != "script" and not runs:
            return f"{kind} {path} cannot be searched by the fetcher ({stat.S_IMODE(st.st_mode):04o})"
    return ""


def _socket_hint(config: Config) -> str:
    """How to open the control socket: the command, when it can write the setting; otherwise what to do by hand."""
    conf = config.recursor_conf
    if config.socket_dir:
        return f"RPZ_SOCKET_DIR is {config.socket_dir}: check that the recursor really listens there"
    if conf is not None and conf.suffix.lower() not in (".yml", ".yaml"):
        return "--provision --apply-recursor-config"
    reason = "unset" if conf is None else "a YAML file"
    return f"RPZ_RECURSOR_CONF is {reason}, so set the recursor's control-socket group and mode yourself"


def _sticky_protects(system: System, child: Path, user: Any) -> bool:
    """Does a sticky parent stop the fetcher replacing `child`? Only if it exists and the fetcher does not own it."""
    try:
        child_st = system.lstat(child)
    except FileNotFoundError:
        # Not created yet: in a sticky directory the fetcher can still create it first (even as a symlink) and so
        # decide where root's mkdir and repairs land, so an absent child is not protected.
        return False
    except OSError:
        return False
    return not (user is not None and child_st.st_uid == user.pw_uid)


def _unknown_recursor(config: Config, system: System) -> str:
    """Why `_recursor_account` found no account: no such user, or (in a chroot) account files that cannot be read."""
    root = config.recursor_root
    if root is None:
        return f"recursor user {config.recursor_user} does not exist"
    for name in ("passwd", "group"):
        try:
            _read_account_file(system, root, name)
        except (OSError, ValueError) as exc:
            why = getattr(exc, "strerror", None) or exc
            return f"cannot read {root}/etc/{name} to look up recursor user {config.recursor_user} ({why})"
    return f"recursor user {config.recursor_user} does not exist in {root}/etc/passwd"


def _updated_conf(text: str, wanted: dict[str, str]) -> str:
    """`text` with each wanted key set once: the first line is rewritten, later duplicates (which would win) dropped."""
    written: set[str] = set()
    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        key = stripped.partition("=")[0].strip()
        if stripped.startswith("#") or "=" not in stripped or key not in wanted:
            lines.append(raw)
        elif key not in written:
            lines.append(f"{key}={wanted[key]}")
            written.add(key)
    lines.extend(f"{key}={value}" for key, value in wanted.items() if key not in written)
    return "\n".join(lines) + "\n"


def _write_atomic(path: Path, text: str) -> None:
    """Replace `path` atomically, keeping its mode, owner and group (the recursor must still read its own config)."""
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        if path.exists():
            st = path.stat()
            os.chmod(tmp_name, stat.S_IMODE(st.st_mode))
            os.chown(tmp_name, st.st_uid, st.st_gid)
        else:
            # A new file would keep mkstemp's 0600; the recursor reads its configuration as another user.
            os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _zone_view(config: Config, system: System, recursor: Any) -> _ZoneView | None:
    """What the recursor can reach in the RPZ directory; None when the directory cannot be listed."""
    groups = _recursor_groups(config, system, recursor)
    blocked = ""
    seen: set[Path] = set()
    # The recursor reaches the directory by the path it is configured with, which may be a symlink, through every hop
    # of it, and the fully resolved path is the one it ends up in: all of them must be searchable.
    hops = _route_directories(config.rpz_dir.absolute(), system)
    resolved = _resolve(config.rpz_dir)
    roots = {config.recursor_root.absolute(), _resolve(config.recursor_root)} if config.recursor_root else set()
    # Only a route inside the chroot starts at its root: the host directories above the root are then not on the path.
    routes = (config.rpz_dir.absolute(), resolved)  # as configured (maybe through a link) and fully resolved
    inside = [root for root in roots if any(route == root or root in route.parents for route in routes)]
    for directory in [*(hops or []), *reversed(resolved.parents), resolved]:
        if directory in seen:
            continue
        if directory not in roots and any(directory in root.parents for root in inside):
            continue  # the recursor starts inside the root: what is above it is not on its path, the root itself is
        seen.add(directory)
        try:
            st = system.stat(directory)
        except OSError:
            return None
        if not _allows(
            st, recursor.pw_uid, groups, group_bit=stat.S_IXGRP, other_bit=stat.S_IXOTH, owner_bit=stat.S_IXUSR
        ):
            blocked = str(directory)
            break
    try:
        names = sorted(entry.name for entry in config.rpz_dir.iterdir())
    except PermissionError:
        return _ZoneView(blocked=blocked, links=[], unreadable=[], denied=True)
    except OSError:
        return None
    links: list[str] = []
    unreadable: list[str] = []
    for name in names:
        if name.startswith("."):
            continue  # the fetcher's in-progress temp and state files, which it creates and renames at will
        try:
            st = (config.rpz_dir / name).lstat()
        except FileNotFoundError:
            continue  # gone since the listing: the fetcher replaced it
        except OSError:
            # Present but not inspectable from here (this account cannot search the directory): do not call it fine.
            return _ZoneView(blocked=blocked, links=links, unreadable=unreadable, denied=True)
        if stat.S_ISLNK(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink > 1):
            links.append(name)
        elif stat.S_ISREG(st.st_mode) and not _allows(
            st, recursor.pw_uid, groups, group_bit=stat.S_IRGRP, other_bit=stat.S_IROTH, owner_bit=stat.S_IRUSR
        ):
            unreadable.append(name)
    outside, invalid = _check_feeds(config, groups, recursor, links, unreadable)
    return _ZoneView(blocked=blocked, links=links, unreadable=unreadable, outside=outside, invalid=invalid)
