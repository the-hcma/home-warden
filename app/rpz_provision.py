"""Verify and provision the unprivileged RPZ fetcher setup (thehcma/home-warden#376, thehcma/home#164).

`rpz-ads-fetch` and `rpz-tif-fetch` run as an unprivileged user that owns the RPZ directory, reloads the recursor
through its control socket and must not be able to change the code it runs. This module checks that setup and, as
root, brings it into shape. Two modes:

- `--check` (default): read-only. One line per check, `OK`, `FIX` (drift that `--provision` repairs), `FAIL` (needs a
  person), `SKIP` (could not be judged here) or `EXCEPTION` (documented, does not fail), then one summary line,
  `RPZ_PROVISION_SUMMARY ok=N fix=N fail=N skip=N exception=N`, which infra-health parses. Exit 1 on any `FIX` or
  `FAIL`.
- `--provision` (root, idempotent): create the system group and user when missing, set the RPZ directory owner, group,
  mode and setgid bit, and let the recursor read every zone file. It prints what it changed, or `no changes`. The
  recursor setting that opens the control socket to the fetcher group changes a file the recursor owns, so it is only
  reported, and written with `--apply-recursor-config`.

Configuration (command-line option, else environment, else default):

- `RPZ_FETCH_USER` / `RPZ_FETCH_GROUP` — the fetcher account (default `rpz-fetch`, group = user).
- `RPZ_RECURSOR_USER` — the account the recursor runs as (default `pdns`); it must be able to read every zone file.
- `RPZ_DIR` — the RPZ directory (default: the parent of `RPZ_ADS_PATH`, else `/var/lib/pdns-recursor/rpz`).
- `RPZ_DIR_MODE` — its octal mode, setgid included (default `2755`).
- `RPZ_SCRIPTS` — `:`-separated console scripts that must be root-owned and not writable by the fetcher (default
  `rpz-ads-fetch` and `rpz-tif-fetch` beside the running Python).
- `RPZ_REC_CONTROL` — the `rec_control` command (default `rec_control`); `RPZ_SOCKET_DIR` adds `--socket-dir=`.
- `RPZ_RECURSOR_CONF` — the recursor configuration file `--apply-recursor-config` edits (unset: only reported).
- `RPZ_PROVISION_COMPARE` — `;`-separated `INSTALLED=REPO_RELATIVE` pairs compared with the copies under `--home`.
- `RPZ_PROVISION_EXCEPTIONS` — `;`-separated `CHECK=reason` pairs: a host that cannot be made unprivileged (the arm64
  chroot recursor) names the checks it cannot satisfy and why; they show as `EXCEPTION` and never fail.
"""

from __future__ import annotations

import argparse
import grp
import os
import pwd
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CHECK_COMPARE = "installed-copies"
CHECK_FETCHER_USER = "fetcher-user"
CHECK_RPZ_DIR = "rpz-directory"
CHECK_SCRIPTS = "console-scripts"
CHECK_SOCKET = "control-socket"
CHECK_ZONE_FILES = "zone-files-readable"

CHECK_NAMES = (
    CHECK_FETCHER_USER,
    CHECK_RPZ_DIR,
    CHECK_ZONE_FILES,
    CHECK_SOCKET,
    CHECK_SCRIPTS,
    CHECK_COMPARE,
)

DEFAULT_DIR = "/var/lib/pdns-recursor/rpz"
DEFAULT_DIR_MODE = 0o2755
DEFAULT_RECURSOR_USER = "pdns"
DEFAULT_USER = "rpz-fetch"
SOCKET_MODE = "0660"
SOCKET_TIMEOUT_SEC = 20.0
SUMMARY_PREFIX = "RPZ_PROVISION_SUMMARY"

STATUS_EXCEPTION = "EXCEPTION"
STATUS_FAIL = "FAIL"
STATUS_FIX = "FIX"
STATUS_OK = "OK"
STATUS_SKIP = "SKIP"

_NOLOGIN = "/usr/sbin/nologin"
_WRITE_BITS = stat.S_IWGRP | stat.S_IWOTH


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
    group: str = DEFAULT_USER
    home_dir: Path | None = None
    rec_control: tuple[str, ...] = ("rec_control",)
    recursor_conf: Path | None = None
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
    run: Callable[..., subprocess.CompletedProcess[str]]
    root_uid: int = 0  # the uid that must own the console scripts and that may run --provision (0 on a real host)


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


def config_from_env(args: argparse.Namespace, environ: dict[str, str] | None = None) -> Config:
    """Build the configuration from options, then environment, then defaults; a bad value raises ValueError."""
    env = os.environ if environ is None else environ

    def pick(option: str | None, name: str, default: str = "") -> str:
        return (option or env.get(name, "") or default).strip()

    user = pick(args.user, "RPZ_FETCH_USER", DEFAULT_USER)
    group = pick(args.group, "RPZ_FETCH_GROUP", user)
    ads_path = env.get("RPZ_ADS_PATH", "").strip()
    default_dir = str(Path(ads_path).parent) if ads_path else DEFAULT_DIR
    scripts_raw = ":".join(args.script) if args.script else env.get("RPZ_SCRIPTS", "").strip()
    scripts = tuple(Path(item) for item in scripts_raw.split(":") if item) or _default_scripts()
    compare = _pairs(";".join([*args.compare, env.get("RPZ_PROVISION_COMPARE", "")]), "compare")
    exceptions = dict(_pairs(";".join([env.get("RPZ_PROVISION_EXCEPTIONS", ""), *args.exception]), "exception"))
    unknown = sorted(set(exceptions) - set(CHECK_NAMES))
    if unknown:
        raise ValueError(f"exception names no known check: {', '.join(unknown)} (known: {', '.join(CHECK_NAMES)})")
    home_raw = pick(args.home, "RPZ_PROVISION_HOME")
    conf_raw = pick(args.recursor_conf, "RPZ_RECURSOR_CONF")
    return Config(
        rpz_dir=Path(pick(args.rpz_dir, "RPZ_DIR", default_dir)),
        scripts=scripts,
        compare=tuple((Path(installed), rel) for installed, rel in compare),
        dir_mode=_octal(pick(args.dir_mode, "RPZ_DIR_MODE", f"{DEFAULT_DIR_MODE:o}")),
        exceptions=exceptions,
        group=group,
        home_dir=Path(home_raw) if home_raw else None,
        rec_control=tuple(shlex.split(pick(args.rec_control, "RPZ_REC_CONTROL", "rec_control"))),
        recursor_conf=Path(conf_raw) if conf_raw else None,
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
    if args.provision:
        if system.euid != system.root_uid:
            print("rpz-provision: --provision must run as root", file=sys.stderr)
            return 2
        for line in provision(config, system, apply_recursor_config=args.apply_recursor_config):
            print(line)
        return 0
    results = check(config, system)
    print(render_report(results))
    return 0 if _passed(results) else 1


def provision(config: Config, system: System | None = None, *, apply_recursor_config: bool = False) -> list[str]:
    """Bring the setup into shape (root); the lines say what changed, or `no changes`. Safe to run again."""
    host = system or system_from_os()
    changes: list[str] = []
    uid, gid = _provision_identity(config, host, changes)
    _provision_dir(config, uid, gid, changes)
    _provision_zone_files(config, host, changes)
    notes = _provision_recursor_conf(config, apply_recursor_config, changes)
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
    )


def _allows(st: os.stat_result, uid: int, groups: set[int], *, read_bit: int, group_bit: int, owner_bit: int) -> bool:
    if st.st_uid == uid and st.st_mode & owner_bit:
        return True
    if st.st_gid in groups and st.st_mode & group_bit:
        return True
    return bool(st.st_mode & read_bit)


def _apply_exception(config: Config, result: Check) -> Check:
    reason = config.exceptions.get(result.name)
    if reason is None or result.status in (STATUS_OK, STATUS_SKIP):
        return result
    return Check(result.name, STATUS_EXCEPTION, f"{result.detail} (documented exception: {reason})")


def _check_compare(config: Config) -> Check:
    if config.home_dir is None or not config.compare:
        return Check(CHECK_COMPARE, STATUS_SKIP, "no checkout path or INSTALLED=REPO_RELATIVE pairs given")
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
    user = _lookup(system.getpwnam, config.user)
    groups = set(system.getgrouplist(config.user, user.pw_gid)) if user is not None else set()
    problems: list[str] = []
    for script in config.scripts:
        for path, kind in ((script, "script"), (script.parent, "directory")):
            problem = _script_problem(path, kind, system.root_uid, groups)
            if problem:
                problems.append(problem)
                break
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
    try:
        done = system.run(argv, uid=user.pw_uid, gid=user.pw_gid, groups=groups, timeout=SOCKET_TIMEOUT_SEC)
    except FileNotFoundError:
        return Check(CHECK_SOCKET, STATUS_FAIL, f"{argv[0]} not found")
    except subprocess.TimeoutExpired:
        return Check(CHECK_SOCKET, STATUS_FAIL, f"rec_control ping as {config.user} timed out")
    if done.returncode == 0:
        return Check(CHECK_SOCKET, STATUS_OK, f"rec_control ping as {config.user} answered")
    reason = _first_line(done.stderr or done.stdout) or f"exit {done.returncode}"
    return Check(
        CHECK_SOCKET,
        STATUS_FIX,
        f"rec_control ping as {config.user} failed ({reason}); open the socket to group {config.group} "
        "(--provision --apply-recursor-config)",
    )


def _check_zone_files(config: Config, system: System) -> Check:
    recursor = _lookup(system.getpwnam, config.recursor_user)
    if recursor is None:
        return Check(CHECK_ZONE_FILES, STATUS_FAIL, f"recursor user {config.recursor_user} does not exist")
    view = _zone_readability(config, system, recursor)
    if view is None:
        return Check(CHECK_ZONE_FILES, STATUS_FIX, f"{config.rpz_dir} cannot be listed")
    searchable, unreadable = view
    if not searchable:
        return Check(CHECK_ZONE_FILES, STATUS_FIX, f"{config.recursor_user} cannot enter {config.rpz_dir}")
    if unreadable:
        return Check(CHECK_ZONE_FILES, STATUS_FIX, f"{config.recursor_user} cannot read: {', '.join(unreadable)}")
    return Check(CHECK_ZONE_FILES, STATUS_OK, f"{config.recursor_user} can read every zone file in {config.rpz_dir}")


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


def _octal(raw: str) -> int:
    try:
        value = int(raw, 8)
    except ValueError as exc:
        raise ValueError(f"RPZ_DIR_MODE must be an octal mode, got {raw!r}") from exc
    if not 0 <= value <= 0o7777:
        raise ValueError(f"RPZ_DIR_MODE must be an octal mode, got {raw!r}")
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


def _provision_dir(config: Config, uid: int | None, gid: int | None, changes: list[str]) -> None:
    if not config.rpz_dir.is_dir():
        config.rpz_dir.mkdir(parents=True, exist_ok=True)
        changes.append(f"created {config.rpz_dir}")
    st = config.rpz_dir.stat()
    if uid is not None and gid is not None and (st.st_uid, st.st_gid) != (uid, gid):
        os.chown(config.rpz_dir, uid, gid)
        changes.append(f"set {config.rpz_dir} owner to {config.user}:{config.group}")
    if stat.S_IMODE(st.st_mode) != config.dir_mode:
        os.chmod(config.rpz_dir, config.dir_mode)
        changes.append(f"set {config.rpz_dir} mode to {config.dir_mode:04o}")


def _provision_identity(config: Config, system: System, changes: list[str]) -> tuple[int | None, int | None]:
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
    if user.pw_gid != group.gr_gid and config.user not in group.gr_mem:
        _run_checked(system, ["usermod", "--append", "--groups", config.group, config.user])
        changes.append(f"added {config.user} to group {config.group}")
    return user.pw_uid, group.gr_gid


def _provision_recursor_conf(config: Config, apply: bool, changes: list[str]) -> list[str]:
    wanted = {"socket-group": config.group, "socket-mode": SOCKET_MODE}
    if config.recursor_conf is None:
        return [f"note: RPZ_RECURSOR_CONF is unset; open the recursor control socket to group {config.group} yourself"]
    try:
        text = config.recursor_conf.read_text(encoding="utf-8")
    except FileNotFoundError:
        text = ""
    except OSError as exc:
        return [f"note: could not read {config.recursor_conf}: {exc.strerror or exc}"]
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


def _provision_zone_files(config: Config, system: System, changes: list[str]) -> None:
    recursor = _lookup(system.getpwnam, config.recursor_user)
    if recursor is None:
        return
    view = _zone_readability(config, system, recursor)
    for name in view[1] if view else []:
        path = config.rpz_dir / name
        os.chmod(path, stat.S_IMODE(path.stat().st_mode) | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        changes.append(f"made {path} readable")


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


def _script_problem(path: Path, kind: str, root_uid: int, groups: set[int]) -> str:
    try:
        st = path.stat()
    except OSError as exc:
        return f"{path} unreadable ({exc.strerror or exc})"
    if st.st_uid != root_uid:
        return f"{kind} {path} is owned by uid {st.st_uid}, want root"
    if st.st_mode & stat.S_IWOTH or (st.st_mode & stat.S_IWGRP and st.st_gid in groups):
        return f"{kind} {path} is writable by the fetcher ({stat.S_IMODE(st.st_mode):04o})"
    return ""


def _updated_conf(text: str, wanted: dict[str, str]) -> str:
    pending = dict(wanted)
    lines: list[str] = []
    for raw in text.splitlines():
        key = raw.strip().partition("=")[0].strip()
        if not raw.strip().startswith("#") and key in pending and "=" in raw:
            lines.append(f"{key}={pending.pop(key)}")
        else:
            lines.append(raw)
    lines.extend(f"{key}={value}" for key, value in pending.items())
    return "\n".join(lines) + "\n"


def _write_atomic(path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        if path.exists():
            shutil.copymode(path, tmp_name)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _zone_readability(config: Config, system: System, recursor: Any) -> tuple[bool, list[str]] | None:
    """(can the recursor search the directory, zone files it cannot read); None when the directory cannot be listed."""
    groups = set(system.getgrouplist(config.recursor_user, recursor.pw_gid))
    try:
        dir_stat = config.rpz_dir.stat()
        entries = sorted(entry for entry in config.rpz_dir.iterdir() if entry.is_file())
    except OSError:
        return None
    searchable = _allows(
        dir_stat, recursor.pw_uid, groups, read_bit=stat.S_IXOTH, group_bit=stat.S_IXGRP, owner_bit=stat.S_IXUSR
    )
    unreadable = [
        entry.name
        for entry in entries
        if not _allows(
            entry.stat(), recursor.pw_uid, groups, read_bit=stat.S_IROTH, group_bit=stat.S_IRGRP, owner_bit=stat.S_IRUSR
        )
    ]
    return searchable, unreadable
