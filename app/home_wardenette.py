"""home-wardenette: keep a host's checkout of its configuration repository current, check that what the services will read is
exactly the merged repository, and apply what changed.

  home-wardenette --pull     fetch and fast-forward the checkout (what the puller's timer does; the only mode that needs the
                             repository credential, so it runs as the puller's user and the other modes never get it)
  home-wardenette --check    one report-only run: changes nothing on the services
  home-wardenette --apply    one run that also applies what changed: DNS reload, DHCP restart, Postfix reload (what the root
                             timer runs)
  home-wardenette --status   show the gate's state; changes nothing (with --pull: the puller's state)
  home-wardenette --report   run this host's declared local checks and send the report to home-warden
  home-wardenette --heartbeat PATH -- COMMAND   run a cron job and touch PATH only when it exits 0 (for a file-fresh check)

The change gate: --pull is phase 1, --check phase 2, --apply phase 3.

--pull: fetch first, then `merge --ff-only`, so a diverged or dirty checkout fails loudly and the fetch still records what
upstream is. One NOTE or ERROR line per run. When runs have failed continuously for HOME_WARDENETTE_PULL_STALE_AFTER seconds
(GitHub unreachable, deploy key revoked, checkout diverged, checkout or git directory missing), one mail goes to root, once per
outage; a success clears it. A run that finds the lock held is not a failure. The one thing it cannot see is an unwritable state
directory (the outage start is kept there): that shows as ERROR HOME_WARDENETTE_PULL_STATE_UNWRITABLE and a failed unit. Git is
pointed at the pinned git directory and never follows the `.git` file inside the checkout, because the checkout is on an NFS
export other hosts can write to: a rewritten `.git` file could otherwise make git run hooks or a core.sshCommand of someone
else's choosing as the puller's user. Hooks and fsmonitor are off.
Before the fetch, a *.lock file in the git directory (or under refs/) older than HOME_WARDENETTE_PULL_STALE_LOCK_AFTER is removed when no
git process runs on the host: a git killed mid-write leaves one, and every later pull then fails until it is deleted. One NOTE per file, or one STALE_LOCK_KEPT
NOTE when a git process (or an unreadable process list) keeps them.

Per run, under the shared repo lock then the mode's state lock, every external command with a timeout:
  1. HEAD of the checkout must equal its upstream (the puller only fast-forwards; a local commit is refused).
  2. Work out which areas changed since the last confirmed commit: dns/, dhcp/ and this host's Postfix directory (postfix/<host>/).
  3. Snapshot: every file of those areas is read from the mirror, hashed against the blob id in the git tree of HEAD, and the
     bytes that were hashed are written to a root-private temporary directory. A file that is missing, differs or is
     reached through a symlink, or a path the evaluation base still had that HEAD deleted but the mirror still holds, is
     retried next cycle and becomes a problem only after a grace period (timed from when that mirror mismatch began, not
     from an earlier unrelated failure of the same HEAD). Untracked leftovers (for example a postmap `.db`) are not that
     signal. Steps 4 and 5 run from the snapshot only (python -I -B with a fresh bytecode cache), so what the rsync leaves
     behind or swaps in later cannot reach a validator. Isolated mode omits the script directory from sys.path: validators
     must not rely on implicit same-dir imports (third-party deps such as PyYAML come from this interpreter; a sibling helper
     must load by absolute path via importlib — #328 finding 18).
  4. Validate the snapshot: validate-zones (DNS), validate-dhcp (DHCP, which also reads dns/zones.yml), `postconf -n`
     (read-only: `postfix check` can create directories) on a copy of /etc/postfix with the verified Postfix files laid over it.
  5. DNS only: check-live-dns against the running authoritative server. A mismatch means the reload has not happened
     yet; it is a problem only after a grace period.
  6. --apply only: apply the changed areas, one at a time, in the order DNS, DHCP, Postfix, and verify each:
       dns      pdns_control reload, rediscover, purge (through the wrapper in HOME_WARDENETTE_CHROOT_EXEC when one is set), then check-live-dns must report 0 mismatches
       dhcp     systemctl restart isc-dhcp-server, then the unit must stay active
       postfix  stage live /etc/postfix overlaid with the verified tree, `postfix -c` check that stage, refuse to reload
                        unless each tracked file already matches under the live config directory, systemctl reload postfix
                        (a reload, not a restart: inet_interfaces and inet_protocols changes need a restart by hand), then
                        `postfix status` must report the master running
     DNS is also applied when its files did not change but the running server is behind them. After each successful DNS/DHCP
     apply the area is hashed against HEAD again before it is stamped applied: a mirror that moved during the reload leaves the
     commit pending so HEAD cannot be confirmed for B after C was what the restart may have loaded (#328 finding 1 — narrowed:
     the service can still have read C during the reload with only a pending NOTE; Postfix is not re-hashed against the mirror
     because it reloads from the already-verified live /etc/postfix). An area that was applied stays applied for this commit, so
     a retry only repeats what failed; after HOME_WARDENETTE_APPLY_TRIES attempts it stops and mails.
     The first --apply run on a host with no confirmed commit only records HEAD (HOME_WARDENETTE_BASELINE): it never restarts
     services to catch up with history. Only the dns/, dhcp/ and Postfix areas are applied: nothing under hosts/ or elsewhere is.
  7. Everything passed (and, with --apply, was applied and verified): HEAD is recorded as confirmed.
A problem mails root once per commit and problem code; an apply mails root once with what was applied.
`touch STATE/HOLD` pauses the gate.

Settings come from the environment. The ones marked (required) have no default, because where the repository lives is a
fact of the host:
  HOME_WARDENETTE_GIT_DIR      (required)  the puller's git directory; the gate only reads it
  HOME_WARDENETTE_MIRROR       (required)  the mirror of the work tree that the services read
  HOME_WARDENETTE_STATE        /var/lib/home-wardenette   (lock, confirmed, apply-enabled, first-seen, grace-mirror, grace-live, rebind-base, pending-apply, applied-postfix-dir, alerted, last-run, HOLD)
  HOME_WARDENETTE_MAIL_TO      root
  HOME_WARDENETTE_MAIL_CMD     "/usr/sbin/sendmail -t"
  HOME_WARDENETTE_MAIL_FLUSH_BUDGET_SEC 90  wall-clock seconds one gate flush_mail pass may spend under the lock (#328 finding 2); must be > 70 (60s send + ~10s kill cleanup; equal to the reserve would defer every send forever; a BAD_SETTING otherwise, validated by --pull too so both units refuse a too-low value even though pull alerts use send_mail directly); a send is started only when that full reserve still fits, else leftover mails stay queued (unattempted ahead of attempted failures so a sticky timeout cannot starve the rest)
  HOME_WARDENETTE_REPO_LOCK    $GIT_DIR/home-wardenette-repo   shared flock for --pull and --check/--apply (taken before each mode's state lock; --status skips it and does not validate this setting). Leave unset in both units, or set the same dedicated absolute path in both: a one-sided override opens a different file from the other unit's default and they no longer exclude each other. Default lives under the git directory (so a work-tree status stays clean) but is not created by mkdir of a missing git_dir. An override must be an absolute path, must not end in .lock (pull_stale_locks would treat that as a killed git's lock), must not live under the git directory or the pull checkout (Git can replace those paths; keep the reserved default by leaving the setting unset), and must not live under this process's view of either mode's state directory (HOME_WARDENETTE_STATE / HOME_WARDENETTE_PULL_STATE or their defaults for this user — a root gate does not see the puller's ~ unless PULL_STATE is exported). Create mode 0666 so root and the puller can both open a new lock; an existing file keeps its permissions.
  HOME_WARDENETTE_REPO_URL     (empty)   the apply mail links the commit, pull request and issues here; empty turns the links off
  HOME_WARDENETTE_POSTCONF     /usr/sbin/postconf
  HOME_WARDENETTE_POSTFIX_ETC  /etc/postfix
  HOME_WARDENETTE_STEP_TIMEOUT 120      seconds for each validator
  HOME_WARDENETTE_MIRROR_GRACE 1800     seconds a mirror that differs from HEAD is tolerated
  HOME_WARDENETTE_LIVE_GRACE   3600     seconds live DNS may differ from HEAD before it is a problem (--check), or the live check may fail to run (also --apply)
  HOME_WARDENETTE_APPLY_TRIES  3        attempts to apply one commit before the gate gives up on it
  HOME_WARDENETTE_SETTLE       3        seconds a restarted or reloaded service gets before it is judged
  HOME_WARDENETTE_PULL_CHECKOUT    (required)  --pull: the work tree
  HOME_WARDENETTE_PULL_STATE       ~/.local/state/home-wardenette-pull   (--pull: lock, last-sync, first-failure, alerted, last-error)
  HOME_WARDENETTE_PULL_GIT_TIMEOUT 60     seconds for each git network step
  HOME_WARDENETTE_PULL_STALE_AFTER 3600   seconds of continuous failure before the one mail
  HOME_WARDENETTE_PULL_STALE_LOCK_AFTER 600  seconds old a git *.lock file in the git directory must be before --pull removes it (only when no git runs)
  HOME_WARDENETTE_CHROOT_EXEC  (empty)   a wrapper to run pdns_control through (a chroot helper); empty runs it directly
  HOME_WARDENETTE_PDNS_CONTROL /usr/bin/pdns_control   the pdns_control binary
  HOME_WARDENETTE_PDNS_SOCKET_DIR (empty)   pdns_control's --socket-dir; empty leaves it to pdns_control's own default
  HOME_WARDENETTE_POSTFIX_DIR  postfix/<short host name>   this host's Postfix directory in the repository
  HOME_WARDENETTE_PDNS_UNIT    pdns            the unit named in the apply mail when pdns.conf changed (a restart is left by hand)
  HOME_WARDENETTE_RECURSOR_UNIT pdns-recursor  the same for recursor.yml
  HOME_WARDENETTE_SYSTEMCTL    /usr/bin/systemctl
  HOME_WARDENETTE_POSTFIX      /usr/sbin/postfix

Exit status: 0 = confirmed, unchanged, pending or held, 1 = a problem was found, 2 = usage or the environment is broken.
Output: one `NOTE: CODE key=value ...` or `ERROR: CODE message` line per outcome.
"""

import argparse
import email.message
import errno
import fcntl
import hashlib
import html
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from email.headerregistry import Address
from email.utils import parseaddr
from typing import IO, Any

# flock(LOCK_NB) reports these when another holder has the lock. Anything else (ENOLCK, …) is a real failure.
LOCK_HELD = (errno.EAGAIN, errno.EWOULDBLOCK)  # EACCES is a permission denial, not contention

AREA_NAMES = ("dhcp", "dns", "postfix")


def area_prefixes(cfg):
    """The path prefixes of each area in the repository: dhcp/ and dns/, and the Postfix directory of this host."""
    return {"dhcp": ("dhcp/",), "dns": ("dns/",), "postfix": (cfg["postfix_dir"].strip("/") + "/",)}


# Files outside an area that its validator reads: they are hashed with the area, and a change to them re-runs the area.
INPUTS = {"dhcp": ("dns/zones.yml",)}


class Gate(Exception):
    def __init__(self, code, message, status=2):
        super().__init__(message)
        self.code, self.status = code, status


# About 23 days: poll() takes milliseconds in a C int (24.8 days), and a timeout gets 60 seconds added.
MAX_SECONDS = 2_000_000
# Full per-message sendmail wait. end_process_group adds up to ~10s (SIGTERM grace + final communicate) on timeout.
_MAIL_SEND_TIMEOUT_SEC = 60.0
_MAIL_SEND_CLEANUP_SEC = 10.0
# One full wait plus kill cleanup: a send starts only when this still fits inside the remaining budget.
_MAIL_FLUSH_RESERVE_SEC = int(_MAIL_SEND_TIMEOUT_SEC + _MAIL_SEND_CLEANUP_SEC)
# Budget must be strictly above the reserve; equal to it leaves remaining < reserve after any elapsed time, so every
# mail would defer forever.
_MAIL_FLUSH_MIN_SEC = _MAIL_FLUSH_RESERVE_SEC + 1


def number(name: str, default: str) -> int:
    value = os.environ.get(name, default)
    # isdigit() is true for characters such as "²" that int() rejects: accept only the ASCII digits 0-9.
    try:
        if not (value.isascii() and value.isdecimal()):
            raise ValueError(value)
        result = int(value)
        if result > MAX_SECONDS:  # subprocess raises OverflowError when it turns a huge timeout into a deadline
            raise ValueError(value)
        return result
    except ValueError:  # also a run of digits longer than Python's int conversion limit
        raise Gate(
            "HOME_WARDENETTE_BAD_SETTING", "%s must be a number of seconds, not %r" % (name, value[:40])
        ) from None


def required(name):
    """A setting with no default: where the repository lives is a fact of the host, not of this program."""
    value = os.environ.get(name, "")
    if not value:
        raise Gate("HOME_WARDENETTE_BAD_SETTING", "%s is not set" % name)
    return os.path.abspath(value)  # git runs from another directory: a relative path would mean something else there


def repo_lock_setting(git_dir: str, state: str) -> str:
    """Shared flock path for --pull and --check/--apply. An override must be absolute (pull and gate from different cwd
    would otherwise resolve different files). Must not end in .lock (pull_stale_locks would unlink it), must not live under
    this process's view of either mode's state directory (HOME_WARDENETTE_STATE / HOME_WARDENETTE_PULL_STATE or their
    defaults for this user — those files are replaced, e.g. apply-enabled before the repo lock; a root gate does not see
    the puller's home unless PULL_STATE is exported), must not sit under the git directory or the pull checkout (Git can
    replace those paths mid-hold; keep the reserved default by leaving the setting unset), and must not be the mode's
    state/lock inode (a second flock on the same inode is always BUSY). Comparison uses realpath (and inode when both
    exist) so a symlinked state directory or a hard link cannot bypass the alias check."""
    raw = os.environ.get("HOME_WARDENETTE_REPO_LOCK", "")
    if raw and not os.path.isabs(raw):
        raise Gate(
            "HOME_WARDENETTE_BAD_SETTING",
            "HOME_WARDENETTE_REPO_LOCK must be an absolute path (pull and gate must share one file), not %r" % raw[:80],
        )
    path = os.path.abspath(raw) if raw else os.path.join(git_dir, "home-wardenette-repo")
    if path.endswith(".lock"):
        raise Gate(
            "HOME_WARDENETTE_BAD_SETTING",
            "HOME_WARDENETTE_REPO_LOCK must not end in .lock (pull_stale_locks would remove it): %s" % path,
        )
    state_lock = os.path.join(state, "lock")
    if os.path.realpath(path) == os.path.realpath(state_lock):
        raise Gate(
            "HOME_WARDENETTE_BAD_SETTING",
            "HOME_WARDENETTE_REPO_LOCK must not be the mode state lock (%s)" % os.path.realpath(state_lock),
        )
    try:
        repo_stat = os.stat(path)
        state_stat = os.stat(state_lock)
    except OSError:
        repo_stat = state_stat = None
    if (
        repo_stat is not None
        and state_stat is not None
        and (repo_stat.st_dev, repo_stat.st_ino) == (state_stat.st_dev, state_stat.st_ino)
    ):
        raise Gate(
            "HOME_WARDENETTE_BAD_SETTING",
            "HOME_WARDENETTE_REPO_LOCK must not be the mode state lock (%s)" % os.path.realpath(state_lock),
        )
    # Explicit overrides only: the default lives under git_dir, and blaming REPO_LOCK when the operator never set it
    # (e.g. git_dir under /var/lib/home-wardenette) is wrong. State files (apply-enabled, …) are replaced under the mode
    # lock; a flock on one of those paths would not exclude. Overrides under git_dir or the pull checkout are refused
    # because a fast-forward can replace the locked inode (refs/, objects/, work-tree files).
    if raw:
        state_home = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
        gate_state = os.environ.get("HOME_WARDENETTE_STATE", "/var/lib/home-wardenette")
        pull_state = os.environ.get("HOME_WARDENETTE_PULL_STATE", os.path.join(state_home, "home-wardenette-pull"))
        for root in (state, gate_state, pull_state):
            if _path_under(path, root):
                raise Gate(
                    "HOME_WARDENETTE_BAD_SETTING",
                    "HOME_WARDENETTE_REPO_LOCK must not live under a mode state directory (%s): %s"
                    % (os.path.realpath(root), path),
                )
        if _path_under(path, git_dir):
            raise Gate(
                "HOME_WARDENETTE_BAD_SETTING",
                "HOME_WARDENETTE_REPO_LOCK must not live under the git directory (%s); leave it unset for the "
                "reserved default, or choose a dedicated path outside Git metadata: %s"
                % (os.path.realpath(git_dir), path),
            )
        checkout = os.environ.get("HOME_WARDENETTE_PULL_CHECKOUT", "")
        if checkout and _path_under(path, os.path.abspath(checkout)):
            raise Gate(
                "HOME_WARDENETTE_BAD_SETTING",
                "HOME_WARDENETTE_REPO_LOCK must not live under the pull checkout (%s): %s"
                % (os.path.realpath(os.path.abspath(checkout)), path),
            )
    return path


def postfix_dir():
    """This host's Postfix directory in the repository: HOME_WARDENETTE_POSTFIX_DIR, else postfix/<short host name>. It must be
    a relative path inside the repository, or the area would match nothing and Postfix changes would never be noticed."""
    value = os.environ.get("HOME_WARDENETTE_POSTFIX_DIR") or "postfix/" + os.uname().nodename.split(".")[0]
    parts = value.strip("/").split("/")
    if value != value.strip() or any(c in value for c in "\r\n\t\0"):
        raise Gate(
            "HOME_WARDENETTE_BAD_SETTING", "HOME_WARDENETTE_POSTFIX_DIR must not have white space around it: %r" % value
        )
    if value.startswith("/") or not value.strip("/") or any(part in ("", ".", "..") for part in parts):
        raise Gate("HOME_WARDENETTE_BAD_SETTING", "HOME_WARDENETTE_POSTFIX_DIR must be a relative path, not %r" % value)
    return "/".join(parts)


def mail_flush_budget_setting() -> int:
    """HOME_WARDENETTE_MAIL_FLUSH_BUDGET_SEC. Only the gate's flush_mail spends this budget; --pull validates the same
    floor so both units refuse a too-low override the same way (pull alerts go through send_mail directly)."""
    budget = number("HOME_WARDENETTE_MAIL_FLUSH_BUDGET_SEC", "90")
    # Equal to the reserve (or below) every queued mail would defer forever; a timeout would also overrun the budget.
    if budget < _MAIL_FLUSH_MIN_SEC:
        raise Gate(
            "HOME_WARDENETTE_BAD_SETTING",
            "HOME_WARDENETTE_MAIL_FLUSH_BUDGET_SEC must be greater than %d (one sendmail wait plus kill cleanup), not %d"
            % (_MAIL_FLUSH_RESERVE_SEC, budget),
        )
    return budget


def settings(*, require_repo_lock: bool = True) -> dict[str, Any]:
    env = os.environ.get
    git_dir = required("HOME_WARDENETTE_GIT_DIR")
    state = env("HOME_WARDENETTE_STATE", "/var/lib/home-wardenette")
    return {
        "git_dir": git_dir,
        "mirror": required("HOME_WARDENETTE_MIRROR"),
        "pdns_unit": env("HOME_WARDENETTE_PDNS_UNIT", "pdns"),
        "recursor_unit": env("HOME_WARDENETTE_RECURSOR_UNIT", "pdns-recursor"),
        "postfix_dir": postfix_dir(),
        "state": state,
        "mail_to": env("HOME_WARDENETTE_MAIL_TO", "root"),
        # --status never takes the lock; skip validation so an invalid override still prints last state.
        "repo_lock": repo_lock_setting(git_dir, state) if require_repo_lock else "",
        "repo_url": env("HOME_WARDENETTE_REPO_URL", "").rstrip("/"),
        "mail_cmd": env("HOME_WARDENETTE_MAIL_CMD", "/usr/sbin/sendmail -t"),
        "mail_flush_budget": mail_flush_budget_setting(),
        "postconf": env("HOME_WARDENETTE_POSTCONF", "/usr/sbin/postconf"),
        "postfix_etc": env("HOME_WARDENETTE_POSTFIX_ETC", "/etc/postfix"),
        "step_timeout": number("HOME_WARDENETTE_STEP_TIMEOUT", "120"),
        "mirror_grace": number("HOME_WARDENETTE_MIRROR_GRACE", "1800"),
        "live_grace": number("HOME_WARDENETTE_LIVE_GRACE", "3600"),
        "tries": number("HOME_WARDENETTE_APPLY_TRIES", "3"),
        "settle": number("HOME_WARDENETTE_SETTLE", "3"),
        "chroot_exec": env("HOME_WARDENETTE_CHROOT_EXEC", ""),
        "pdns_control": env("HOME_WARDENETTE_PDNS_CONTROL", "/usr/bin/pdns_control"),
        "pdns_socket_dir": env("HOME_WARDENETTE_PDNS_SOCKET_DIR", ""),
        "systemctl": env("HOME_WARDENETTE_SYSTEMCTL", "/usr/bin/systemctl"),
        "postfix": env("HOME_WARDENETTE_POSTFIX", "/usr/sbin/postfix"),
    }


def note(event, /, **fields):
    print("NOTE: %s%s" % (event, "".join(" %s=%s" % kv for kv in fields.items())), flush=True)


def open_lock_file(path: str) -> IO[str]:
    """Create or open a lock file for flock. On exclusive create, mode 0666 so root (the gate) and the puller can both open
    the shared repo lock (umask is overridden with fchmod). An existing file keeps its permissions: an absolute override can
    name a private file that was never provisioned as a lock, and widening it to 0666 would be wrong — the operator must
    create the dedicated lock with a shared mode. O_NOFOLLOW refuses symlinks. Does not create parent directories: the
    default repo lock lives under git_dir, and mkdir of a missing git_dir would hide HOME_WARDENETTE_PULL_NO_GIT_DIR.
    After the name is published, a setup failure closes the descriptor but does not unlink: another process may already
    hold a flock on that inode, and removing the name would let a later create lock a different inode beside it."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o666)
        created = True
    except FileExistsError:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        created = False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EPERM, "repo lock is not a regular file")
        if created:
            os.fchmod(fd, 0o666)
        try:
            return os.fdopen(fd, "r+")
        except Exception:
            os.close(fd)
            fd = -1
            raise
    except Exception:
        if fd >= 0:
            os.close(fd)
        raise


def run(cmd, timeout, env_extra=None, cwd="/", tail=6):
    """(exit status, output tail, or all of it with tail=None). A timeout is 124. The environment is minimal and never carries the caller's."""
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.update(env_extra or {})
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)
    except subprocess.TimeoutExpired:
        return 124, "timed out after %ds" % timeout
    except OSError as exc:
        return 127, "cannot run %s: %s" % (cmd[0], exc)
    out = (proc.stdout + proc.stderr).strip().splitlines()
    return proc.returncode, " | ".join(out if tail is None else out[-tail:])[:600]


def git(cfg, *args):
    """Read-only git against the puller's git directory: explicit --git-dir, no user or system config, no hooks, no network."""
    cmd = [
        "git",
        "--literal-pathspecs",  # a configured directory such as ":x" is a path, not a pathspec magic
        "--git-dir=" + cfg["git_dir"],
        "-c",
        "safe.directory=" + cfg["git_dir"],
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
    ] + list(args)
    status, out = run(
        cmd,
        60,
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_TERMINAL_PROMPT": "0",
        },
    )
    if status != 0:
        raise Gate("HOME_WARDENETTE_GIT_FAILED", "git %s: %s" % (" ".join(args[:2]), out))
    return out


def git_raw(cfg, *args):
    cmd = [
        "git",
        "--literal-pathspecs",  # a configured directory such as ":x" is a path, not a pathspec magic
        "--git-dir=" + cfg["git_dir"],
        "-c",
        "safe.directory=" + cfg["git_dir"],
        "-c",
        "core.hooksPath=/dev/null",
    ] + list(args)
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=60, env=env, cwd="/")
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise Gate("HOME_WARDENETTE_GIT_FAILED", "git %s: %s" % (args[0], exc))
    if proc.returncode != 0:
        raise Gate(
            "HOME_WARDENETTE_GIT_FAILED", "git %s: %s" % (args[0], proc.stderr.decode(errors="replace").strip()[:300])
        )
    return proc.stdout


def decode_git_paths(data: bytes) -> list[str]:
    """Split a NUL-delimited git path list with the filesystem encoding. A path that is not valid UTF-8 must not abort the
    gate when it is outside the service areas: UTF-8 decoding of the whole list would raise before those paths are filtered."""
    return [os.fsdecode(part) for part in data.split(b"\0") if part]


def diag_path(path: str) -> str:
    """Render a filesystem path for logs and last-error without raising on surrogate-decoded non-UTF-8 names."""
    return path.encode("utf-8", "surrogateescape").decode("ascii", "backslashreplace")


def blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def read_state(cfg, name):
    try:
        with open(os.path.join(cfg["state"], name)) as handle:
            return handle.read().strip()
    except OSError:
        return ""


def write_state(cfg, name, text, mode=None):
    """Atomic replace via a unique temp name so two writers (e.g. a busy --apply stamping apply-enabled before the lock,
    and the holder writing under the lock) cannot share one name.tmp and lose the file between write and replace.
    Default mode is 0644 (not mkstemp's 0600) so a non-root --status can still read root-owned state; pending-mail stays
    0600 because it can hold a queued configuration diff."""
    path = os.path.join(cfg["state"], name)
    if mode is None:
        mode = 0o600 if name == "pending-mail" else 0o644
    fd, tmp = tempfile.mkstemp(prefix="%s." % name, suffix=".tmp", dir=cfg["state"])
    try:
        # Own the descriptor before fchmod so a mode failure still closes it (fdopen's context) and only leaves the unlink.
        with os.fdopen(fd, "w") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(text + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def drop_state(cfg, *names):
    for name in names:
        try:
            os.unlink(os.path.join(cfg["state"], name))
        except FileNotFoundError:
            pass


def grace_waited(cfg: dict, head: str, name: str) -> int:
    """Seconds since this HEAD first hit the named grace condition. A prior wait on a different condition (or a validation
    failure) does not count: each grace clock starts when its own pending path is entered."""
    seen = read_state(cfg, name).split()
    now = int(time.time())
    if len(seen) != 2 or seen[0] != head or not seen[1].isdigit():
        write_state(cfg, name, "%s %d" % (head, now))
        return 0
    # isdigit() accepts some non-ASCII digits (e.g. ²) that int() rejects: treat those as a fresh clock, same as missing.
    try:
        started = int(seen[1])
    except ValueError:
        write_state(cfg, name, "%s %d" % (head, now))
        return 0
    return now - started


def changed_areas(cfg, base, head, inputs=True):
    """Areas with a changed file; with inputs=True also those whose validator reads a changed file outside the area. Only a
    change inside an area itself is applied: dns/zones.yml is an input of the DHCP validation, and DHCP needs no restart for it."""
    if not base:
        return sorted(AREA_NAMES)
    try:
        names = decode_git_paths(git_raw(cfg, "diff-tree", "-r", "--no-renames", "--name-only", "-z", base, head))
    except Gate:
        return sorted(AREA_NAMES)  # the last confirmed commit is gone from the clone: check everything
    return sorted(
        area
        for area, prefixes in area_prefixes(cfg).items()
        if any(n.startswith(p) for n in names for p in prefixes + (INPUTS.get(area, ()) if inputs else ()))
    )


def restart_hints(cfg, base, head):
    """Files whose service only reads them at start: the gate reloads, and the apply mail says which restart is left to do."""
    if not base:
        return []
    try:
        names = decode_git_paths(git_raw(cfg, "diff-tree", "-r", "--no-renames", "--name-only", "-z", base, head))
    except Gate:
        return []
    by_hand = {"dns/pdns.conf": cfg["pdns_unit"], "dns/recursor.yml": cfg["recursor_unit"]}
    return sorted({(by_hand[n], n) for n in names if n in by_hand})


def tree_entries(cfg, head, areas):
    """(mode, blob id, path) of every file HEAD's tree has under the given areas and their inputs."""
    prefixes = [p for area in areas for p in area_prefixes(cfg)[area] + INPUTS.get(area, ())]
    listing = decode_git_paths(git_raw(cfg, "ls-tree", "-r", "-z", head, "--", *prefixes))
    entries = []
    for entry in listing:
        meta, path = entry.split("\t", 1)
        mode, kind, sha = meta.split()
        if kind == "blob":
            entries.append((mode, sha, path))
    return entries


def deleted_paths_still_on_mirror(cfg, previous, head, areas):
    """Paths present in `previous` but not in `head` that are still on the mirror (#328 finding 5).
    Only deletions relative to the evaluation base are considered — untracked leftovers (postmap `.db`, operator files)
    are not, so a sync without `--delete` for unrelated names does not block forever.
    A path HEAD replaced with a tree (blob `dns/foo` → `dns/foo/zone.yml`) becomes a directory on the mirror; that is
    not a leftover blob and must not stick the gate on MIRROR_STALE.
    An unreadable `previous` (force-push / GC dropped the last confirmed commit) skips the orphan check — same fallback
    as `changed_areas` — so snapshot cannot raise and leave the gate stuck until state is cleared by hand."""
    if not previous or previous == head:
        return []
    try:
        previous_paths = {path for _mode, _sha, path in tree_entries(cfg, previous, areas)}
    except Gate:
        return []  # the last confirmed commit is gone from the clone: no orphan check
    head_paths = {path for _mode, _sha, path in tree_entries(cfg, head, areas)}
    leftover: list[str] = []
    for path in sorted(previous_paths - head_paths):
        # Skip when HEAD still has this path as a tree prefix (blob→tree) or a HEAD blob covers it
        # (tree→tracked symlink: lexists follows the symlink and would false-positive on the target).
        if any(hp == path or hp.startswith(path + "/") or path.startswith(hp + "/") for hp in head_paths):
            continue
        target = os.path.join(cfg["mirror"], path)
        try:
            if os.path.isdir(target) and not os.path.islink(target):
                continue  # directory where a blob used to be: HEAD's tree, not a leftover file
        except OSError:
            pass
        if os.path.lexists(target):
            leftover.append(path)
    return leftover


def snapshot(cfg, head, areas, into, previous=""):
    """Copy the files of HEAD's tree for these areas from the mirror into `into`, verifying the very bytes that are copied.
    Returns (paths whose mirror file is missing, is reached through a symlink, is not the blob HEAD has, or is still present
    after HEAD deleted it relative to `previous`; tracked symlinks that lead out of the snapshot). What is executed later
    comes from `into` only: a file the mirror gains afterwards, an untracked leftover or a file swapped by the next rsync
    cannot reach a validator."""
    root = os.path.realpath(cfg["mirror"])
    bad, links = [], []
    for mode, sha, path in tree_entries(cfg, head, areas):
        target = os.path.join(cfg["mirror"], path)
        dest = os.path.join(into, path)
        try:  # reading the mirror: any failure here means the mirror is not what HEAD has
            if os.path.realpath(os.path.dirname(target)) != os.path.dirname(os.path.join(root, path)):
                raise OSError("a parent directory is a symlink")
            if mode == "120000":
                data = os.readlink(os.fsencode(target))  # bytes: a link target need not be UTF-8
            else:
                # O_NOFOLLOW: a symlink as the last component fails. O_NONBLOCK: a FIFO there must not block the open.
                fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        raise OSError("not a regular file")
                    data = handle.read()
            if blob_id(data) != sha:
                raise OSError("content differs")
        except OSError:
            bad.append(path)
            continue
        try:  # writing the snapshot: a failure here is ours (full or unwritable temp directory), not the mirror's
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if mode == "120000":
                os.symlink(data, os.fsencode(dest))
                links.append(path)
            else:
                with open(dest, "wb") as out:
                    out.write(data)
                os.chmod(dest, 0o755 if mode == "100755" else 0o644)
        except OSError as exc:
            raise Gate("HOME_WARDENETTE_SNAPSHOT_FAILED", "cannot write %s into the snapshot: %s" % (path, exc))
    bad.extend(deleted_paths_still_on_mirror(cfg, previous, head, areas))
    # A tracked link must lead to another verified file of the snapshot, never out of it: python would run its target as root.
    inside = os.path.realpath(into) + os.sep
    unsafe = [
        path
        for path in links
        if not os.path.realpath(os.path.join(into, path)).startswith(inside)
        or not os.path.exists(os.path.join(into, path))
    ]
    return bad, unsafe


def script(cfg, *parts):
    return os.path.join(cfg["tree"], *parts)


def validate_dns(cfg):
    zones = script(cfg, "dns", "zones.yml")
    return run(
        [
            sys.executable,
            "-I",
            "-B",
            "-X",
            "pycache_prefix=" + os.path.join(cfg["tree"], ".pyc"),
            script(cfg, "dns", "scripts", "validate-zones"),
            "--zones",
            zones,
        ],
        cfg["step_timeout"],
    )


def validate_dhcp(cfg):
    return run(
        [
            sys.executable,
            "-I",
            "-B",
            "-X",
            "pycache_prefix=" + os.path.join(cfg["tree"], ".pyc"),
            script(cfg, "dhcp", "scripts", "validate-dhcp"),
            "--conf",
            script(cfg, "dhcp", "dhcpd.conf"),
            "--dns-zones",
            script(cfg, "dns", "zones.yml"),
        ],
        cfg["step_timeout"],
    )


def overlay(source, target):
    """Lay the tree `source` (no symlinks, checked by the caller) over `target`: a name that is a file or a directory on one side and the other kind on the other is replaced."""
    for name in sorted(os.listdir(source)):
        src, dst = os.path.join(source, name), os.path.join(target, name)
        if os.path.isdir(src) and not os.path.islink(src):
            if os.path.lexists(dst) and (os.path.islink(dst) or not os.path.isdir(dst)):
                os.unlink(dst)
            os.makedirs(dst, exist_ok=True)
            overlay(src, dst)
            continue
        if os.path.lexists(dst):
            if os.path.isdir(dst) and not os.path.islink(dst):
                shutil.rmtree(dst)
            else:
                os.unlink(dst)
        shutil.copy2(src, dst)


def postfix_tracked_source(cfg):
    """Verified Postfix tree under the snapshot (cfg['tree']), or None when HEAD has no such directory."""
    where = cfg["postfix_dir"].strip("/")
    source = script(cfg, *where.split("/"), "etc", "postfix")
    return source if os.path.isdir(source) else None


def stage_postfix_config(cfg, source):
    """Copy live postfix_etc and overlay the verified tracked tree. Returns (stage_root, target_dir).
    Caller must shutil.rmtree(stage_root). Raises OSError when the live tree cannot be copied."""
    stage = tempfile.mkdtemp(prefix="home-wardenette-postfix-")
    try:
        target = os.path.join(stage, "postfix")
        shutil.copytree(cfg["postfix_etc"], target, symlinks=False, ignore_dangling_symlinks=True)
        overlay(source, target)
        return stage, target
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise


def validate_postfix(cfg):
    where = cfg["postfix_dir"].strip("/")
    source = postfix_tracked_source(cfg)
    if source is None:
        return 1, "HEAD has no files under %s/etc/postfix/, so there is nothing to check" % where
    if not os.path.isfile(
        os.path.join(source, "main.cf")
    ):  # the staged copy would keep the live main.cf and pass on the old settings
        return 1, "HEAD has no %s/etc/postfix/main.cf, so the check would run against the old live one" % where
    for folder, dirs, files in os.walk(source):
        links = [n for n in dirs + files if os.path.islink(os.path.join(folder, n))]
        if links:  # a link would be resolved against the staging directory, not the verified files
            return (
                1,
                "%s/etc/postfix holds a tracked symlink (%s); the gate cannot check it"
                % (where, os.path.join(folder, links[0])[len(source) + 1 :]),
            )
    try:
        stage, target = stage_postfix_config(cfg, source)
    except OSError as exc:
        return 1, "cannot stage a copy of %s: %s" % (cfg["postfix_etc"], exc)
    try:
        # postconf only reads: unlike `postfix check` it cannot create queue or data directories as root on the host.
        proc = subprocess.run(
            [cfg["postconf"], "-c", target, "-n"],
            capture_output=True,
            text=True,
            timeout=cfg["step_timeout"],
            cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
        )
        complaints = [
            l
            for l in proc.stderr.splitlines() + proc.stdout.splitlines()
            if "warning:" in l or "fatal:" in l or "error:" in l
        ]
        if proc.returncode != 0 or complaints:
            return 1, " | ".join(complaints[:6] or (proc.stderr.splitlines() + proc.stdout.splitlines())[-3:])[
                :600
            ] or "postconf exit %d" % proc.returncode
        return 0, ""
    except subprocess.TimeoutExpired:
        return 124, "postconf timed out"
    except OSError as exc:
        # Missing/non-executable postconf must stay a validation failure (alert + last-error), not STATE_UNWRITABLE.
        return 1, "cannot run postconf: %s" % exc
    finally:
        shutil.rmtree(stage, ignore_errors=True)


# check-live-dns answers 1 for "the server's answers differ", and --apply then reloads DNS and purges its cache. Python also
# exits 1 for failures of its own (an import that breaks before the checker runs, an uncaught exception), so the launcher
# reports the checker's own 1 as a status nothing else uses, and live_dns() reads any other 1 as "could not run" (2).
_MISMATCH = 97
# Runs a script as `python script args` would. An uncaught exception and a sys.exit("message") end with status 2.
_LAUNCHER = (
    "import runpy, sys, traceback\n"
    "path = sys.argv[1]\n"
    "sys.argv = sys.argv[1:]\n"
    "try:\n"
    "    runpy.run_path(path, run_name='__main__')\n"
    "except SystemExit as exc:\n"
    "    if exc.code is None:\n"
    "        raise\n"
    "    if isinstance(exc.code, int):\n"
    "        code = exc.code if 0 <= exc.code <= 255 else 2\n"  # a status is one byte: 256 would arrive as 0
    "        sys.exit(%d if code == 1 else 2 if code == %d else code)\n"
    "    print(exc.code, file=sys.stderr)\n"
    "    sys.exit(2)\n"
    "except BaseException:\n"
    "    traceback.print_exc()\n"
    "    sys.exit(2)\n"
) % (_MISMATCH, _MISMATCH)


def check_validator_environment(cfg: dict) -> None:
    """The validators run with this program's own interpreter (`sys.executable -I`) and some of them import PyYAML. An
    interpreter without it (a bare venv, a different Python than the one that installed this program) would make every
    validation fail with an import error that reads like a bad commit, so say what is wrong, once, before anything runs."""
    status, out = run(
        [sys.executable, "-I", "-B", "-X", "pycache_prefix=" + os.path.join(cfg["tree"], ".pyc"), "-c", "import yaml"],
        30,
    )
    if status != 0:
        raise Gate(
            "HOME_WARDENETTE_VALIDATOR_ENV",
            "the validators run with %s, which cannot import yaml (PyYAML): %s" % (sys.executable, out.strip()[-200:]),
        )


def live_dns(cfg):
    status, out = run(
        [
            sys.executable,
            "-I",
            "-B",
            "-X",
            "pycache_prefix=" + os.path.join(cfg["tree"], ".pyc"),
            "-c",
            _LAUNCHER,
            script(cfg, "dns", "scripts", "check-live-dns"),
            "--zones",
            script(cfg, "dns", "zones.yml"),
        ],
        cfg["step_timeout"] + 60,
    )
    if status == _MISMATCH:
        return 1, out
    return (2 if status == 1 else status), out


def _format_from_header(display_name: str, from_address: str) -> str:
    """Return a From header with a display name. Stdlib only, matching app.mail_identity."""
    _parsed_name, parsed_address = parseaddr(from_address.strip())
    address = parsed_address.strip()
    if address == "" or "@" not in address:
        raise ValueError("Expected a bare from address")
    formatted = str(Address(display_name=display_name, addr_spec="noreply@example.com"))
    suffix = "<noreply@example.com>"
    if not formatted.endswith(suffix):
        raise ValueError("Expected a formatted from display name")
    return "%s<%s>" % (formatted[: -len(suffix)], address)


def _short_hostname() -> str:
    short_host = socket.gethostname().strip().split(".", 1)[0]
    if short_host == "":
        return "localhost"
    return short_host


def send_mail(
    cfg: dict[str, Any],
    subject: str,
    body: str,
    rich: str | None = None,
    timeout: float = _MAIL_SEND_TIMEOUT_SEC,
) -> bool:
    """Hand one mail to sendmail. With `rich` (an HTML body) the mail is multipart/alternative, the plain text first.
    `timeout` is the per-message sendmail wait. On expiry the whole process group is ended (same as pull git), so a forked
    helper that keeps a pipe open cannot outlive the send; flush_mail reserves `_MAIL_SEND_CLEANUP_SEC` for that kill."""
    if not isinstance(body, str):
        raise TypeError("Expected a string body, got %s" % type(body).__name__)
    host = _short_hostname()
    footer = "Sent by: Home Warden on %s · home-wardenette (%s)" % (host, subject)
    stripped = body.rstrip("\n")
    if not stripped.endswith(footer):
        body = footer if stripped == "" else stripped + "\n\n" + footer
    if rich and footer not in rich:
        rich = rich + '<p style="background:#ffffff;color:#1f2328">%s</p>' % html.escape(footer)
    msg = email.message.EmailMessage()
    mailbox_host = socket.gethostname().strip() or "localhost"
    msg["From"] = _format_from_header("Home Warden (%s)" % host, "home-warden@%s" % mailbox_host)
    msg["To"], msg["Subject"] = cfg["mail_to"], subject
    if rich:
        # Bytes with an explicit charset and quoted-printable: a str would be normalised (a lone \r in a changed line would become a newline).
        msg.set_content(
            (body + "\n").encode(),
            maintype="text",
            subtype="plain",
            cte="quoted-printable",
            params={"charset": "utf-8"},
        )
        msg.add_alternative(
            rich.encode(), maintype="text", subtype="html", cte="quoted-printable", params={"charset": "utf-8"}
        )
    else:
        msg.set_content(body + "\n")
    try:
        proc = subprocess.Popen(
            cfg["mail_cmd"].split(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            start_new_session=True,
        )
    except OSError:
        return False
    try:
        proc.communicate(input=msg.as_bytes(), timeout=timeout)
    except subprocess.TimeoutExpired:
        end_process_group(proc)
        return False
    return proc.returncode == 0


def queue_mail(cfg, subject, body, rich=None):
    """Keep a mail until it has been handed to sendmail, so a failed delivery is retried by the next run (even an unchanged HEAD)."""
    pending = read_state(cfg, "pending-mail")
    item = {"subject": subject, "body": body}
    if rich:
        item["html"] = rich
    write_state(cfg, "pending-mail", (pending + "\n" if pending else "") + json.dumps(item))


def flush_mail(cfg):
    """Hand queued mails to sendmail under a wall-clock budget (#328 finding 2) so a long queue cannot hold the gate lock
    for minutes before HEAD is read. A send starts only when `_MAIL_FLUSH_RESERVE_SEC` still fits (so a timed-out send's
    process-group kill stays inside the budget); otherwise it is deferred. Unattempted mails are rewritten ahead of
    attempted failures so a sticky timeout cannot starve later alerts on every run. A budget deferral alone is a NOTE;
    HOME_WARDENETTE_ALERT_FAILED is only for a send that was tried and failed."""
    lines = [l for l in read_state(cfg, "pending-mail").splitlines() if l]
    failed = []
    deferred = []
    budget = int(cfg.get("mail_flush_budget", 90))
    started = time.monotonic()
    reserve = float(_MAIL_FLUSH_RESERVE_SEC)
    for line in lines:
        remaining = budget - (time.monotonic() - started)
        if remaining < reserve:
            deferred.append(line)
            continue
        try:
            item = json.loads(line)
            ok = send_mail(cfg, item["subject"], item["body"], item.get("html"), timeout=_MAIL_SEND_TIMEOUT_SEC)
        except (ValueError, KeyError, TypeError):
            continue  # a damaged entry cannot be sent: drop it
        if ok:
            note("HOME_WARDENETTE_MAIL_SENT", to=cfg["mail_to"], subject=json.dumps(item["subject"]))
        else:
            failed.append(line)
    # Deferred (never tried) before failed (tried) so the next flush gives later alerts a turn first.
    kept = deferred + failed
    if kept:
        write_state(cfg, "pending-mail", "\n".join(kept))
    else:
        drop_state(cfg, "pending-mail")
    if failed:
        print(
            "ERROR: HOME_WARDENETTE_ALERT_FAILED to=%s (%d mail(s) kept for the next run)"
            % (cfg["mail_to"], len(failed)),
            flush=True,
        )
    if deferred:
        note(
            "HOME_WARDENETTE_MAIL_FLUSH_BUDGET",
            to=cfg["mail_to"],
            deferred="%d" % len(deferred),
            kept_for="next run",
        )


def flush_mail_under_state_lock(cfg: dict[str, Any]) -> int | None:
    """Retry queued gate mail without the repo lock (missing git_dir / unopenable repo lock). Returns 0 when the state
    lock is held elsewhere (busy skip), 2 on a non-contention flock failure, when the lock file itself cannot be opened,
    or when flush_mail raises OSError (state write after send), and None after a successful flush attempt. Never runs
    Git. Callers must not treat a 2 as a successful busy skip."""
    lock_path = os.path.join(cfg["state"], "lock")
    try:
        lock = open(lock_path, "w")
    except OSError as exc:
        print(
            "ERROR: HOME_WARDENETTE_STATE_UNWRITABLE cannot open %s: %s" % (lock_path, exc),
            file=sys.stderr,
            flush=True,
        )
        return 2
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in LOCK_HELD:
                note("HOME_WARDENETTE_BUSY", lock=lock_path)
                return 0
            print(
                "ERROR: HOME_WARDENETTE_LOCK_FAILED %s: %s" % (lock_path, exc),
                file=sys.stderr,
                flush=True,
            )
            return 2
        try:
            flush_mail(cfg)
        except OSError as mail_exc:
            print(
                "ERROR: HOME_WARDENETTE_STATE_UNWRITABLE %s" % mail_exc,
                file=sys.stderr,
                flush=True,
            )
            return 2
    return None


def problem(cfg, head, code, detail):
    """Report a problem: one ERROR line every run, one mail per commit and code."""
    print("ERROR: %s head=%s %s" % (code, head[:7], detail), flush=True)
    write_state(cfg, "last-error", "%s head=%s %s" % (code, head[:7], detail))
    key = "%s %s" % (head, code)
    mailed = [line for line in read_state(cfg, "alerted").splitlines() if line.startswith(head)]
    if key not in mailed:
        host = os.uname().nodename
        done = read_state(cfg, "applied-areas").split()
        applied = (
            "Applied for this commit so far: %s." % done[1]
            if len(done) == 2 and done[0] == head
            else "Nothing was applied for this commit."
        )
        body = (
            "%s\n\nCode: %s\nCommit: %s\n%s\nLook: journalctl -u home-wardenette -n 30, then home-wardenette --status with the environment of the unit (the settings that say where the repository lives are in it, not in a login shell)."
            % (
                detail,
                code,
                head,
                applied
                if cfg.get("apply")
                else "The baseline was not confirmed; nothing was applied."
                if cfg.get("baseline")
                else "The gate is in report-only mode: nothing was applied.",
            )
        )
        queue_mail(
            cfg, "home-wardenette on %s: %s (%s)" % (host, code, head[:7]), body
        )  # kept until sendmail takes it, even if a later run succeeds
        write_state(cfg, "alerted", "\n".join(mailed + [key]))
        flush_mail(cfg)
        if not read_state(cfg, "pending-mail"):
            note("HOME_WARDENETTE_ALERT_SENT", to=cfg["mail_to"], code=code)
    return 1


ORDER = ("dns", "dhcp", "postfix")
MOVED = "moved"  # not a number, so no exit status (a signal gives -1) can be mistaken for it: an applier's status: the mirror moved on while it prepared, so nothing was applied and nothing failed


def systemctl(cfg, *args):
    return run([cfg["systemctl"]] + list(args), cfg["step_timeout"])


def stays_active(cfg, unit):
    """The unit must be active now and again after a pause: a service that dies right after its start is not applied."""
    for turn in range(2):
        time.sleep(cfg["settle"])
        status, out = systemctl(cfg, "is-active", unit)
        if status != 0 or out.strip() != "active":
            return 1, "%s is not active (%s)" % (unit, out or "exit %d" % status)
    return 0, ""


def apply_dns(cfg):
    # apply_all rechecks the mirror immediately before and after this call (#328 finding 1).
    for command in ("reload", "rediscover", "purge"):
        status, out = run(
            [
                *([cfg["chroot_exec"]] if cfg["chroot_exec"] else []),
                cfg["pdns_control"],
                *(["--socket-dir=" + cfg["pdns_socket_dir"]] if cfg["pdns_socket_dir"] else []),
                command,
            ],
            cfg["step_timeout"],
        )
        if status != 0:
            return status, "pdns_control %s: %s" % (command, out)
    time.sleep(cfg["settle"])
    status, out = live_dns(cfg)
    if status != 0:
        return status, "after the reload check-live-dns exit %d: %s" % (status, out)
    return 0, ""


def apply_dhcp(cfg):
    # Same as apply_dns: apply_all hashes before and after this restart (#328 finding 1).
    status, out = systemctl(cfg, "restart", "isc-dhcp-server")
    if status != 0:
        return status, "restart isc-dhcp-server: %s" % out
    return stays_active(cfg, "isc-dhcp-server")


def live_postfix_diverges(cfg, source):
    """Return the first tracked relative path whose live postfix_etc bytes (or symlink target) differ from `source`, or ''."""
    for dirpath, _dirnames, filenames in os.walk(source):
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), source)
            if os.sep != "/":
                rel = rel.replace(os.sep, "/")
            src = os.path.join(source, rel)
            live = os.path.join(cfg["postfix_etc"], rel)
            try:
                if os.path.islink(src):
                    if not os.path.islink(live) or os.readlink(os.fsencode(live)) != os.readlink(os.fsencode(src)):
                        return rel
                    continue
                if os.path.islink(live) or not os.path.isfile(live):
                    return rel
                with open(src, "rb") as left, open(live, "rb") as right:
                    if left.read() != right.read():
                        return rel
            except OSError:
                return rel
    return ""


def live_postfix_keeps_deleted(cfg, previous, head):
    """Return the first base-tracked Postfix path HEAD deleted that is still under postfix_etc, or ''.
    Untracked live files are allowed; only an undeployed deletion of a previously tracked file blocks apply.
    A blob HEAD replaced with a tree (or a tracked symlink covering the old path) is not that signal — same skips as
    `deleted_paths_still_on_mirror`. An unreadable `previous` skips the check entirely."""
    if not previous or previous == head:
        return ""
    prefix = cfg["postfix_dir"].strip("/") + "/etc/postfix/"
    try:
        previous_paths = {path for _mode, _sha, path in tree_entries(cfg, previous, ["postfix"])}
        head_paths = {path for _mode, _sha, path in tree_entries(cfg, head, ["postfix"])}
    except Gate:
        return ""
    for path in sorted(previous_paths - head_paths):
        if not path.startswith(prefix):
            continue
        # HEAD tree under old blob, or HEAD blob covering old tree (symlink) — not an undeployed deletion.
        if any(hp == path or hp.startswith(path + "/") or path.startswith(hp + "/") for hp in head_paths):
            continue
        rel = path[len(prefix) :]
        live = os.path.join(cfg["postfix_etc"], rel)
        try:
            if os.path.isdir(live) and not os.path.islink(live):
                continue  # live already has HEAD's directory where the blob used to be
        except OSError:
            pass
        if os.path.lexists(live):
            return rel
    return ""


def apply_postfix(cfg):
    """Stage the same overlay validate_postfix checked, run `postfix -c` against it, require the live postfix_etc tracked
    files to already match that overlay, then reload (#328 finding 16). The gate does not rewrite /etc/postfix."""
    source = postfix_tracked_source(cfg)
    if source is None:
        return 1, "HEAD has no files under %s/etc/postfix/" % cfg["postfix_dir"].strip("/")
    try:
        stage, target = stage_postfix_config(cfg, source)
    except OSError as exc:
        return 1, "cannot stage a copy of %s: %s" % (cfg["postfix_etc"], exc)
    try:
        status, out = run([cfg["postfix"], "-c", target, "check"], cfg["step_timeout"])
        if status != 0 or "fatal:" in out or "error:" in out:
            return status or 1, "postfix check: %s" % out
        diverged = live_postfix_diverges(cfg, source)
        if diverged:
            return (
                1,
                "live %s does not match the verified tree (first %s); deploy the mirror files before apply"
                % (cfg["postfix_etc"], diag_path(diverged)),
            )
        kept = live_postfix_keeps_deleted(cfg, cfg.get("base") or "", cfg["head"])
        if kept:
            return (
                1,
                "live %s still has %s deleted by HEAD; remove it before apply" % (cfg["postfix_etc"], diag_path(kept)),
            )
        if not mirror_matches(
            cfg, cfg["head"], "postfix"
        ):  # the check can take a while: look again right before the reload
            return MOVED, "the mirror changed during postfix check"
        status, out = systemctl(cfg, "reload", "postfix")
        if status != 0:
            return status, "reload postfix: %s" % out
        # postfix.service is a oneshot that stays "active" whatever the master process does, so ask postfix itself.
        for turn in range(2):
            time.sleep(cfg["settle"])
            status, out = run([cfg["postfix"], "status"], cfg["step_timeout"])
            if status != 0:
                return status, "postfix status after the reload: %s" % out
        return 0, ""
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def applied_areas(cfg, head):
    done = read_state(cfg, "applied-areas").split()
    areas = done[1].split(",") if len(done) == 2 and done[0] == head else []
    # Postfix completion is layout-bound: a reload under directory Q must not skip a reload owed under R.
    if "postfix" in areas and read_state(cfg, "applied-postfix-dir") != cfg["postfix_dir"]:
        areas = [a for a in areas if a != "postfix"]
    return areas


def mirror_matches(cfg, head, area):
    """Read the area's files from the mirror again and compare them with HEAD, just before the service reads them."""
    scratch = tempfile.mkdtemp(prefix="home-wardenette-recheck-")
    try:
        differing, _ = snapshot(cfg, head, [area], scratch, previous=cfg.get("base") or "")
        return not differing
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def apply_all(cfg, head, areas):
    """Apply the areas in order, skipping what already took effect for this commit. ("ok" | "failed" | "pending", applied this run)
    DNS/DHCP read the live mirror: each is hashed against HEAD before its reload and again before stamping applied (#328
    finding 1). A mirror that moved on leaves the commit pending so HEAD cannot be confirmed for B after C may already have
    been what the restart loaded (pending NOTE only — finding 1 narrowed, not closed). Postfix reloads from the verified
    live /etc/postfix, so it is not re-hashed against the mirror after reload."""
    applier = {"dns": apply_dns, "dhcp": apply_dhcp, "postfix": apply_postfix}
    done = applied_areas(cfg, head)
    fresh = []
    for area in ORDER:
        if area not in areas or area in done:
            continue
        if not mirror_matches(cfg, head, area):
            note(
                "HOME_WARDENETTE_APPLY_PENDING", head=head[:7], area=area, reason="the mirror changed after validation"
            )
            return "pending", fresh
        # Drop the prior layout marker before a Postfix reload: a failed verification under a new directory must not
        # leave the old marker, or switching back would skip a needed reload.
        if area == "postfix":
            drop_state(cfg, "applied-postfix-dir")
        status, out = applier[area](dict(cfg, head=head))
        if status == MOVED:
            note("HOME_WARDENETTE_APPLY_PENDING", head=head[:7], area=area, reason=out)
            return "pending", fresh
        if status != 0:
            write_state(cfg, "apply-error", ("%s: exit %d: %s" % (area, status, out))[:300])
            return "failed", fresh
        # DNS/DHCP: do not stamp applied for B if the mirror moved to C during the reload (finding 1).
        # Postfix: the service already reloaded from live /etc/postfix; a later mirror sync is not that signal.
        if area != "postfix" and not mirror_matches(cfg, head, area):
            note(
                "HOME_WARDENETTE_APPLY_PENDING",
                head=head[:7],
                area=area,
                reason="the mirror changed during apply",
            )
            return "pending", fresh
        done.append(area)
        fresh.append(area)
        write_state(cfg, "applied-areas", "%s %s" % (head, ",".join(done)))
        if area == "postfix":
            write_state(cfg, "applied-postfix-dir", cfg["postfix_dir"])
        note("HOME_WARDENETTE_APPLIED", head=head[:7], area=area)
    return "ok", fresh


DIFF_LINES = 60
C_ESCAPES = {"t": 9, "n": 10, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11, '"': 34, "\\": 92}


def unquote_c(text):
    """Undo git's quoting of a path in a diff header: backslash escapes and three-digit octal for non-ASCII bytes."""
    out, i = bytearray(), 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt in C_ESCAPES:
                out.append(C_ESCAPES[nxt])
                i += 2
                continue
            if text[i + 1 : i + 4].isdigit() and len(text[i + 1 : i + 4]) == 3:
                out.append(int(text[i + 1 : i + 4], 8) & 255)
                i += 4
                continue
        out += ch.encode()
        i += 1
    return out.decode(errors="replace")


def diff_heading(line):
    """The path of a "diff --git" header. With --no-renames both sides are the same path: "a/X b/X", or both quoted when X has a quote,
    a backslash, a control character or a non-ASCII byte."""
    rest = line[len("diff --git ") :]
    quoted = re.match(r'"((?:[^"\\]|\\.)*)"', rest)
    if quoted:
        path = unquote_c(quoted.group(1))
        return path[2:] if path.startswith("a/") else path
    rest = rest[2:]  # "a/"
    half = (len(rest) - 3) // 2  # X + " b/" + X
    return rest[:half] if half > 0 and rest[half : half + 3] == " b/" else rest


DIFF_CHARS = 5000


def applied_diff(cfg, head, fresh):
    """A short readable diff of the applied areas between the last confirmed commit and HEAD, for the mail. Cut at DIFF_LINES lines
    and DIFF_CHARS characters, with the command that shows the rest."""
    base = cfg.get("base")
    if not base:
        return "No earlier confirmed commit to compare with."
    paths = [p for area in fresh for p in area_prefixes(cfg)[area]]
    try:
        flags = (
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        )  # the repository config may set others
        text = git_raw(cfg, "diff", *flags, "-U1", base, head, "--", *paths).decode(errors="replace")
    except Gate:
        return "The diff is not available (git could not compare %s with %s)." % (base[:7], head[:7])
    lines = []
    header = False  # between "diff --git" and the first "@@": git's own file header lines, not content (a removed "-- x" line is "--- x")
    text = text.rstrip("\n")  # context lines start with a space, so only git's final newline goes
    for line in (
        text.split("\n") if text else []
    ):  # not splitlines(): form feed, U+2028 and a lone \r would cut one changed line in two
        if line.startswith("diff --git "):
            lines.append("### " + diff_heading(line))
            header = True
        elif header and line.startswith("@@"):
            header = False
            lines.append(line)
        elif header:
            if line.startswith(("old mode", "new mode", "new file mode", "deleted file mode", "Binary files")):
                lines.append(line)  # a change with no hunk (mode, binary, empty file) would otherwise show a bare path
        else:
            lines.append(line)
    if not lines:
        why = (
            "a forced run"
            if cfg.get("forced")
            else "the running DNS server had fallen behind its files"
            if cfg.get("behind") and "dns" in fresh
            else "an area owed by an earlier run that did not finish (a forced run, or a commit since reverted)"
        )
        return "No file in these areas differs from the last confirmed commit (%s): %s." % (base[:7], why)
    shown = "\n".join(lines[:DIFF_LINES])
    if len(shown) > DIFF_CHARS:
        shown = shown[:DIFF_CHARS].rsplit("\n", 1)[0]
    cut = len(lines) - len(shown.split("\n"))
    if cut > 0:
        shown += "\n... %d more line(s): git diff %s %s -- %s" % (cut, base[:7], head[:7], " ".join(paths))
    return shown


DIFF_STYLE = {
    "+": "background:#e6ffec;color:#116329",
    "-": "background:#ffebe9;color:#82071e",
    "@": "background:#ddf4ff;color:#0550ae",
    "#": "background:#f6f8fa;color:#1f2328;font-weight:bold",
}


def commit_links(cfg, head, subject):
    """(label, text, url) for the commit, the pull request and the issues a commit subject names. A squash-merge subject ends with
    " (#<pull request>)"; any other #N in it is an issue. Empty without a repository URL."""
    base = cfg.get("repo_url")
    if not base:
        return []
    links = [("Commit", head[:12], "%s/commit/%s" % (base, head))]
    pull = re.search(r"\(#(\d+)\)\s*$", subject)
    numbers = re.findall(r"#(\d+)", subject)
    if pull:
        numbers.pop()  # the trailing "(#N)" is the pull request itself; the rest are issues (whole numbers: #500 is not #50)
        links.append(("Pull request", "#" + pull.group(1), "%s/pull/%s" % (base, pull.group(1))))
    seen = set()
    for n in numbers:
        if n not in seen:
            seen.add(n)
            links.append(("Issue", "#" + n, "%s/issues/%s" % (base, n)))
    return links


def render_html(host, fresh, head, subject, notes, diff, links=()):
    """The same content as the plain mail, laid out: a small facts table, the notes, then the diff with added and removed lines coloured.
    Inline styles only (mail clients drop <style>); text and background colours are always set together, so dark mode stays readable."""

    def esc(text):
        return html.escape(text, quote=True)

    def anchor(text, url):
        return '<a href="%s" style="color:#0969da">%s</a>' % (esc(url), esc(text))

    linked = {}
    for label, text, url in links:
        linked.setdefault(label, []).append(anchor(text, url))
    commit = (
        linked["Commit"][0].replace(">", "><code>", 1).replace("</a>", "</code></a>")
        if "Commit" in linked
        else "<code>%s</code>" % esc(head[:12])
    )
    facts = [
        ("Host", esc(host)),
        ("Applied", "<b>%s</b>" % esc(", ".join(fresh))),
        ("Commit", commit),
        ("Subject", esc(subject)),
    ]
    if "Pull request" in linked:
        facts.append(("Pull request", linked["Pull request"][0]))
    if "Issue" in linked:
        facts.append(("Issue" if len(linked["Issue"]) == 1 else "Issues", ", ".join(linked["Issue"])))
    facts.append(("Checks", "DNS: check-live-dns &middot; DHCP: unit active &middot; Postfix: postfix status"))
    rows = "".join(
        '<tr><td style="padding:2px 12px 2px 0;color:#57606a">%s</td><td style="padding:2px 0">%s</td></tr>'
        % (esc(k), v)
        for k, v in facts
    )
    todo = "".join(
        '<p style="margin:8px 0;padding:6px 10px;background:#fff8c5;color:#1f2328;border-left:3px solid #d4a72c">%s</p>'
        % esc(n)
        for n in notes
    )
    shown = []
    for line in diff.split("\n"):
        style = DIFF_STYLE.get(line[:1], "color:#1f2328") if not line.startswith("... ") else "color:#57606a"
        shown.append('<div style="%s;white-space:pre-wrap">%s</div>' % (style, esc(line) or "&nbsp;"))
    return (
        '<div style="font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;font-size:14px;color:#1f2328;background:#ffffff;padding:8px">'
        '<table style="border-collapse:collapse">%s</table>%s'
        '<p style="margin:14px 0 4px;font-weight:bold">Change since the last confirmed commit</p>'
        '<div style="font-family:SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;border:1px solid #d0d7de;background:#ffffff">%s</div></div>'
        % (rows, todo, "".join(shown))
    )


def mail_applied(cfg, head, fresh):
    try:
        subject = git(cfg, "log", "-1", "--format=%s", head)
    except Gate:
        subject = "?"
    host = os.uname().nodename
    notes = []
    if "postfix" in fresh:
        notes.append(
            "Postfix was reloaded, not restarted: a change to inet_interfaces or inet_protocols needs `systemctl restart postfix` by hand."
        )
    for unit, changed in cfg.get("hints", []) if "dns" in fresh else []:
        notes.append(
            "DNS was reloaded, not restarted (%s changed): `systemctl restart %s` is still to do by hand."
            % (changed, unit)
        )
    diff = applied_diff(cfg, head, fresh)
    links = commit_links(cfg, head, subject)
    commit_url = next((url for label, _, url in links if label == "Commit"), "")
    body = "Applied on %s: %s\nCommit: %s\nSubject: %s\n" % (
        host,
        ", ".join(fresh),
        (head + " " + commit_url).strip(),
        subject,
    )
    body += "".join("%s: %s %s\n" % (label, text, url) for label, text, url in links if label != "Commit")
    body += (
        "Each area was checked after it was applied (DNS: check-live-dns; DHCP: unit active; Postfix: postfix status)."
    )
    body += "".join("\n" + n for n in notes)
    body += "\n\nChange since the last confirmed commit:\n\n" + diff
    queue_mail(
        cfg,
        "home-wardenette on %s: applied %s (%s)" % (host, ", ".join(fresh), head[:7]),
        body,
        render_html(host, fresh, head, subject, notes, diff, links),
    )
    flush_mail(cfg)


def check(cfg, force=False):
    flush_mail(cfg)
    head = git(cfg, "rev-parse", "HEAD")
    if os.path.exists(os.path.join(cfg["state"], "HOLD")):
        note("HOME_WARDENETTE_HELD", head=head[:7])
        return 0
    upstream = git(cfg, "rev-parse", "@{upstream}")
    if upstream != head:
        return problem(
            cfg,
            head,
            "HOME_WARDENETTE_HEAD_NOT_UPSTREAM",
            "HEAD %s is not the upstream %s; the gate only trusts what the puller fast-forwarded"
            % (head[:7], upstream[:7]),
        )
    # Any --apply run marks this host as apply-enabled, including an unchanged HEAD and a baseline. That closes the
    # window after a pipx switch from the old copy (confirmed without the marker): the next apply timer stamps it before
    # a report-only run can advance the baseline.
    if cfg.get("apply"):
        write_state(cfg, "apply-enabled", "1")
    recorded_dir = read_state(cfg, "postfix-dir")
    # Survives a mirror/live wait after a Postfix-dir rebind dropped confirmed: without it the retry diffs from empty
    # and selects every area.
    rebind_base = read_state(cfg, "rebind-base")
    rebind_layout = False  # revalidate Postfix on a directory switch without expanding the restart list
    if read_state(cfg, "confirmed") and recorded_dir != cfg["postfix_dir"]:
        # Another Postfix directory means the old confirmation does not cover this host layout. Report-only must never
        # clear the apply checkpoint (a concurrent --apply can stamp apply-enabled and return BUSY after the check already
        # deleted confirmed). --check only validates the new layout; --apply keeps owed restarts, then rebinds.
        if not cfg.get("apply"):
            if read_state(cfg, "apply-enabled"):
                return problem(
                    cfg,
                    head,
                    "HOME_WARDENETTE_POSTFIX_DIR_MISMATCH",
                    "HOME_WARDENETTE_POSTFIX_DIR is %s but the last apply used %s; run --apply with the new directory (or restore the old one)"
                    % (cfg["postfix_dir"], recorded_dir or "unrecorded"),
                )
            # Check-only host (never applied): validate the new directory without touching confirmed/owed/postfix-dir
            # yet. Confirm records the new directory before the revision (and keeps rebind-base until then) so a crash
            # cannot leave a new confirmation paired with the old directory.
            rebind_layout = True
            note(
                "HOME_WARDENETTE_POSTFIX_DIR_CHANGED",
                was=recorded_dir or "unrecorded",
                now=cfg["postfix_dir"],
            )
        else:
            previous = read_state(cfg, "confirmed")
            # Prefer a check handoff base when present: confirmed may be a validation revision under another Postfix
            # directory, and comparing that to HEAD under this layout can invent a Postfix reload obligation.
            # Validation alone must not add one; genuine owed work from earlier apply attempts is merged below.
            pending_early = read_state(cfg, "pending-apply").split(None, 1)
            if pending_early:
                handoff = "" if pending_early[0] == "-" else pending_early[0]
                if handoff:
                    previous = handoff
            saved_owed = [a for a in read_state(cfg, "owed-areas").split(",") if a in AREA_NAMES]
            pending = changed_areas(cfg, previous, head, inputs=False) if previous else []
            # Keep owed restarts from a partial apply even when the new Git diff no longer lists them (a revert would
            # otherwise confirm without restarting the service back). Merge with the diff, then clear confirmed.
            merged = sorted(set(pending) | set(saved_owed))
            # Write the replacements before dropping confirmed: a crash between drop and write would otherwise look like
            # a fresh baseline and skip a leftover restart.
            if previous:
                rebind_base = previous
                write_state(cfg, "rebind-base", previous)
            if merged:
                write_state(cfg, "owed-areas", ",".join(merged))
            else:
                drop_state(cfg, "owed-areas")
            # Layout change only invalidates Postfix completion; keep DHCP/DNS applied-areas so a retry does not
            # restart services that already succeeded for this commit under the prior directory.
            applied_raw = read_state(cfg, "applied-areas").split(None, 1)
            if len(applied_raw) == 2 and applied_raw[0]:
                kept = [a for a in applied_raw[1].split(",") if a in AREA_NAMES and a != "postfix"]
                if kept:
                    write_state(cfg, "applied-areas", "%s %s" % (applied_raw[0], ",".join(kept)))
                else:
                    drop_state(cfg, "applied-areas")
            else:
                drop_state(cfg, "applied-areas")
            drop_state(
                cfg,
                "confirmed",
                "applied-postfix-dir",
                "first-seen",
                "grace-mirror",
                "grace-live",
                "attempts",
            )
            rebind_layout = True
            note(
                "HOME_WARDENETTE_POSTFIX_DIR_CHANGED",
                was=recorded_dir or "unrecorded",
                now=cfg["postfix_dir"],
            )
            write_state(cfg, "postfix-dir", cfg["postfix_dir"])
    else:
        # Unchanged layout, or no confirmation yet: keep the recorded directory in sync with the configured one.
        # An unfinished apply rebind leaves rebind-base + postfix-dir without confirmed; --check must not overwrite that
        # recorded layout (first-run with no checkpoint still initializes postfix-dir below).
        if rebind_base and recorded_dir and recorded_dir != cfg["postfix_dir"] and not cfg.get("apply"):
            return problem(
                cfg,
                head,
                "HOME_WARDENETTE_POSTFIX_DIR_MISMATCH",
                "HOME_WARDENETTE_POSTFIX_DIR is %s but an unfinished apply rebind used %s; run --apply with the new directory (or restore the old one)"
                % (cfg["postfix_dir"], recorded_dir),
            )
        write_state(cfg, "postfix-dir", cfg["postfix_dir"])
        # A prior --check mismatch writes last-error even though confirmed is untouched; once the operator restores the
        # recorded directory, clear only that code so --status is not stuck. Leave unrelated errors alone.
        last_err = read_state(cfg, "last-error")
        if last_err.startswith("HOME_WARDENETTE_POSTFIX_DIR_MISMATCH"):
            drop_state(cfg, "last-error")
    # An in-progress rebind (rebind-base still set after a failed validation or mirror wait) must keep validating
    # Postfix even though postfix-dir already matches — the first attempt wrote the directory before validating.
    if rebind_base and not rebind_layout:
        rebind_layout = True
    confirmed = read_state(cfg, "confirmed")
    owed_early = [a for a in read_state(cfg, "owed-areas").split(",") if a in AREA_NAMES]
    # Durable handoff from a --check that confirmed service work during the upgrade window (no apply-enabled yet): a
    # concurrent busy --apply can stamp the marker after the final apply-enabled read. pending-apply keeps the prior
    # revision and areas so the next --apply does not exit unchanged.
    pending_raw = read_state(cfg, "pending-apply").split(None, 1)
    pending_base = ""
    pending_areas = []
    if pending_raw:
        pending_base = "" if pending_raw[0] == "-" else pending_raw[0]
        if len(pending_raw) == 2:
            pending_areas = [a for a in pending_raw[1].split(",") if a in AREA_NAMES]
    if cfg.get("apply") and pending_base:
        # Areas a --check recorded may be for a different Postfix directory. Recalculate from the handoff base under
        # this apply's layout, and keep owed work an earlier apply already recorded.
        handoff_areas = changed_areas(cfg, pending_base, head, inputs=False)
        owed_early = sorted(set(owed_early) | set(handoff_areas))
        if owed_early:
            write_state(cfg, "owed-areas", ",".join(owed_early))
        pending_areas = handoff_areas
    # rebind-base means a prior confirmation existed: never treat an in-progress rebind as a first-apply baseline.
    baseline = cfg.get("apply") and not confirmed and not owed_early and not rebind_base
    if (
        baseline
    ):  # nothing was ever confirmed here: record where the services stand, never restart them to catch up with history
        cfg = dict(cfg, apply=False, baseline=True)
    if force and cfg.get("apply"):
        drop_state(cfg, "attempts", "applied-areas")
    tried = read_state(cfg, "attempts").split()
    if (
        cfg.get("apply")
        and len(tried) == 2
        and tried[0] == head
        and tried[1].isdigit()
        and int(tried[1]) >= cfg["tries"]
    ):
        return problem(
            cfg,
            head,
            "HOME_WARDENETTE_APPLY_GAVE_UP",
            "%s attempts to apply this commit failed (last: %s); the gate stops until a new commit or a revert, or until `home-wardenette --apply --force` is run by hand with the environment and privileges of the apply unit"
            % (tried[1], read_state(cfg, "apply-error") or "unknown"),
        )
    seen = read_state(cfg, "first-seen").split()
    unresolved = (
        len(seen) == 2 and seen[0] == head
    )  # an earlier evaluation of this HEAD did not finish (a forced run, a wait)
    if confirmed == head and not force and not unresolved and not rebind_layout:
        # An --apply must still run when owed work or a check handoff remains for this HEAD. A pending-apply base alone
        # (no areas yet) still counts: checks that switched Postfix directories can leave only the prior revision.
        if not (cfg.get("apply") and (owed_early or pending_areas or pending_base)):
            note("HOME_WARDENETTE_UNCHANGED", head=head[:7])
            return 0
    # Diff base: last confirmation, Postfix rebind survivor, or the revision a check handoff still owes.
    diff_base = confirmed or rebind_base
    if cfg.get("apply") and pending_base:
        # Apply the full handoff span even when HEAD moved past the check that wrote pending-apply (e.g. a docs-only
        # commit after a dhcp/pdns.conf change): restart hints and own areas must still see the earlier revision.
        diff_base = pending_base
    # A HEAD that is already confirmed is evaluated in full when it is evaluated again (forced, or unfinished before),
    # except an apply that is only finishing a pending-apply/owed handoff (diff against the handoff base).
    everything = force or (
        confirmed == head and not (cfg.get("apply") and (owed_early or pending_areas or pending_base))
    )
    areas = sorted(AREA_NAMES) if everything else changed_areas(cfg, diff_base, head)
    # What is applied: everything only on an explicit --apply --force. An evaluation that merely repeats (an unfinished or a
    # --check --force one) applies the areas that changed since the confirmed commit, which is none for a confirmed HEAD.
    owed = [
        a for a in read_state(cfg, "owed-areas").split(",") if a in AREA_NAMES
    ]  # started by an earlier run (this or an older commit), not confirmed
    own = sorted(AREA_NAMES) if force and cfg.get("apply") else changed_areas(cfg, diff_base, head, inputs=False)
    cfg = dict(
        cfg,
        own=own,
        owed=owed,
        forced=force,
        base=diff_base,
        hints=restart_hints(cfg, diff_base, head),
        rebind_layout=rebind_layout,
    )
    areas = sorted(set(areas) | set(owed))
    # A directory switch is not necessarily a Git change: the new tree may already match the confirmed revision. Still
    # validate Postfix there; do not add it to own/owed (no restart expansion).
    if rebind_layout:
        areas = sorted(set(areas) | {"postfix"})

    # first-seen marks that this HEAD was evaluated and not finished (so a later run re-evaluates). Grace clocks for the
    # mirror and live-DNS waits are separate: a validation failure must not make the first mirror mismatch look hours old.
    if len(seen) != 2 or seen[0] != head or not seen[1].isdigit():
        write_state(cfg, "first-seen", "%s %d" % (head, int(time.time())))

    try:
        snap = tempfile.mkdtemp(prefix="home-wardenette-tree-")  # 0700, root-private
    except OSError as exc:
        raise Gate("HOME_WARDENETTE_SNAPSHOT_FAILED", "cannot create a temporary directory: %s" % exc)
    try:
        code = evaluate(cfg, head, areas, snap)
    finally:
        shutil.rmtree(snap, ignore_errors=True)
    if baseline and code == 0 and read_state(cfg, "confirmed") == head:
        note("HOME_WARDENETTE_BASELINE", head=head[:7], applied="none")
    return code


def evaluate(cfg, head, areas, snap):
    """The mirror is verified for every area even when only some changed: a reverted change leaves nothing to validate, but
    the mirror must still be what HEAD says before HEAD is confirmed."""
    cfg = dict(cfg, tree=snap)
    if cfg.get("apply") and cfg.get(
        "forced"
    ):  # a forced apply owes every area from the start: a wait below must not drop that
        write_state(cfg, "owed-areas", ",".join(sorted(set(cfg["own"]) | set(cfg["owed"]))))
    differing, unsafe = snapshot(cfg, head, sorted(AREA_NAMES), snap, previous=cfg.get("base") or "")
    if differing:
        waited = grace_waited(cfg, head, "grace-mirror")
        # Decode paths keep surrogates for the filesystem; diagnostics must not raise when writing last-error.
        first_path = diag_path(differing[0])
        detail = "%d file(s) in %s differ from HEAD, first %s, for %ds" % (
            len(differing),
            cfg["mirror"],
            first_path,
            waited,
        )
        if waited < cfg["mirror_grace"]:
            note(
                "HOME_WARDENETTE_MIRROR_PENDING",
                head=head[:7],
                files=len(differing),
                first=first_path,
                waited="%ds" % waited,
            )
            return 0
        return problem(cfg, head, "HOME_WARDENETTE_MIRROR_STALE", detail)
    drop_state(cfg, "grace-mirror")
    # Mirror now matches: drop a resolved MIRROR_STALE from last-error so --status is not stuck when this run returns
    # APPLY_OWED before confirmation clears the rest of the state.
    last_err = read_state(cfg, "last-error")
    if last_err.startswith("HOME_WARDENETTE_MIRROR_STALE"):
        drop_state(cfg, "last-error")
    if unsafe:
        return problem(
            cfg,
            head,
            "HOME_WARDENETTE_VALIDATION_FAILED",
            "tracked symlink(s) lead out of the verified files: %s" % ", ".join(diag_path(p) for p in unsafe[:3]),
        )

    # Every evaluated run needs the interpreter to be complete: the validators import PyYAML, and so does the live DNS check
    # that runs even when no area changed. A held, busy or unchanged run never gets here, and so never needs it.
    try:
        check_validator_environment(cfg)
    except Gate as exc:  # through problem(), so the operator is mailed once per commit and --status shows it
        problem(cfg, head, exc.code, str(exc))
        return exc.status
    validators = {"dns": validate_dns, "dhcp": validate_dhcp, "postfix": validate_postfix}
    failed = []
    for area in areas:
        status, out = validators[area](cfg)
        if status != 0:
            failed.append("%s: exit %d: %s" % (area, status, out))
    if failed:
        # Validator detail can carry a raw filesystem name (e.g. a non-UTF-8 symlink under Postfix); escape before
        # problem() writes last-error / prints, matching diag_path used on mirror and unsafe-symlink paths.
        return problem(
            cfg,
            head,
            "HOME_WARDENETTE_VALIDATION_FAILED",
            "; ".join(diag_path(part) for part in failed),
        )

    # Always, not only when dns/ changed: after an unfinished evaluation the running server may serve a revision that is not HEAD.
    to_apply = sorted(set(cfg["own"]) | set(cfg["owed"]))
    if (
        cfg.get("apply") and to_apply
    ):  # recorded before anything can make this run wait, so a wait never drops the obligation
        write_state(cfg, "owed-areas", ",".join(to_apply))
    status, out = live_dns(cfg)
    if status == 1 and cfg.get("apply"):
        cfg = dict(cfg, behind=True)
        to_apply = sorted(
            set(to_apply) | {"dns"}
        )  # the server is behind its files: the reload this run makes it catch up
        done = [
            a for a in applied_areas(cfg, head) if a != "dns"
        ]  # even if DNS was applied earlier for this commit: it has slipped back
        if done:
            write_state(cfg, "applied-areas", "%s %s" % (head, ",".join(done)))
        else:
            drop_state(cfg, "applied-areas")
        drop_state(cfg, "grace-live")
    elif status == 1 and cfg.get("baseline"):
        # The first run only records where things stand: a server that is behind is reported, never a reason to stay
        # unconfirmed. A check that could not run (any other status) says nothing about the server: it takes the grace path.
        note("HOME_WARDENETTE_BASELINE_LIVE_DNS_NOT_CLEAN", head=head[:7], exit=status)
        drop_state(cfg, "grace-live")
    elif status != 0:
        # 1 = answers differ (the reload has not happened yet); anything else = the check itself could not run.
        code = "HOME_WARDENETTE_LIVE_DNS_BEHIND" if status == 1 else "HOME_WARDENETTE_LIVE_CHECK_FAILED"
        waited = grace_waited(cfg, head, "grace-live")
        if waited < cfg["live_grace"]:
            note("HOME_WARDENETTE_LIVE_DNS_PENDING", head=head[:7], exit=status, waited="%ds" % waited)
            return 0
        return problem(cfg, head, code, "check-live-dns exit %d after %ds: %s" % (status, waited, out))
    else:
        drop_state(cfg, "grace-live")

    if cfg.get("apply"):
        if (
            to_apply
        ):  # the obligation outlives this run (and this commit) until everything in it is applied and confirmed
            write_state(cfg, "owed-areas", ",".join(to_apply))
        outcome, fresh = apply_all(cfg, head, to_apply)
        if fresh:
            mail_applied(cfg, head, fresh)
        if outcome == "failed":  # only a failure counts toward the give-up: a sync race (pending) is not one
            tried = read_state(cfg, "attempts").split()
            count = int(tried[1]) if len(tried) == 2 and tried[0] == head and tried[1].isdigit() else 0
            write_state(cfg, "attempts", "%s %d" % (head, count + 1))
            return problem(cfg, head, "HOME_WARDENETTE_APPLY_FAILED", read_state(cfg, "apply-error"))
        if outcome == "pending":
            return 0

    owed = [
        n for n in ("attempts", "applied-areas", "owed-areas") if read_state(cfg, n)
    ]  # of any commit: HEAD may have moved on since the failed apply
    if owed and not cfg.get(
        "apply"
    ):  # an --apply run started on this commit and has not finished: only --apply may confirm it
        note("HOME_WARDENETTE_APPLY_OWED", head=head[:7], state=",".join(owed))
        return 0
    # Once a host has applied, report-only must not advance that baseline: after A is applied, --check on B with a
    # service change that validates would otherwise record B as confirmed and the next --apply would exit unchanged
    # without restarting. A check-only host (never --apply) still confirms so validation can move the baseline alone.
    # A Postfix-dir rebind on --check is the same: only --apply may record the new directory on an apply host.
    apply_checkpoint = to_apply or cfg.get("rebind_layout")
    if not cfg.get("apply") and not cfg.get("baseline") and apply_checkpoint and read_state(cfg, "apply-enabled"):
        note(
            "HOME_WARDENETTE_APPLY_OWED",
            head=head[:7],
            **({"areas": ",".join(to_apply)} if to_apply else {"rebind": cfg["postfix_dir"]}),
        )
        return 0
    prior_confirmed = read_state(cfg, "confirmed")
    prior_postfix_dir = read_state(cfg, "postfix-dir")
    # Handoff before confirmed: if a busy --apply stamps apply-enabled after the final marker read below, the next apply
    # still sees the prior revision and areas instead of treating HEAD as already applied. Only when a prior confirmation
    # exists (the first report-only run on a fresh host is a baseline, not work to replay). Keep the earliest base and
    # merge areas across successive checks; never clear pending-apply from --check. A directory-only check rebind with an
    # empty to_apply still records the prior revision so apply can diff the old layout's changes (without adding a reload
    # obligation for the directory switch itself).
    if prior_confirmed and not cfg.get("apply") and not cfg.get("baseline") and (to_apply or cfg.get("rebind_layout")):
        existing = read_state(cfg, "pending-apply").split(None, 1)
        existing_base = ""
        existing_areas = []
        if existing:
            existing_base = "" if existing[0] == "-" else existing[0]
            if len(existing) == 2:
                existing_areas = [a for a in existing[1].split(",") if a in AREA_NAMES]
        handoff_base = existing_base if existing_base else prior_confirmed
        handoff_areas = sorted(set(existing_areas) | set(to_apply))
        write_state(
            cfg,
            "pending-apply",
            ("%s %s" % (handoff_base, ",".join(handoff_areas))) if handoff_areas else handoff_base,
        )
    # Check-only rebind: record the new directory before confirmation. Writing confirmed first would leave a new
    # revision paired with the old directory if the process stopped mid-write; a later docs-only check under that old
    # directory would then confirm without validating Postfix there. Persist rebind-base first so a crash after the
    # directory write (and before confirmed) still forces Postfix revalidation on the next run.
    if cfg.get("rebind_layout") and not cfg.get("apply"):
        if prior_confirmed and not read_state(cfg, "rebind-base"):
            write_state(cfg, "rebind-base", prior_confirmed)
        write_state(cfg, "postfix-dir", cfg["postfix_dir"])
    write_state(cfg, "confirmed", head)
    # Upgrade race: --check saw no apply-enabled, then a concurrent --apply stamped it before we wrote confirmed. Roll
    # the confirmation (and any deferred Postfix-dir write) back so the next --apply still sees the service change.
    if not cfg.get("apply") and not cfg.get("baseline") and apply_checkpoint and read_state(cfg, "apply-enabled"):
        if prior_confirmed:
            write_state(cfg, "confirmed", prior_confirmed)
        else:
            drop_state(cfg, "confirmed")
        if cfg.get("rebind_layout"):
            if prior_postfix_dir:
                write_state(cfg, "postfix-dir", prior_postfix_dir)
            else:
                drop_state(cfg, "postfix-dir")
            if prior_confirmed:
                write_state(cfg, "rebind-base", prior_confirmed)
            else:
                drop_state(cfg, "rebind-base")
        note(
            "HOME_WARDENETTE_APPLY_OWED",
            head=head[:7],
            **({"areas": ",".join(to_apply)} if to_apply else {"rebind": cfg["postfix_dir"]}),
        )
        return 0
    if cfg.get("apply") or cfg.get("baseline"):
        write_state(cfg, "apply-enabled", "1")
        # Retire the handoff before dropping completion records: a crash between those removals would otherwise restore
        # the handoff and re-apply work that confirmed already records as done.
        drop_state(cfg, "pending-apply")
    # Retire work records before completion markers: a crash after dropping applied-areas but before owed-areas would
    # otherwise restart already-confirmed work (the retry gate treats owed without applied as unfinished).
    drop_state(cfg, "owed-areas", "rebind-base")
    clear = [
        "first-seen",
        "grace-mirror",
        "grace-live",
        "alerted",
        "last-error",
        "attempts",
        "applied-areas",
        "applied-postfix-dir",
        "apply-error",
    ]
    drop_state(cfg, *clear)
    if areas:
        note("HOME_WARDENETTE_CONFIRMED", head=head[:7], areas=",".join(areas))
    else:
        note("HOME_WARDENETTE_NOTHING_RELEVANT", head=head[:7])
    return 0


def status(cfg):
    head = "?"
    try:
        head = git(cfg, "rev-parse", "--short", "HEAD")
    except Gate as exc:
        head = "? (%s)" % exc
    print("head:        %s" % head)
    print("confirmed:   %s" % (read_state(cfg, "confirmed")[:7] or "never"))
    print(
        "held:        %s"
        % ("yes (%s/HOLD)" % cfg["state"] if os.path.exists(os.path.join(cfg["state"], "HOLD")) else "no")
    )
    for name, label in (("first-seen", "waiting since"), ("last-error", "last problem")):
        value = read_state(cfg, name)
        if value:
            print("%-12s %s" % (label + ":", value))
    return 0


# ---- --pull: keep the checkout current (runs as the puller's user, the only user with the repository credential) ----


def pull_settings(*, require_repo_lock: bool = True) -> dict[str, Any]:
    env = os.environ.get
    state_home = env("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    git_dir = required("HOME_WARDENETTE_GIT_DIR")
    state = env("HOME_WARDENETTE_PULL_STATE", os.path.join(state_home, "home-wardenette-pull"))
    return {
        "checkout": required("HOME_WARDENETTE_PULL_CHECKOUT"),
        "git_dir": git_dir,
        "state": state,
        # --pull --status never takes the lock; skip validation so an invalid override still prints last state.
        "repo_lock": repo_lock_setting(git_dir, state) if require_repo_lock else "",
        "git_timeout": number("HOME_WARDENETTE_PULL_GIT_TIMEOUT", "60"),
        "stale_after": number("HOME_WARDENETTE_PULL_STALE_AFTER", "3600"),
        "stale_lock_after": number("HOME_WARDENETTE_PULL_STALE_LOCK_AFTER", "600"),
        "mail_to": env("HOME_WARDENETTE_MAIL_TO", "root"),
        "mail_cmd": env("HOME_WARDENETTE_MAIL_CMD", "/usr/sbin/sendmail -t"),
        "mail_flush_budget": mail_flush_budget_setting(),
    }


# Git variables that move the repository, index or object store elsewhere. --git-dir and --work-tree do not override all of
# them, so a pull must not inherit them. The ones the deploy key needs (HOME, GIT_SSH_COMMAND, SSH_AUTH_SOCK) and the
# configuration variables stay.
GIT_LOCATION_VARIABLES = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_GRAFT_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
    "GIT_WORK_TREE",
)


def end_process_group(proc: subprocess.Popen, grace: float = 5.0) -> None:
    """SIGTERM the group, then SIGKILL whatever of it is left. The output pipes are no guide: a child that ignores SIGTERM
    and has closed them would let communicate() return while it keeps running."""
    deadline = time.monotonic() + grace
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        while time.monotonic() < deadline:
            proc.poll()  # reap the leader, which would otherwise keep the group alive as a zombie
            os.killpg(proc.pid, 0)
            time.sleep(0.05)
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass  # the group is gone
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def pull_git(
    cfg, *args, timeout=None, merge_stderr=True
):  # timeout=None: the same bound as the network steps, so a hung checkout cannot stall any call
    """(exit status, output). The only way --pull runs git: explicit git directory and work tree, no hooks, no fsmonitor, never a
    prompt. The caller's environment is kept (the deploy key and the SSH alias come from the puller's home), except the variables
    in GIT_LOCATION_VARIABLES. A timeout ends the whole process group, so an ssh child cannot outlive it."""
    cmd = [
        "git",
        "--git-dir=" + cfg["git_dir"],
        "--work-tree=" + cfg["checkout"],
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
    ] + list(args)
    timeout = cfg["git_timeout"] if timeout is None else timeout
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
            text=True,
            env=dict(
                {name: value for name, value in os.environ.items() if name not in GIT_LOCATION_VARIABLES},
                GIT_TERMINAL_PROMPT="0",
            ),
            cwd="/",
            start_new_session=True,
        )
    except OSError as exc:
        return 127, "cannot run git: %s" % exc
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        end_process_group(proc)
        return 124, "timed out after %ds" % timeout
    return proc.returncode, out.strip()


def pull_head(cfg, *args):
    """One revision id from `git rev-parse`, read from stdout alone and checked to be hexadecimal, or "?": diagnostics on
    stderr (GIT_TRACE, a warning) must never be mistaken for, or compared as, a commit id."""
    status, out = pull_git(cfg, *args, merge_stderr=False)
    first = out.splitlines()[0] if status == 0 and out else ""
    return first if re.fullmatch(r"[0-9a-f]{4,64}", first) else "?"


def parse_state_time(value: str) -> float | None:
    """Parse a state-file clock (integer seconds or fractional). Empty or non-numeric → None."""
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def pull_age(cfg, name):
    value = read_state(cfg, name)
    if not value and not os.path.exists(os.path.join(cfg["state"], name)):
        return "never"
    then = parse_state_time(value)
    if then is None:
        return "unreadable"
    return "%ds ago" % max(0, int(time.time() - then))


def pull_status(cfg):
    ahead = behind = "?"
    status, out = pull_git(cfg, "rev-list", "--left-right", "--count", "HEAD...@{upstream}")
    if status == 0 and len(out.split()) == 2:
        ahead, behind = out.split()
    print("checkout:      %s (git dir %s)" % (cfg["checkout"], cfg["git_dir"]))
    print("head:          %s" % pull_head(cfg, "rev-parse", "--short", "HEAD"))
    print("upstream:      %s (as of the last fetch)" % pull_head(cfg, "rev-parse", "--short", "@{upstream}"))
    print("ahead/behind:  %s ahead, %s behind" % (ahead, behind))
    print("last success:  %s" % pull_age(cfg, "last-sync"))
    if os.path.exists(os.path.join(cfg["state"], "first-failure")):
        print(
            "failing since: %s%s"
            % (
                pull_age(cfg, "first-failure"),
                " (mail sent)" if os.path.exists(os.path.join(cfg["state"], "alerted")) else "",
            )
        )
        if read_state(cfg, "last-error"):
            print("last error:    %s" % read_state(cfg, "last-error"))
    return 0


def pull_fail(cfg: dict[str, Any], code: str, message: str) -> int:
    """Record the failure, mail once per outage when it has lasted long enough, return 1."""
    now = int(time.time())
    try:
        write_state(cfg, "last-error", message)
    except OSError:
        pass  # only for --status: it must not decide when the outage started
    first = read_state(cfg, "first-failure")
    unrecorded = None
    if not first.isdigit():  # missing, empty or truncated (full disk, crash mid-write): the outage starts now
        first = str(now)
        try:
            write_state(cfg, "first-failure", first)
        except OSError as exc:
            unrecorded = exc
    print("ERROR: %s %s" % (code, message), flush=True)
    if unrecorded:
        # A start time nobody can read back would be "now" on every run, so the alert would never come due. Say so instead.
        print(
            "ERROR: HOME_WARDENETTE_PULL_STATE_UNWRITABLE cannot record when this outage started, so no alert mail "
            "will be sent: %s" % unrecorded,
            flush=True,
        )
        return 1
    if now - int(first) >= cfg["stale_after"] and not os.path.exists(os.path.join(cfg["state"], "alerted")):
        host = os.uname().nodename
        body = (
            "%s\n\nCode: %s\nNothing merged to the configuration repository reaches the services on %s until this is repaired.\n"
            "Look: journalctl -u home-wardenette-pull -n 20, then home-wardenette --pull --status with the environment of the unit (the settings that say where the checkout lives are in it, not in a login shell)."
            % (message, code, host)
        )
        if send_mail(
            cfg,
            "home-wardenette pull on %s: the configuration repository has not updated for %d minutes"
            % (host, (cfg["stale_after"] + 59) // 60),
            body,
        ):
            try:
                open(os.path.join(cfg["state"], "alerted"), "w").close()
            except OSError:
                pass
            note("HOME_WARDENETTE_PULL_ALERT_SENT", to=cfg["mail_to"], failing_for="%ds" % (now - int(first)))
        else:
            print(
                "ERROR: HOME_WARDENETTE_PULL_ALERT_FAILED to=%s (will try again on the next run)" % cfg["mail_to"],
                flush=True,
            )
    return 1


def git_blocker():
    """Why stale locks must be left alone: "git-running" when a git process runs on this host (a git credential helper does not count),
    "ps-failed" when the process list cannot be read, else None."""
    try:
        out = subprocess.run(["ps", "-A", "-o", "comm="], capture_output=True, text=True, timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return "ps-failed"
    for line in out.splitlines():
        name = os.path.basename(line.strip())
        if (name == "git" or name.startswith("git-")) and not name.startswith("git-credential"):
            return "git-running"
    return None


def pull_stale_locks(cfg):
    """Remove the *.lock files a killed git left in the git directory (a ref or packed-refs lock fails the fetch and an index lock fails
    the merge, both with "File exists", until someone deletes it: the checkout then stops updating for good). Runs under the pull lock, so no other
    --pull is running; a lock is removed only when it is older than HOME_WARDENETTE_PULL_STALE_LOCK_AFTER and no git process exists at
    all, because a younger lock may belong to a live git. One NOTE per file removed, one HOME_WARDENETTE_PULL_STALE_LOCK_KEPT when
    old locks exist but a git process (or an unreadable process list) keeps them; a file that cannot be removed is left for the pull
    to report. A candidate is identified (device, inode, modification time) before the process list is read and checked again just before
    it is removed: one that was refreshed or replaced meanwhile, or is no longer a regular file, is left alone (one
    HOME_WARDENETTE_PULL_STALE_LOCK_CHANGED), because it may belong to a git that started after the first look."""
    git_dir = cfg["git_dir"]
    found = []
    try:
        found += [os.path.join(git_dir, name) for name in os.listdir(git_dir) if name.endswith(".lock")]
        for root, _dirs, names in os.walk(os.path.join(git_dir, "refs")):
            found += [os.path.join(root, name) for name in names if name.endswith(".lock")]
    except OSError:
        return
    now = time.time()
    repo_lock = os.path.abspath(cfg.get("repo_lock") or "")
    old = {}
    for path in sorted(found):
        if repo_lock and os.path.abspath(path) == repo_lock:
            continue  # never unlink the shared repo flock, even if a custom path wrongly ends in .lock
        try:
            first = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISREG(first.st_mode) and now - first.st_mtime >= cfg["stale_lock_after"]:
            old[path] = first
    if not old:
        return
    blocker = git_blocker()
    if blocker:
        note("HOME_WARDENETTE_PULL_STALE_LOCK_KEPT", reason=blocker, locks=len(old))
        return
    for path, first in old.items():
        try:
            again = os.lstat(path)
            if not stat.S_ISREG(again.st_mode) or (again.st_dev, again.st_ino, again.st_mtime_ns) != (
                first.st_dev,
                first.st_ino,
                first.st_mtime_ns,
            ):
                note("HOME_WARDENETTE_PULL_STALE_LOCK_CHANGED", path=os.path.relpath(path, git_dir))
                continue
            os.unlink(path)
        except OSError:
            continue
        note(
            "HOME_WARDENETTE_PULL_STALE_LOCK_REMOVED",
            path=os.path.relpath(path, git_dir),
            age="%ds" % int(now - first.st_mtime),
        )


def pull_with_state_lock(cfg: dict[str, Any], then: Callable[[dict[str, Any]], int]) -> int:
    """Take the pull state lock and run then(cfg). Used both under a held repo lock (normal pull) and without one (missing
    git_dir: record PULL_NO_GIT_DIR / PULL_NO_CHECKOUT only). Contention is a busy skip; other flock errors exit 2 without
    outage writes (#328 finding 7). If the state lock file itself cannot be opened, return pull_fail(PULL_STATE_UNWRITABLE)
    without holding the lock (the state directory is unwritable, so that is the failure to report)."""
    try:
        lock = open(os.path.join(cfg["state"], "lock"), "w")
    except OSError:
        return pull_fail(cfg, "HOME_WARDENETTE_PULL_STATE_UNWRITABLE", "cannot open %s/lock" % cfg["state"])
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in LOCK_HELD:
                note("HOME_WARDENETTE_PULL_BUSY", lock=os.path.join(cfg["state"], "lock"))
                return 0
            # ENOLCK and friends: nothing ran. Exit 2 so the unit fails, but do not write first-failure/last-error —
            # #328 finding 7: pull must not update shared outage state without the lock (a concurrent success could
            # race-clear those files and leave a false outage or duplicate alert).
            print(
                "ERROR: HOME_WARDENETTE_PULL_LOCK_FAILED %s: %s" % (os.path.join(cfg["state"], "lock"), exc),
                flush=True,
            )
            return 2
        return then(cfg)


def pull_record_repo_lock_failure(cfg: dict[str, Any], code: str, message: str) -> int:
    """Skip Git after a persistent repo-lock failure. When the pull state lock is free, record an outage so --pull --status
    and the staleness mail can see it; normal lock contention is still a busy skip, not an outage. Without the state lock,
    print the repo-lock error and exit 2 without inventing outage state (#328 finding 7). If a concurrent pull already
    wrote last-sync at or after this failure was observed, skip recording so a superseded error cannot revive the outage.
    last-sync is fractional so a sync earlier in the same second does not suppress a later failure (and a later sync still does)."""
    failed_at = time.time()
    try:
        lock = open(os.path.join(cfg["state"], "lock"), "w")
    except OSError as exc:
        print("ERROR: %s %s" % (code, message), flush=True)
        print(
            "ERROR: HOME_WARDENETTE_PULL_STATE_UNWRITABLE cannot open %s/lock: %s" % (cfg["state"], exc),
            flush=True,
        )
        return 2
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as lock_exc:
            if lock_exc.errno in LOCK_HELD:
                note("HOME_WARDENETTE_PULL_BUSY", lock=os.path.join(cfg["state"], "lock"))
                return 0
            print("ERROR: %s %s" % (code, message), flush=True)
            print(
                "ERROR: HOME_WARDENETTE_PULL_LOCK_FAILED %s: %s" % (os.path.join(cfg["state"], "lock"), lock_exc),
                flush=True,
            )
            return 2
        last_sync = read_state(cfg, "last-sync")
        last_sync_t = parse_state_time(last_sync)
        if last_sync_t is not None and last_sync_t >= failed_at:
            note(
                "HOME_WARDENETTE_PULL_REPO_LOCK_SUPERSEDED",
                code=code,
                last_sync=last_sync,
                failed_at="%.6f" % failed_at,
            )
            return 0
        return pull_fail(cfg, code, message)


def pull(cfg: dict[str, Any]) -> int:
    try:
        os.makedirs(cfg["state"], exist_ok=True)
    except OSError as exc:
        print(
            "ERROR: HOME_WARDENETTE_PULL_STATE cannot create %s: %s" % (cfg["state"], exc), file=sys.stderr, flush=True
        )
        return 2

    # Shared repo lock first (#328 findings 15/17): excludes a concurrent gate from the same git directory, and covers
    # pull's own git writes. Mode state lock still serialises two pulls' outage-state updates. The default lock lives
    # under git_dir and open_lock_file does not mkdir it: a missing git_dir must stay PULL_NO_GIT_DIR, not a created empty dir.
    # An absolute override can open before git_dir exists; route that case through the state lock first so a held
    # external lock cannot turn a missing-directory outage into a busy skip. If git_dir returns while waiting for the
    # state lock, release it and retry the normal repo-lock path instead of recording a false outage.
    def missing_git(_cfg: dict[str, Any]) -> int:
        if os.path.isdir(cfg["git_dir"]):
            raise _GitDirReturned()
        if not os.path.isdir(cfg["checkout"]):
            return pull_fail(cfg, "HOME_WARDENETTE_PULL_NO_CHECKOUT", "%s is not a directory" % cfg["checkout"])
        return pull_fail(cfg, "HOME_WARDENETTE_PULL_NO_GIT_DIR", "%s is not a directory" % cfg["git_dir"])

    while True:
        try:
            if not os.path.isdir(cfg["git_dir"]):
                return pull_with_state_lock(cfg, missing_git)
            try:
                repo = open_lock_file(cfg["repo_lock"])
            except OSError as exc:
                if os.path.isdir(cfg["git_dir"]):
                    return pull_record_repo_lock_failure(
                        cfg, "HOME_WARDENETTE_REPO_LOCK_UNWRITABLE", "%s: %s" % (cfg["repo_lock"], exc)
                    )
                # Directory disappeared between the check above and open: record the outage under the state lock only.
                return pull_with_state_lock(cfg, missing_git)
            break
        except _GitDirReturned:
            continue
    with repo:
        try:
            fcntl.flock(repo, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in LOCK_HELD:
                note("HOME_WARDENETTE_PULL_BUSY", lock=cfg["repo_lock"])
                return 0
            return pull_record_repo_lock_failure(
                cfg, "HOME_WARDENETTE_REPO_LOCK_FAILED", "%s: %s" % (cfg["repo_lock"], exc)
            )

        def under_locks(_cfg: dict[str, Any]) -> int:
            # From here on every failure goes through pull_fail, so it counts toward the staleness alarm.
            if not os.path.isdir(cfg["checkout"]):
                return pull_fail(cfg, "HOME_WARDENETTE_PULL_NO_CHECKOUT", "%s is not a directory" % cfg["checkout"])
            if not os.path.isdir(cfg["git_dir"]):
                return pull_fail(cfg, "HOME_WARDENETTE_PULL_NO_GIT_DIR", "%s is not a directory" % cfg["git_dir"])
            pull_stale_locks(cfg)
            # The decisions below compare full ids ("?" when unreadable); the short form is only for messages, because
            # core.abbrev can make it as short as 4 characters and two unreadable short ids would compare equal.
            before_full = pull_head(cfg, "rev-parse", "HEAD")
            before = before_full[:7]
            status, out = pull_git(cfg, "fetch", "--prune", "origin", timeout=cfg["git_timeout"])
            if status != 0:
                return pull_fail(
                    cfg,
                    "HOME_WARDENETTE_PULL_FETCH_FAILED",
                    "head=%s %s" % (before, (out.splitlines() or [""])[-1][:160]),
                )
            status, out = pull_git(cfg, "merge", "--ff-only", "@{upstream}", timeout=cfg["git_timeout"])
            if status != 0:
                counted, text = pull_git(
                    cfg, "rev-list", "--left-right", "--count", "HEAD...@{upstream}", merge_stderr=False
                )
                counts = text.replace("\t", "/") if counted == 0 and text else "?"
                return pull_fail(
                    cfg,
                    "HOME_WARDENETTE_PULL_NOT_FAST_FORWARD",
                    "head=%s ahead/behind=%s %s" % (before, counts, (out.splitlines() or [""])[0][:160]),
                )
            # `merge --ff-only` also succeeds, changing nothing, when HEAD is ahead of upstream. The gate refuses such a
            # checkout (HEAD must equal its upstream), so a pull that left one must not count as a sync: it would clear the
            # outage state and keep the staleness alarm quiet while nothing merged can be applied.
            full_head = pull_head(cfg, "rev-parse", "HEAD")
            full_upstream = pull_head(cfg, "rev-parse", "@{upstream}")
            if "?" in (full_head, full_upstream):  # pull_head's "no answer": two of them are not agreement
                return pull_fail(
                    cfg,
                    "HOME_WARDENETTE_PULL_HEAD_UNREADABLE",
                    "head=%s cannot tell whether HEAD is upstream after the merge" % before,
                )
            if full_head != full_upstream:
                counted, text = pull_git(
                    cfg, "rev-list", "--left-right", "--count", "HEAD...@{upstream}", merge_stderr=False
                )
                counts = text.replace("\t", "/") if counted == 0 and text else "?"
                return pull_fail(
                    cfg,
                    "HOME_WARDENETTE_PULL_NOT_FAST_FORWARD",
                    "head=%s ahead/behind=%s HEAD is not upstream after the merge" % (before, counts),
                )
            after = full_head[:7]
            write_state(cfg, "last-sync", "%.6f" % time.time())
            drop_state(cfg, "first-failure", "alerted", "last-error")
            if before_full != full_head:
                listed, text = (
                    pull_git(cfg, "diff", "--name-only", before_full, full_head, merge_stderr=False)
                    if before_full != "?"
                    else (1, "")
                )
                note(
                    "HOME_WARDENETTE_PULL_UPDATED",
                    **{"from": before, "to": after, "files": len(text.splitlines()) if listed == 0 else "?"},
                )
            else:
                note("HOME_WARDENETTE_PULL_UNCHANGED", head=after)
            return 0

        return pull_with_state_lock(cfg, under_locks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--pull", action="store_true", help="fetch and fast-forward the checkout (runs as the puller's user)"
    )
    mode.add_argument("--check", action="store_true", help="one report-only run")
    mode.add_argument("--apply", action="store_true", help="one run that also applies what changed")
    parser.add_argument("--status", action="store_true", help="show the gate's state (with --pull: the puller's)")
    parser.add_argument(
        "--force",
        action="store_true",
        help="with --check or --apply: evaluate HEAD again even when it is confirmed (--apply then applies every area again)",
    )
    args = parser.parse_args(argv)
    if not (args.pull or args.check or args.apply or args.status):
        parser.error("one of --pull, --check, --apply or --status is required")
    try:
        if args.pull:
            return pull_status(pull_settings(require_repo_lock=False)) if args.status else pull(pull_settings())
        cfg = settings(require_repo_lock=not args.status)
        cfg["apply"] = args.apply
        if args.status:
            return status(cfg)
        os.makedirs(cfg["state"], exist_ok=True)
        # Stamp before the lock: a busy --apply must still mark this host, or a later --check can confirm service
        # changes that were never applied (upgrade window after the old copy left confirmed without the marker).
        if args.apply:
            write_state(cfg, "apply-enabled", "1")
        # Shared repo lock first (#328 findings 15/17): excludes a concurrent --pull from moving the checkout under the
        # gate, and covers the gate's git reads of the pinned directory. Mode state lock still serialises two gates.
        # Name a missing git_dir before blaming the lock (open_lock_file does not mkdir it). Retry queued mail under the
        # state lock only: do not run Git without the repo lock.
        if not os.path.isdir(cfg["git_dir"]):
            mail_status = flush_mail_under_state_lock(cfg)
            # Busy (0) or state-lock failure (2): the helper already reported; do not overlay GIT_FAILED.
            if mail_status is not None:
                return mail_status
            print(
                "ERROR: HOME_WARDENETTE_GIT_FAILED %s is not a directory" % cfg["git_dir"],
                file=sys.stderr,
                flush=True,
            )
            return 2
        try:
            repo = open_lock_file(cfg["repo_lock"])
        except OSError as exc:
            # Still report the repo-lock error; mail retry may add STATE_UNWRITABLE / LOCK_FAILED.
            flush_mail_under_state_lock(cfg)
            print(
                "ERROR: HOME_WARDENETTE_REPO_LOCK_UNWRITABLE %s: %s" % (cfg["repo_lock"], exc),
                file=sys.stderr,
                flush=True,
            )
            return 2
        with repo:
            try:
                fcntl.flock(repo, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in LOCK_HELD:
                    mail_status = flush_mail_under_state_lock(cfg)
                    # Propagate state-lock ENOLCK / open failure: must not look like a successful busy skip.
                    if mail_status == 2:
                        return 2
                    note("HOME_WARDENETTE_BUSY", lock=cfg["repo_lock"])
                    return 0
                flush_mail_under_state_lock(cfg)
                print(
                    "ERROR: HOME_WARDENETTE_REPO_LOCK_FAILED %s: %s" % (cfg["repo_lock"], exc),
                    file=sys.stderr,
                    flush=True,
                )
                return 2
            with open(os.path.join(cfg["state"], "lock"), "w") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    if exc.errno in LOCK_HELD:
                        note("HOME_WARDENETTE_BUSY", lock=os.path.join(cfg["state"], "lock"))
                        return 0
                    print(
                        "ERROR: HOME_WARDENETTE_LOCK_FAILED %s: %s" % (os.path.join(cfg["state"], "lock"), exc),
                        file=sys.stderr,
                        flush=True,
                    )
                    return 2
                code = check(cfg, args.force)
                write_state(cfg, "last-run", "%d %d" % (time.time(), code))
                return code
    except Gate as exc:
        print("ERROR: %s %s" % (exc.code, exc), file=sys.stderr, flush=True)
        return exc.status
    except OSError as exc:
        print("ERROR: HOME_WARDENETTE_STATE_UNWRITABLE %s" % exc, file=sys.stderr, flush=True)
        return 2


class _GitDirReturned(Exception):
    """git_dir appeared while waiting for the pull state lock; retry the normal repo-lock path."""


def _path_under(path: str, root: str) -> bool:
    """True when path is root or a descendant, after realpath (so a symlink out of state is not treated as inside it)."""
    real_path = os.path.realpath(path)
    real_root = os.path.realpath(root)
    return real_path == real_root or real_path.startswith(real_root + os.sep)


if __name__ == "__main__":
    sys.exit(main())
