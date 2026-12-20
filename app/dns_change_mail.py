"""The mail `dns-sync --declared` sends after it changed (or failed to change) public DNS records.

It is laid out like the apply mail of home-wardenette (the gate in the served-config repository): a plain-text body
first, then an HTML alternative with a small facts table, yellow boxes for what needs a human, and the change as a
diff with added and removed lines coloured (`###` names a record set, `@@` the zone, `-` a record that goes, `+` one
that arrives). The HTML uses inline styles only (mail clients drop <style>), and text and background colours are always
set together, so dark mode stays readable. It is handed to sendmail like wardenette's mail; a failed hand-over is
reported to the caller, never raised.
"""

from __future__ import annotations

import email.message
import html
import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from app.mail_identity import (
    default_from_display_name,
    default_sendmail_from_address,
    format_from_header,
    provenance_footer,
    short_hostname,
    with_provenance,
)


@dataclass
class ChangeMail:
    """What a mail says: `facts` are (label, plain text, html or None) rows, `notes` need a human, `diff` is the
    change."""

    subject: str
    facts: list[tuple[str, str, str | None]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    diff: str = ""


DEFAULT_MAIL_CMD = "/usr/sbin/sendmail -t"


DEFAULT_MAIL_TO = "root"


DIFF_CHARS = 20000


DIFF_STYLE = {
    "+": "background:#e6ffec;color:#116329",
    "-": "background:#ffebe9;color:#82071e",
    "@": "background:#ddf4ff;color:#0550ae",
    "#": "background:#f6f8fa;color:#1f2328;font-weight:bold",
}


# Inherited GIT_* location vars make `git -C` use another repository; strip them so -C selects the checkout.
_GIT_LOCATION_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
)


def _git_env() -> dict[str, str]:
    """Process environment without Git repository-location variables, so `-C` selects the repository."""
    return {key: value for key, value in os.environ.items() if key not in _GIT_LOCATION_VARS}


def commit_links(repo_url: str, commit: str, subject: str) -> list[tuple[str, str, str]]:
    """(label, text, url) for the commit, the pull request and the issues a commit subject names. A squash-merge subject
    ends with " (#<pull request>)"; any other #N in it is an issue. Empty without a repository URL."""
    if not repo_url:
        return []
    links = [("Commit", commit[:12], f"{repo_url}/commit/{commit}")]
    pull = re.search(r"\(#(\d+)\)\s*$", subject)
    numbers = re.findall(r"#(\d+)", subject)
    if pull:
        numbers.pop()  # the trailing "(#N)" is the pull request itself; the rest are issues
        links.append(("Pull request", "#" + pull.group(1), f"{repo_url}/pull/{pull.group(1)}"))
    seen: set[str] = set()
    for number in numbers:
        if number not in seen:
            seen.add(number)
            links.append(("Issue", "#" + number, f"{repo_url}/issues/{number}"))
    return links


def declared_file_commit(path: Path) -> tuple[str, str, bool] | None:
    """(commit, subject, clean) for the git checkout holding `path`: the last commit that changed it, and whether the
    file on disk is exactly what that commit holds. A file that was never committed (untracked, or only staged) gives
    an empty commit and subject and `clean` False. None when `path` is not in a checkout (or git is missing or fails):
    the mail then says nothing about a commit. Raises `subprocess.TimeoutExpired` when git itself times out, so
    `--require-committed` can refuse with a timeout message instead of "not in a checkout"."""
    resolved = path.resolve()  # git is asked about the file itself, not about the symlink that led here
    directory = str(resolved.parent)

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", directory, *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env=_git_env(),
        )

    try:
        inside = git("rev-parse", "--is-inside-work-tree")
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return None
        log = git("log", "-1", "--format=%H%x00%s", "--", resolved.name)
        # --no-optional-locks: do not take index.lock while a concurrent pull/checkout may hold it
        # (path-unit settle and mail both run in that window).
        status = git("--no-optional-locks", "status", "--porcelain", "--", resolved.name)
    except subprocess.TimeoutExpired:
        # Re-raise so --require-committed can say "git timed out" instead of "not in a checkout".
        raise
    except (OSError, subprocess.SubprocessError):
        return None
    commit, _, subject = log.stdout.strip().partition("\x00")
    # SHA-1 (40) or SHA-256 (64) object ids.
    if log.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        return "", "", False
    return commit, subject, status.returncode == 0 and not status.stdout.strip()


def committed_blob_matches(path: Path, content: bytes, *, commit: str) -> bool | None:
    """True when `content` is exactly the working-tree form of `commit`'s blob for `path`.

    Uses `git cat-file --filters <commit>:<path>` from the repo root (so directory-anchored `.gitattributes`
    apply) and compares those bytes to `content`. That keeps `eol=` / smudge checkouts matching, and refuses a
    clean-filter collision that would make `hash-object --path` agree while the unfiltered file (what
    `load_declared` parses) still differs. Pass the commit pinned at the `--require-committed` check (not a
    floating `HEAD`) so a pull between that check and the read cannot pair new bytes with an older mail
    subject. None when `path` is not in a checkout (or git is missing or fails). Raises
    `subprocess.TimeoutExpired` when git times out. `commit` must be a full object id (40-char SHA-1 or
    64-char SHA-256 hex).
    """
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        return False
    resolved = path.resolve()

    def git_near(*args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            ["git", "-C", str(resolved.parent), *args],
            capture_output=True,
            timeout=10,
            check=False,
            env=_git_env(),
        )

    try:
        inside = git_near("rev-parse", "--is-inside-work-tree")
        if inside.returncode != 0 or inside.stdout.strip() != b"true":
            return None
        top = git_near("rev-parse", "--show-toplevel")
        if top.returncode != 0 or not top.stdout.strip():
            return None
        root = Path(top.stdout.decode().strip())
        try:
            rel = resolved.relative_to(root).as_posix()
        except ValueError:
            return None
        filtered = subprocess.run(
            ["git", "-C", str(root), "cat-file", "--filters", f"{commit}:{rel}"],
            capture_output=True,
            timeout=10,
            check=False,
            env=_git_env(),
        )
    except subprocess.TimeoutExpired:
        raise
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if filtered.returncode != 0:
        return False
    return filtered.stdout == content


def mail_settings() -> tuple[str, str]:
    """(recipient, sendmail command) from DNS_SYNC_MAIL_TO and DNS_SYNC_MAIL_CMD."""
    env = os.environ.get
    return env("DNS_SYNC_MAIL_TO", DEFAULT_MAIL_TO), env("DNS_SYNC_MAIL_CMD", DEFAULT_MAIL_CMD)


def repo_url_for(path: Path) -> str:
    """The https URL the mail links commits, pull requests and issues under: $DNS_SYNC_REPO_URL, else the `origin`
    remote of the checkout holding `path` (an ssh or credentialed URL becomes a plain https one), else empty."""
    configured = os.environ.get("DNS_SYNC_REPO_URL", "").strip()
    if configured:
        return configured.rstrip("/")
    try:
        proc = subprocess.run(
            ["git", "-C", str(path.resolve().parent), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    found = re.fullmatch(
        r"(?:git@([^:/]+):|ssh://git@([^/:]+)(?::\d+)?/|https://([^/]+)/)(.+?)(?:\.git)?/?", proc.stdout.strip()
    )
    if proc.returncode != 0 or not found:
        return ""
    # An ssh remote's port is the ssh port, not the web host's; an https remote's port is kept.
    host = (found.group(1) or found.group(2) or found.group(3)).rpartition("@")[2]
    return f"https://{host}/{found.group(4)}"


def render(mail: ChangeMail) -> tuple[str, str]:
    """(plain text, html) for `mail`."""
    plain = "\n".join(f"{label}: {text}" for label, text, _ in mail.facts)
    plain += "".join("\n" + note for note in mail.notes)
    plain += "\n\nChange:\n\n" + _clip(mail.diff)
    return plain, _render_html(mail)


def send(mail: ChangeMail, to: str, mail_cmd: str) -> bool:
    """Hand the mail to sendmail: multipart/alternative, the plain text first. False when sendmail fails or hangs."""
    plain, rich = render(mail)
    host = short_hostname()
    plain = with_provenance(plain, host=host, subsystem="declared DNS", trigger="change")
    footer = provenance_footer(host=host, subsystem="declared DNS", trigger="change")
    rich = _render_html(mail, footer=footer)
    message = email.message.EmailMessage()
    message["From"] = format_from_header(
        display_name=default_from_display_name(hostname=host),
        from_address=default_sendmail_from_address(),
    )
    message["To"], message["Subject"] = to, mail.subject
    # Bytes with an explicit charset and quoted-printable: a str would be normalised (a lone \r would become a newline).
    message.set_content(
        (plain + "\n").encode(), maintype="text", subtype="plain", cte="quoted-printable", params={"charset": "utf-8"}
    )
    message.add_alternative(
        rich.encode(), maintype="text", subtype="html", cte="quoted-printable", params={"charset": "utf-8"}
    )
    try:
        # Split like a shell would (quoted paths and arguments stay whole) but run without one. A command that is
        # empty or has unbalanced quotes cannot be run: a failed hand-over, never an exception after the DNS write.
        command = shlex.split(mail_cmd)
        if not command:
            return False
        proc = subprocess.run(command, input=message.as_bytes(), capture_output=True, timeout=60, check=False)
    except (ValueError, OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def _clip(diff: str) -> str:
    if len(diff) <= DIFF_CHARS:
        return diff
    shown = diff[:DIFF_CHARS].rsplit("\n", 1)[0]
    return shown + f"\n... {len(diff.split(chr(10))) - len(shown.split(chr(10)))} more line(s): see the snapshot"


def _render_html(mail: ChangeMail, *, footer: str = "") -> str:
    def esc(text: str) -> str:
        return html.escape(text, quote=True)

    rows = "".join(
        '<tr><td style="padding:2px 12px 2px 0;color:#57606a">%s</td><td style="padding:2px 0">%s</td></tr>'
        % (esc(label), rich if rich is not None else esc(text))
        for label, text, rich in mail.facts
    )
    notes = "".join(
        '<p style="margin:8px 0;padding:6px 10px;background:#fff8c5;color:#1f2328;border-left:3px solid #d4a72c">%s</p>'
        % esc(note)
        for note in mail.notes
    )
    shown = []
    for line in _clip(mail.diff).split("\n"):
        style = DIFF_STYLE.get(line[:1], "color:#1f2328") if not line.startswith("... ") else "color:#57606a"
        shown.append('<div style="%s;white-space:pre-wrap">%s</div>' % (style, esc(line) or "&nbsp;"))
    return (
        '<div style="font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;font-size:14px;color:#1f2328;'
        'background:#ffffff;padding:8px"><table style="border-collapse:collapse">%s</table>%s'
        '<p style="margin:14px 0 4px;font-weight:bold">Change</p>'
        '<div style="font-family:SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;border:1px solid #d0d7de;'
        'background:#ffffff">%s</div>%s</div>'
        % (
            rows,
            notes,
            "".join(shown),
            "" if footer == "" else '<p style="margin:14px 0 0;background:#ffffff;color:#1f2328">%s</p>' % esc(footer),
        )
    )
