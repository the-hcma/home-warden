"""What a systemd unit would run with, read the way systemd reads it (#317): `systemctl cat` text plus the unit's
`EnvironmentFile=`s. Nothing is evaluated by a shell, because a shell reads quotes, `$` and `;` differently."""

from __future__ import annotations

import glob
import pwd
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

Add = Callable[[str, str, str, str], None]
STATUS_FAIL = "fail"


@dataclass
class UnitSpec:
    name: str
    user: str = ""
    group: str = ""
    working_directory: str = ""
    environment: dict[str, str] = field(default_factory=dict)
    env_files: list[str] = field(default_factory=list)
    exec_start: list[str] = field(default_factory=list)


def effective_environment(spec: UnitSpec, env_file_values: dict[str, str]) -> dict[str, str]:
    """`Environment=` first, then the env files over it: systemd lets `EnvironmentFile=` win."""
    merged = dict(spec.environment)
    merged.update(env_file_values)
    return merged


def _read_env_file(path: Path, optional: bool, values: dict[str, str], add: Add) -> bool:
    """Merge one environment file into `values`; False after reporting a file that cannot be read. An optional file
    that is not there is skipped, but one that exists and cannot be parsed the way systemd does fails the check."""
    try:
        values.update(parse_env_file(path.read_text(encoding="utf-8")))
    except OSError as exc:
        if optional:
            return True
        add("env-file", str(path), STATUS_FAIL, f"unreadable: {exc.strerror or exc}")
    except ValueError as exc:  # not valid UTF-8, or syntax not mirrored here
        add("env-file", str(path), STATUS_FAIL, f"cannot be read the way systemd does: {exc}")
    else:
        return True
    return False


def load_environment(spec: UnitSpec, add: Add) -> dict[str, str] | None:
    """The unit's effective environment, or None after reporting (through `add`) an env file it could not read. A
    required `EnvironmentFile=` pattern that matches nothing fails; `-` makes a file or pattern optional. HOME falls
    back to the account's home, which is what systemd supplies for `User=`."""
    values: dict[str, str] = {}
    for env_file in spec.env_files:
        optional = env_file.startswith("-")
        pattern = env_file.removeprefix("-")
        if not pattern.startswith("/"):  # systemd ignores a path that is not absolute (a quoted one included)
            add("env-file", env_file, STATUS_FAIL, "EnvironmentFile= is not an absolute path: systemd ignores it")
            return None
        # systemd expands wildcards in EnvironmentFile= (sorted); a pattern that matches nothing is skipped.
        paths = [Path(m) for m in sorted(glob.glob(pattern))] if glob.has_magic(pattern) else [Path(pattern)]
        if not paths and not optional:
            add("env-file", pattern, STATUS_FAIL, "a required EnvironmentFile= pattern matches no file")
            return None
        for path in paths:
            if not _read_env_file(path, optional, values, add):
                return None
    env = effective_environment(spec, values)
    if "HOME" not in env:
        try:
            entry = pwd.getpwuid(int(spec.user)) if spec.user.isdecimal() else pwd.getpwnam(spec.user)
            env["HOME"] = entry.pw_dir
        except (KeyError, OverflowError):
            pass
    return env


_DOUBLE_ESCAPE = re.compile(r'\\(["\\`$])')


def _double_escape(match: re.Match[str]) -> str:
    """Inside double quotes systemd removes the backslash only before a quote, backslash, backtick or `$`; any other
    backslash stays."""
    return match.group(1)


def parse_env_file(text: str) -> dict[str, str]:
    """A systemd EnvironmentFile: `KEY=value` lines, `#` and `;` comments, one matching pair of quotes stripped (inside
    double quotes the backslash goes only before a quote, backslash, backtick or `$`), an unquoted backslash escaping
    the next character, a line that ends in a backslash continuing."""
    values: dict[str, str] = {}
    for line in logical_lines(text, keep_indent=True):
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if value[:1] in ("'", '"') and (len(value) < 2 or value[-1] != value[0]):
            raise ValueError("a quoted value that does not close on its own line (not supported)")
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = _DOUBLE_ESCAPE.sub(_double_escape, value[1:-1])
        elif len(value) >= 2 and value[0] == value[-1] == "'":
            value = value[1:-1]
        else:
            value = re.sub(r"\\(.)", r"\1", value)
        values[key.strip()] = value
    return values


def _continues(line: str, env_file: bool) -> bool:
    """A line continues only on an unescaped trailing backslash: an odd run of them (`\\\\` is an escaped one)."""
    run = len(line) - len(line.rstrip("\\"))
    return run % 2 == 1 if env_file else line.endswith("\\")


def logical_lines(text: str, joiner: str = "", keep_indent: bool = False) -> list[str]:
    """The settings lines systemd sees: a comment line (`#` or `;`) is dropped even in the middle of a continued
    setting and never continues, then a line that ends in a backslash is joined to the next with `joiner`. With
    `keep_indent` (environment files) the leading whitespace of a continuation line is part of the value."""
    lines: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line[:1] in ("#", ";"):
            continue
        if keep_indent and pending:
            line = raw.rstrip()
        if _continues(line, keep_indent):
            pending += line[:-1] + joiner
            continue
        line = pending + line
        pending = ""
        if line:
            lines.append(line)
    if pending.strip():
        lines.append(pending.strip())
    return lines


def parse_unit(name: str, text: str) -> UnitSpec:
    """Read the settings a mirror needs out of `systemctl cat` output (the unit file and its drop-ins, in order; an
    empty assignment resets a list, as in systemd; a line that ends in a backslash continues)."""
    spec = UnitSpec(name=name)
    for line in logical_lines(text, joiner=" "):
        if line[0] == "[" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        _apply(spec, key.strip(), value.strip())  # systemd allows spaces around the =
    return spec


def _apply(spec: UnitSpec, key: str, value: str) -> None:
    if key == "User":
        spec.user = value
    elif key == "Group":
        spec.group = value
    elif key == "WorkingDirectory":
        spec.working_directory = value.removeprefix("-")
    elif key == "Environment":
        _apply_environment(spec, value)
    elif key == "EnvironmentFile":
        _apply_list(spec.env_files, value)
    elif key == "ExecStart":
        _apply_list(spec.exec_start, value)


def _apply_environment(spec: UnitSpec, value: str) -> None:
    if not value:
        spec.environment.clear()
        return
    try:
        words = shlex.split(value)
    except ValueError:
        return
    for word in words:
        name, sep, setting = word.partition("=")
        if sep:
            spec.environment[name] = setting


def _apply_list(target: list[str], value: str) -> None:
    if value:
        target.append(value)
    else:
        target.clear()
