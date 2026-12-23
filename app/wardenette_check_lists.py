"""Offline shape check of every home-wardenette checks.yml."""

from __future__ import annotations

import stat
from pathlib import Path

from app.infra_agreement import AgreementResult
from app.wardenette_checks import load_checks
from app.wardenette_report import valid_host

CHECK_LISTS = "checks-valid"


def check_lists(home_dir: Path) -> list[AgreementResult]:
    """Offline shape check of every `hosts/*/home-wardenette/checks.yml`. Nothing is run."""
    files, problems = _check_list_files(home_dir)
    if problems and not files:
        return [AgreementResult(CHECK_LISTS, "; ".join(problems), "fail")]
    if not files:
        return [AgreementResult(CHECK_LISTS, "no hosts/*/home-wardenette/checks.yml file exists", "skip")]
    for path in files:
        host = path.parent.parent.name
        label = f"{host}/{path.name}"
        if not valid_host(host):
            problems.append(f"{label} is not under a valid host name")
            continue
        try:
            load_checks(path)
        except (OSError, ValueError) as exc:
            problems.append(f"{label}: {exc}")
    if problems:
        return [AgreementResult(CHECK_LISTS, "; ".join(problems), "fail")]
    return [AgreementResult(CHECK_LISTS, f"{len(files)} check list(s) are well formed", "ok")]


def _check_list_files(home_dir: Path) -> tuple[list[Path], list[str]]:
    """Every checks.yml under hosts/, and a problem for each host directory that cannot be examined."""
    hosts = home_dir / "hosts"
    try:
        kind = _entry_kind(hosts)
    except OSError as exc:
        return [], [f"cannot examine {hosts}: {exc.strerror or type(exc).__name__}"]
    if kind == "missing":
        return [], []
    if kind != "dir":
        return [], [f"{hosts} is not a directory"]
    try:
        entries = sorted(hosts.iterdir())
    except OSError as exc:
        return [], [f"cannot list {hosts}: {exc.strerror or type(exc).__name__}"]
    files: list[Path] = []
    problems: list[str] = []
    for host_dir in entries:
        try:
            host_kind = _entry_kind(host_dir)
            if host_kind == "missing":
                continue
            if host_kind != "dir":
                if host_dir.is_symlink():
                    problems.append(f"{host_dir.name}: host directory is not a directory")
                continue
            declared_dir = host_dir / "home-wardenette"
            dir_kind = _entry_kind(declared_dir)
            if dir_kind == "missing":
                continue
            if dir_kind != "dir":
                problems.append(f"{host_dir.name}/home-wardenette is not a directory")
                continue
            path = declared_dir / "checks.yml"
            kind = _declared_kind(path)
        except OSError as exc:
            problems.append(f"{host_dir.name}: cannot examine check list: {exc.strerror or type(exc).__name__}")
            continue
        if kind == "missing":
            continue
        if kind != "file":
            problems.append(f"{host_dir.name}/checks.yml is not a regular file")
            continue
        files.append(path)
    return files, problems


def _declared_kind(path: Path) -> str:
    """`missing`, `file`, or `other`. A dangling symlink is `other`, not absent."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "missing"
    if stat.S_ISREG(info.st_mode):
        return "file"
    return "other"


def _entry_kind(path: Path) -> str:
    """`missing`, `dir`, or `other`. A dangling symlink is `other`, not absent."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "missing"
    if stat.S_ISLNK(info.st_mode):
        try:
            info = path.stat()
        except FileNotFoundError:
            return "other"
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    return "other"
