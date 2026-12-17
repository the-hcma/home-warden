"""Judge what each host's home-wardenette reports (#383): the server side of the host checks.

`probe_wardenette` reads the stored reports (`app.wardenette_report`) and the hosts' declared check lists in the
served-config repository (`hosts/<host>/home-wardenette/checks.yml`, see its `wardenette-host-checks` rule) and returns
`InfraResult` rows, so the existing alert state, mail on a change and web page apply without a second path. Rows use the
role `wardenette`:

- `<host> reporting`: the host's report is fresh. It fails when the newest report is older than three of the host's own
  intervals, when its receive time is in the future, and when a host that declares checks has never reported (after a
  grace period that starts when the list last changed, so a host that has not pulled it yet is not blamed).
- `<host>: <check id>`: each check the host reported, with its own status. A declared check missing from a fresh report
  fails (the check stopped); inside the grace after the list changed it is a skip.
- `<host> checks.yml`: whether the declared list could be read.
- `declarations`: whether the hosts' check lists could be found at all.
- `reports`: whether every stored report could be read.

A check's row is `<host>: <check id>`, a separate namespace from the rows above (which have no colon), so a check named
`reporting` or `checks.yml` can never share an alert key with them.

A `skip` keeps whatever the alert state recorded, so rows the host cannot vouch for are skips whenever its report is not
fresh: the one `reporting` row carries the failure and the checks it stopped refreshing are not re-judged from old data
(an old `ok` would read as a recovery). A host that reports but declares nothing is shown, never failed for it.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from app.infra_probes import InfraResult
from app.timefmt import format_timestamp
from app.wardenette_report import Report, load_reports, valid_check_id, valid_host

ROLE_WARDENETTE = "wardenette"
# Rows that say the inventory behind the others is incomplete: while one fails, rows missing from a run may only be
# hidden by what could not be read, so the alert state keeps them (as it does while the catalog cannot be read).
INVENTORY_ADDRESSES = ("declarations", "reports")
LIST_SUFFIX = " checks.yml"
DEFAULT_GRACE_SECONDS = 3600.0
FUTURE_SKEW_SECONDS = 300.0
STALE_INTERVALS = 3


@dataclass(frozen=True)
class _Declared:
    ids: frozenset[str]
    modified: float


def grace_seconds() -> float:
    """How long a newly declared host or check may be missing from reports (`WARDENETTE_GRACE_SEC`, default 1 hour)."""
    raw = os.environ.get("WARDENETTE_GRACE_SEC")
    try:
        value = float(raw) if raw else DEFAULT_GRACE_SECONDS
    except ValueError:
        return DEFAULT_GRACE_SECONDS
    return value if math.isfinite(value) and value >= 0 else DEFAULT_GRACE_SECONDS


def held_key_prefixes(results: list[InfraResult]) -> tuple[str, ...]:
    """Alert-state key prefixes that must survive this run because what they were judged from could not be read.

    A reports or hosts directory that cannot be read holds every wardenette key; a host's list that cannot be read
    holds only that host's. Nothing outside the wardenette keys is held: one bad list never freezes the other roles.
    """
    prefixes: list[str] = []
    for result in results:
        if result.role != ROLE_WARDENETTE or result.status != "fail":
            continue
        if result.address in INVENTORY_ADDRESSES:
            return (f"{ROLE_WARDENETTE}:",)
        if result.address.endswith(LIST_SUFFIX) and ":" not in result.address:
            host = result.address[: -len(LIST_SUFFIX)]
            prefixes.extend((f"{ROLE_WARDENETTE}:{host}: ", f"{ROLE_WARDENETTE}:{host} "))
    return tuple(prefixes)


def probe_wardenette(*, grace: float | None = None, home_dir: Path, now: float, reports_dir: Path) -> list[InfraResult]:
    wait = grace_seconds() if grace is None else grace
    declared, unreadable, declarations_problem = _read_declared(home_dir)
    reports, problems = load_reports(reports_dir)
    broken = {
        name[: -len(".json")]: why
        for name, why in problems.items()
        if name.endswith(".json") and valid_host(name[: -len(".json")])
    }
    results: list[InfraResult] = []
    if declarations_problem is not None:
        results.append(InfraResult("declarations", declarations_problem, ROLE_WARDENETTE, "fail"))
    elif declared or unreadable:
        results.append(
            InfraResult("declarations", f"read the check lists of {len(declared)} hosts", ROLE_WARDENETTE, "ok")
        )
    # The whole directory cannot be read: no host can be judged, and the one problem is the `reports` row.
    blind = "" in problems
    hosts = sorted(set(declared) | set(unreadable) | set(reports) | set(broken))
    if hosts or problems:
        # `reports` is about the directory as a whole (it gates the alert state); one corrupt host file is that
        # host's `reporting` row, and a file that is no host's report is `report files`.
        results.append(
            InfraResult(
                "reports",
                problems[""] if blind else "the reports directory is readable",
                ROLE_WARDENETTE,
                "fail" if blind else "ok",
            )
        )
        strays = {name: why for name, why in problems.items() if name and name[: -len(".json")] not in broken}
        if blind:
            # Nothing was listed, so nothing can be said about the files: the row keeps its recorded state.
            results.append(InfraResult("report files", "the reports directory cannot be read", ROLE_WARDENETTE, "skip"))
        else:
            results.append(
                InfraResult(
                    "report files",
                    "; ".join(f"{name}: {why}" for name, why in sorted(strays.items()))
                    if strays
                    else "every stored file is a host report",
                    ROLE_WARDENETTE,
                    "fail" if strays else "ok",
                )
            )
    for host in hosts:
        results.extend(
            _host_results(
                host, declared.get(host), unreadable.get(host), reports.get(host), broken.get(host), blind, now, wait
            )
        )
    return results


def _host_results(
    host: str,
    declared: _Declared | None,
    unreadable: str | None,
    report: Report | None,
    broken: str | None,
    blind: bool,
    now: float,
    wait: float,
) -> list[InfraResult]:
    results: list[InfraResult] = []
    if unreadable is not None:
        results.append(InfraResult(f"{host} checks.yml", unreadable, ROLE_WARDENETTE, "fail"))
    elif declared is not None:
        results.append(InfraResult(f"{host} checks.yml", f"declares {len(declared.ids)} checks", ROLE_WARDENETTE, "ok"))
    if blind:
        # The stored reports cannot be listed at all: every row is held, so recorded state survives until they can be.
        fresh = False
        results.append(InfraResult(f"{host} reporting", "the stored reports cannot be read", ROLE_WARDENETTE, "skip"))
    elif broken is not None:
        # The stored report cannot be read: the host cannot be judged, but its declared checks keep their recorded
        # state (skips) so the recovery of a failing one is still mailed once a readable report arrives.
        fresh = False
        results.append(
            InfraResult(f"{host} reporting", f"its stored report cannot be read: {broken}", ROLE_WARDENETTE, "fail")
        )
    elif unreadable is not None and report is None:
        # A list that cannot be read, from a host that has not reported: one problem (the list), not two. There is
        # nothing to judge the host against until the list reads or the host reports.
        fresh = False
    else:
        fresh, row = _reporting_row(host, declared, unreadable is not None, report, now, wait)
        results.append(row)
    if report is not None:
        for check in report.checks:
            status = check.status if fresh else "skip"
            results.append(InfraResult(f"{host}: {check.check_id}", check.detail, ROLE_WARDENETTE, status))
    if declared is not None:
        reported = {c.check_id for c in report.checks} if report is not None else set()
        settling = now - declared.modified < wait
        for check_id in sorted(declared.ids - reported):
            if report is None and broken is None and not blind:
                continue
            if not fresh or settling:
                status = "skip"
            else:
                status = "fail"
            results.append(
                InfraResult(
                    f"{host}: {check_id}",
                    "declared in checks.yml but absent from the host's report",
                    ROLE_WARDENETTE,
                    status,
                )
            )
    return results


def _reporting_row(
    host: str, declared: _Declared | None, listed: bool, report: Report | None, now: float, wait: float
) -> tuple[bool, InfraResult]:
    address = f"{host} reporting"
    if report is None:
        if declared is not None and not declared.ids:
            return False, InfraResult(address, "declares no checks, so nothing is expected", ROLE_WARDENETTE, "ok")
        if declared is not None and now - declared.modified < wait:
            return False, InfraResult(address, "declared, waiting for its first report", ROLE_WARDENETTE, "skip")
        return False, InfraResult(address, "declares checks but has never reported", ROLE_WARDENETTE, "fail")
    age = now - report.received_at
    if age < -FUTURE_SKEW_SECONDS:
        return False, InfraResult(address, "the stored report is stamped in the future", ROLE_WARDENETTE, "fail")
    if age > STALE_INTERVALS * report.interval_seconds:
        return False, InfraResult(
            address,
            f"last report {format_timestamp(report.received_at)}, {_duration(age)} ago; "
            f"expected every {report.interval_seconds} s",
            ROLE_WARDENETTE,
            "fail",
        )
    note = "" if declared is not None or listed else " (no checks.yml declares this host)"
    return True, InfraResult(
        address,
        f"reported {_duration(max(age, 0.0))} ago, {len(report.checks)} checks{note}",
        ROLE_WARDENETTE,
        "ok",
    )


def _read_declared(home_dir: Path) -> tuple[dict[str, _Declared], dict[str, str], str | None]:
    declared: dict[str, _Declared] = {}
    unreadable: dict[str, str] = {}
    try:
        host_dirs = sorted(p for p in (home_dir / "hosts").iterdir() if p.is_dir())
    except FileNotFoundError:
        return declared, unreadable, None
    except OSError as e:
        return declared, unreadable, f"cannot list the hosts directory: {e}"
    for host_dir in host_dirs:
        if not valid_host(host_dir.name):
            continue
        path = host_dir / "home-wardenette" / "checks.yml"
        try:
            modified = path.stat().st_mtime
        except FileNotFoundError:
            continue
        except OSError as e:
            unreadable[host_dir.name] = f"cannot read {path.name}: {e}"
            continue
        try:
            declared[host_dir.name] = _Declared(ids=_declared_ids(path), modified=modified)
        except (OSError, ValueError, RecursionError, yaml.YAMLError) as e:
            unreadable[host_dir.name] = f"cannot read {path.name}: {e}"
    return declared, unreadable, None


def _declared_ids(path: Path) -> frozenset[str]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return frozenset()
    if not isinstance(data, dict):
        raise ValueError("the file must be a mapping")
    entries = data.get("checks")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise ValueError("checks must be a list")
    ids: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict) or not valid_check_id(entry.get("id")):
            raise ValueError(f"every check needs an id of letters, digits and ._:/@=+- (got {entry!r:.60})")
        ids.append(entry["id"])
    if len(set(ids)) != len(ids):
        raise ValueError("a check id appears twice")
    return frozenset(ids)


def _duration(seconds: float) -> str:
    total = int(seconds)
    if total < 120:
        return f"{total} s"
    if total < 7200:
        return f"{total // 60} min"
    return f"{total // 3600} h"
