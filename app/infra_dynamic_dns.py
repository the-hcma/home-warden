"""Dynamic DNS watcher for infra-health (#378).

The dynamic DNS job mails its own failures, which only works while it runs. This module checks it from outside:
it reads the job's settings and last-check state and asks public DNS what is published. It never writes to
Cloudflare and never runs the job.

Checks, each a row with the role `dynamic-dns`:

- **configuration**: skipped when the job is off; failing when it is on with no names, or when the last check was made
  with other settings than these (a publisher that reads a different config file).
- **freshness**: the last check is newer than `DYNAMIC_DNS_MAX_AGE_SEC` (default 20 minutes, since a full batch can
  run about 11 minutes).
- **last result**: the last check succeeded; the row carries the recorded error otherwise.
- **published records**: per name, a public resolver's A and AAAA match what the last check published. A name that
  publishes no AAAA must have none. A mismatch fails only after it has lasted `DYNAMIC_DNS_DRIFT_GRACE_SEC` (default
  three record TTLs, at least 30 minutes, since a record that was missing can stay cached as absent for the zone's
  negative TTL), so a fresh update that is still propagating is not reported. When the resolver cannot be reached the
  row is a skip, not a failure.
- **peer silence**: a name that follows a peer fails when that peer has not answered for `DYNAMIC_DNS_PEER_SILENT_SEC`
  (default 1 hour). A shorter silence is not a finding: the job leaves the existing AAAA alone.
- **flapping**: more than `DYNAMIC_DNS_FLAP_CHANGES` record updates of one name in `DYNAMIC_DNS_FLAP_WINDOW_SEC`
  (defaults 4 and 1 hour) fails. That is the signature of two publishers alternating addresses.

The first sighting of a mismatch (per name, type and expected address) is kept in a small file
(`DYNAMIC_DNS_DRIFT_FILE`) that only the scheduled
`infra-health-check --alert` pass writes; the web page reads it.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import math
import os
import re
import subprocess
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.catalog_health_settings import scratch_dir
from app.dynamic_dns import (
    FAMILIES_A,
    FAMILIES_AAAA,
    HISTORY_KEEP_SEC,
    DynamicDnsConfig,
    DynamicDnsState,
    DynamicDnsStorageError,
    load_dynamic_dns_config_strict,
    load_dynamic_dns_state,
)
from app.home_warden_config import config_path as config_file
from app.infra_probes import InfraResult

ROLE_DYNAMIC_DNS = "dynamic-dns"

DEFAULT_FLAP_CHANGES = 4
DEFAULT_FLAP_WINDOW_SEC = 3600.0
DEFAULT_MAX_AGE_SEC = 1200.0
DEFAULT_PEER_SILENT_SEC = 3600.0
MIN_DRIFT_GRACE_SEC = 1800.0
PUBLIC_RESOLVER = "1.1.1.1"
RESOLVE_TIMEOUT = 5.0
FUTURE_SKEW_SEC = 300.0
RESOLVE_WORKERS = 16

# (name, "A" | "AAAA") -> addresses, or None when no resolver could answer.
Resolver = Callable[[str, str], list[str] | None]


def dynamic_dns_drift_path() -> Path:
    return Path(os.environ.get("DYNAMIC_DNS_DRIFT_FILE", str(scratch_dir() / "dynamic-dns-drift.json")))


def _held(reason: str, names: tuple[str, ...] = (), skip: frozenset[str] = frozenset()) -> list[InfraResult]:
    """Skips for the checks that are not run, so their alert state is kept and not mistaken for a recovery."""
    addresses = ["freshness", "last check", "drift clock"]
    addresses.extend(f"{name} {kind}" for name in names for kind in ("A", "AAAA", "flap", "peer"))
    return [InfraResult(address, reason, ROLE_DYNAMIC_DNS, "skip") for address in addresses if address not in skip]


def probe_dynamic_dns(
    *,
    now: float | None = None,
    record: bool = False,
    resolver: Resolver | None = None,
    drift_path: Path | None = None,
    state_path: Path | None = None,
    config_path: Path | None = None,
) -> list[InfraResult]:
    """The watcher rows for this host. Checks that are not run come back as skips (never alerted, and they keep the
    alert state of a record), and `record` stores the drift times."""
    moment = time.time() if now is None else now
    problems: list[str] = []
    config: DynamicDnsConfig | None = None
    state: DynamicDnsState | None = None
    try:
        config = load_dynamic_dns_config_strict(config_path)
    except DynamicDnsStorageError as exc:
        problems.append(str(exc))
    try:
        state = load_dynamic_dns_state(state_path)
    except DynamicDnsStorageError as exc:
        problems.append(str(exc))
    adopted = state is not None and state.adopted
    if config is not None and not config.enabled and not adopted:
        problems = []  # a job that was never adopted is not judged by its state file, readable or not
    if problems:
        # Hold the records of whichever file could still be read, so their alert state is kept.
        # The names of whichever input could still be read: settings first, else the last check's own list.
        if config is not None:
            held = tuple(dict.fromkeys(config.names))
        else:
            held = tuple(dict.fromkeys(item.name for item in state.names)) if state is not None else ()
        return [
            InfraResult(
                "configuration",
                f"dynamic DNS settings or state unreadable: {'; '.join(problems)}",
                ROLE_DYNAMIC_DNS,
                "fail",
            ),
            *_held("not checked", held),
        ]
    assert config is not None  # no problems means both loads ran
    known = tuple(dict.fromkeys(config.names))
    if not config.enabled and not adopted:
        return [
            InfraResult(
                "configuration", "dynamic DNS is not enabled on this host (not checked)", ROLE_DYNAMIC_DNS, "skip"
            ),
            *_held("not checked", known),
        ]
    if not config.enabled:
        held = known or tuple(dict.fromkeys(item.name for item in state.names)) if state is not None else known
        return [
            InfraResult(
                "configuration",
                "dynamic DNS was switched off after it had been running; "
                "turn it back on, or delete the state file to retire it",
                ROLE_DYNAMIC_DNS,
                "fail",
            ),
            *_held("not checked", held),
        ]
    if not config.names:
        return [
            InfraResult("configuration", "dynamic DNS is on but lists no names", ROLE_DYNAMIC_DNS, "fail"),
            *_held("not checked", known),
        ]
    if state is None:
        return [
            InfraResult(
                "configuration",
                "dynamic DNS is on but has never recorded a check (is the timer running?)",
                ROLE_DYNAMIC_DNS,
                "fail",
            ),
            *_held("not checked", known),
        ]

    results = [
        _configuration(config, state, moment, config_path),
        _freshness(state, moment),
        _last_result(state),
    ]
    if results[1].status == "ok":
        results.extend(_published(config, state, moment, resolver or _dig_resolver, drift_path, record))
        results.extend(_peer_and_flap(config, state, moment))
    # Whatever was not run (a stale check, a record the job left alone, a pass that does not record) is held as a skip,
    # which never alerts and keeps a record's alert state instead of reading as a recovery.
    present = {result.address for result in results}
    reason = "not checked" if results[1].status == "ok" else "not checked while the last check is stale"
    results.extend(_held(reason, known, skip=frozenset(present)))
    return results


def _configuration(config: DynamicDnsConfig, state: DynamicDnsState, now: float, path: Path | None) -> InfraResult:
    """Fine when the last check was made with the settings this host has. A publisher that reads other settings (a
    different XDG_CONFIG_HOME) writes fresh, successful, empty state, so the two are compared. A change made in the
    last `DYNAMIC_DNS_MAX_AGE_SEC` is given that long to reach the next run."""
    listed = tuple(item.name for item in state.names)
    if state.enabled and not state.ok and not listed:
        # A run that failed before it reached any name (discovery, credentials, snapshot) records none; the
        # `last check` row carries that error, so comparing names would only add a false second alert.
        # A skip, not ok: an ok would read as a recovery of a configuration alert that was never resolved.
        return InfraResult(
            "configuration", "the last check failed before any name was handled", ROLE_DYNAMIC_DNS, "skip"
        )
    if state.enabled and set(listed) == set(config.names):
        return InfraResult(
            "configuration", f"dynamic DNS is on for {len(config.names)} name(s)", ROLE_DYNAMIC_DNS, "ok"
        )
    try:
        changed = config_file(path).stat().st_mtime
    except OSError:
        changed = 0.0
    if now - changed < _env_seconds("DYNAMIC_DNS_MAX_AGE_SEC", DEFAULT_MAX_AGE_SEC):
        return InfraResult(
            "configuration",
            "the settings changed recently; waiting for the next check to use them",
            ROLE_DYNAMIC_DNS,
            "skip",
        )
    return InfraResult(
        "configuration",
        "the last check was made with different settings (it is "
        f"{'enabled' if state.enabled else 'disabled'} with {len(listed)} name(s), these have {len(config.names)}); "
        "the job may read another config file",
        ROLE_DYNAMIC_DNS,
        "fail",
    )


def _wanted(config: DynamicDnsConfig, state: DynamicDnsState) -> list[tuple[str, str, set[str]]]:
    wanted: list[tuple[str, str, set[str]]] = []
    for item in state.names:
        if item.name not in config.names:
            continue  # no longer listed: the job does not own it, whatever the last check still says
        options = config.options_for(item.name)
        checks: list[tuple[str, set[str]]] = []
        if item.a in ("updated", "unchanged") and state.ipv4:
            checks.append(("A", {state.ipv4}))
        if options.families == FAMILIES_A or not config.ipv6:
            # The current settings decide first: a publisher still on older settings must not keep an unwanted AAAA.
            checks.append(("AAAA", set()))
        elif item.ipv6 and item.aaaa in ("updated", "unchanged"):
            checks.append(("AAAA", {_ip(item.ipv6)}))
        if options.families == FAMILIES_AAAA:
            checks = [check for check in checks if check[0] == "AAAA"]
        wanted.extend((item.name, kind, expected) for kind, expected in checks)
    return wanted


def _freshness(state: DynamicDnsState, now: float) -> InfraResult:
    limit = _env_seconds("DYNAMIC_DNS_MAX_AGE_SEC", DEFAULT_MAX_AGE_SEC)
    epoch = _epoch(state.checked_at)
    if epoch is None:
        return InfraResult(
            "freshness", f"the last check has no readable time ({state.checked_at!r})", ROLE_DYNAMIC_DNS, "fail"
        )
    if epoch > now + FUTURE_SKEW_SEC:
        return InfraResult(
            "freshness",
            f"the last check is stamped {_ago(epoch - now)} in the future (clock skew or a bad write)",
            ROLE_DYNAMIC_DNS,
            "fail",
        )
    age = now - epoch
    if age > limit:
        return InfraResult(
            "freshness",
            f"stale: the last check ran {_ago(age)} ago (limit {int(limit)}s); the timer may have stopped",
            ROLE_DYNAMIC_DNS,
            "fail",
        )
    return InfraResult("freshness", f"fresh: the last check ran {_ago(max(age, 0.0))} ago", ROLE_DYNAMIC_DNS, "ok")


def _flap(item_changes: tuple[str, ...], now: float) -> tuple[str, str]:
    # The state file keeps two hours of change times, so a longer window would silently undercount.
    window = min(_env_seconds("DYNAMIC_DNS_FLAP_WINDOW_SEC", DEFAULT_FLAP_WINDOW_SEC), HISTORY_KEEP_SEC)
    limit = int(_env_seconds("DYNAMIC_DNS_FLAP_CHANGES", float(DEFAULT_FLAP_CHANGES)))
    recent = 0
    for stamp in item_changes:
        epoch = _epoch(stamp)
        if epoch is not None and 0 <= now - epoch <= window:
            recent += 1
    if recent > limit:
        return "fail", f"{recent} record changes in the last {int(window)}s (limit {limit})"
    return "ok", f"{recent} record change(s) in the last {int(window)}s"


def _last_result(state: DynamicDnsState) -> InfraResult:
    if state.ok and not state.alerting:
        return InfraResult("last check", "the last check succeeded", ROLE_DYNAMIC_DNS, "ok")
    return InfraResult(
        "last check", f"the last check failed: {state.error or 'no error text recorded'}", ROLE_DYNAMIC_DNS, "fail"
    )


def _peer(
    config: DynamicDnsConfig,
    item_name: str,
    checked: bool,
    silent: bool,
    since: str,
    now: float,
    peer_key: str,
) -> InfraResult:
    address = f"{item_name} peer"
    options = config.options_for(item_name)
    if not options.ipv6_peer:
        return InfraResult(address, "this name does not follow a peer", ROLE_DYNAMIC_DNS, "skip")
    expected = f"{options.ipv6_peer}:{options.ipv6_peer_port}"
    if peer_key and peer_key != expected:
        return InfraResult(address, "the configured peer changed; waiting for the next probe", ROLE_DYNAMIC_DNS, "skip")
    if not checked:
        return InfraResult(address, "the last check did not probe this peer", ROLE_DYNAMIC_DNS, "skip")
    if not silent:
        return InfraResult(address, "the peer answered the last probe", ROLE_DYNAMIC_DNS, "ok")
    limit = _env_seconds("DYNAMIC_DNS_PEER_SILENT_SEC", DEFAULT_PEER_SILENT_SEC)
    epoch = _epoch(since) if since else None
    if epoch is None:
        return InfraResult(
            address, "the peer is silent; the silence start is not recorded yet", ROLE_DYNAMIC_DNS, "skip"
        )
    age = now - epoch
    if age > limit:
        return InfraResult(
            address,
            f"the peer has been silent for {_ago(age)} (limit {int(limit)}s); its AAAA is going stale",
            ROLE_DYNAMIC_DNS,
            "fail",
        )
    return InfraResult(
        address,
        f"the peer has been silent for {_ago(max(age, 0.0))}, within the {int(limit)}s limit",
        ROLE_DYNAMIC_DNS,
        "ok",
    )


def _peer_and_flap(config: DynamicDnsConfig, state: DynamicDnsState, now: float) -> list[InfraResult]:
    by_name = {item.name: item for item in state.names}
    rows: list[InfraResult] = []
    for name in dict.fromkeys(config.names):
        item = by_name.get(name)
        if item is None:
            missing = "the last check recorded no result for this name"
            rows.append(InfraResult(f"{name} flap", missing, ROLE_DYNAMIC_DNS, "skip"))
            rows.append(InfraResult(f"{name} peer", missing, ROLE_DYNAMIC_DNS, "skip"))
            continue
        status, detail = _flap(item.changes, now)
        rows.append(InfraResult(f"{name} flap", detail, ROLE_DYNAMIC_DNS, status))
        rows.append(
            _peer(config, name, item.peer_checked, item.peer_silent, item.peer_silent_since, now, item.peer_key)
        )
    return rows


def _published(
    config: DynamicDnsConfig,
    state: DynamicDnsState,
    now: float,
    resolver: Resolver,
    drift_path: Path | None,
    record: bool,
) -> list[InfraResult]:
    grace = _env_seconds("DYNAMIC_DNS_DRIFT_GRACE_SEC", max(MIN_DRIFT_GRACE_SEC, 3.0 * max(state.ttl, 0)))
    path = drift_path or dynamic_dns_drift_path()
    seen = _load_drift(path)
    rows: list[InfraResult] = []
    wanted = _wanted(config, state)
    # A record not asked about this pass (the job left it alone) keeps its running clock; a name no longer listed
    # loses it. The ones asked about are rewritten below.
    asked = tuple(f"{name} {kind} " for name, kind, _ in wanted)
    listed = tuple(f"{name} " for name in config.names)
    next_seen: dict[str, float] = {
        key: value for key, value in seen.items() if key.startswith(listed) and not key.startswith(asked)
    }
    # Asked together (16 at a time), so a blocked resolver costs one timeout per 16 lookups, not one per lookup.
    with ThreadPoolExecutor(max_workers=max(1, min(len(wanted), RESOLVE_WORKERS))) as pool:
        answers = list(pool.map(lambda query: resolver(query[0], query[1]), wanted))
    for (name, kind, expected), found in zip(wanted, answers, strict=True):
        address = f"{name} {kind}"
        prefix = f"{address} "
        if found is None:
            # An unanswered question is no evidence either way: keep any clock already running for this record.
            next_seen.update({key: value for key, value in seen.items() if key.startswith(prefix)})
            rows.append(
                InfraResult(
                    address, f"could not be checked (no answer from {PUBLIC_RESOLVER})", ROLE_DYNAMIC_DNS, "skip"
                )
            )
            continue
        actual = {_ip(entry) for entry in found}
        got = ", ".join(sorted(actual)) or "none"
        want = ", ".join(sorted(expected)) or "none"
        if actual == expected:
            rows.append(InfraResult(address, f"{got} matches what was published", ROLE_DYNAMIC_DNS, "ok"))
            continue
        # The expected address is part of the key: a new publication starts its own grace period.
        key = f"{prefix}{want}"
        # A first-seen time ahead of the clock (the clock was corrected backwards) restarts at now.
        first: float = min(seen.get(key, now), now)
        next_seen[key] = first
        if now - first >= grace:
            hint = "; the job never deletes records, so remove it in Cloudflare" if not expected else ""
            rows.append(
                InfraResult(
                    address,
                    f"public DNS has {got} but {want} was published "
                    f"({_ago(now - first)} so far, grace {int(grace)}s){hint}",
                    ROLE_DYNAMIC_DNS,
                    "fail",
                )
            )
        else:
            rows.append(
                InfraResult(
                    address,
                    f"public DNS has {got}, expected {want}; "
                    + (
                        f"within the {int(grace)}s grace"
                        if key in seen or record
                        else "not yet tracked (the scheduled infra-health pass times the grace)"
                    ),
                    ROLE_DYNAMIC_DNS,
                    # Not ok: that would read as a recovery of a record that is still wrong. A skip keeps its state.
                    "skip",
                )
            )
    if record:
        problem = _store_drift(path, next_seen)
        if problem:
            rows.append(InfraResult("drift clock", problem, ROLE_DYNAMIC_DNS, "fail"))
        else:
            rows.append(InfraResult("drift clock", "the grace clock is saved", ROLE_DYNAMIC_DNS, "ok"))
    return rows


def _dig_resolver(name: str, kind: str) -> list[str] | None:
    """The addresses of `kind` for `name`, `[]` for an answer with no such record, None when there is no answer.

    `dig +short` prints nothing for a SERVFAIL as it does for an empty answer, so the status is read from the reply.
    """
    try:
        proc = subprocess.run(
            [
                "dig",
                "+tries=1",
                f"+time={int(RESOLVE_TIMEOUT)}",
                "+noall",
                "+comments",
                "+answer",
                f"@{PUBLIC_RESOLVER}",
                name,
                kind,
            ],
            capture_output=True,
            text=True,
            timeout=RESOLVE_TIMEOUT + 2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    status = re.search(r"status: (\w+)", proc.stdout)
    if status is None or status.group(1) not in ("NOERROR", "NXDOMAIN"):
        return None
    found: list[str] = []
    for line in proc.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[2] == "IN" and fields[3] == kind:
            found.append(fields[4])
    return found


def _load_drift(path: Path) -> dict[str, float]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): float(v) for k, v in data.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


def _store_drift(path: Path, seen: dict[str, float]) -> str:
    """ "" when saved, else why not: a clock that cannot be saved would keep every mismatch inside its grace."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(seen, sort_keys=True), encoding="utf-8")
        temp.replace(path)
    except OSError as exc:
        return f"could not save the drift clock to {path}: {exc}"
    return ""


def _ip(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return text.strip()


def _epoch(text: str) -> float | None:
    try:
        return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _ago(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    return f"{seconds // 3600} h"


def _env_seconds(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    return value if math.isfinite(value) and value > 0 else default
