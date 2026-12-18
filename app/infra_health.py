"""Check the infrastructure services and mail on a change (#276, phase 1).

`run_infra_health` reads the services from the served-config repository (`app.infra_catalog`), probes each address
(`app.infra_probes`) and, for a real run, mails the operator once when a service starts failing, again every
`resend_seconds` while it keeps failing, and once when it recovers: the same transition and resend shape as
`scripts/healthcheck` and `app.catalog_heal`. A dry run (`alert=False`) reports and writes nothing, not even the state.
A problem reading the served-config repository is a failing result of its own (role `catalog`), so a broken or
missing file is mailed like any other failure.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

from app.catalog_health_settings import wardenette_reports_dir
from app.infra_catalog import read_infra_catalog
from app.infra_dynamic_dns import probe_dynamic_dns
from app.infra_probes import InfraResult, probe_catalog
from app.infra_remote import held_key_prefixes as held_remote_prefixes
from app.infra_remote import probe_remote
from app.infra_rpz_freshness import probe_rpz_feeds
from app.infra_wardenette import held_key_prefixes, probe_wardenette
from app.smtp_config import SmtpConfig, smtp_send_ready
from app.smtp_service import SmtpConnectionParams, build_message, send_email, smtp_friendly_error
from app.timefmt import format_timestamp

# The scheduled unit stops at its `TimeoutStartSec` (30 minutes by default; a host that raises it in a drop-in sets
# `INFRA_HEALTH_RUN_TIMEOUT_SECONDS` to the same number of seconds). The remote pass starts after the catalog, feed,
# dynamic DNS and host-report probes, so its budget is what is left of the run's allowance (the timeout less
# START_RESERVE_SECONDS, which is left for alerting) and at most REMOTE_PASS_BUDGET_SECONDS; with nothing left the
# probes are skipped. Mail stops ALERT_RESERVE_SECONDS before the timeout: a notice not sent then is tried again by the
# next run.
ALERT_RESERVE_SECONDS = 60.0
REMOTE_PASS_BUDGET_SECONDS = 600.0
ROLE_CATALOG = "catalog"
RUN_TIMEOUT_ENV = "INFRA_HEALTH_RUN_TIMEOUT_SECONDS"
RUN_TIMEOUT_SECONDS = 1800.0
START_RESERVE_SECONDS = 300.0
RUN_ALLOWANCE_SECONDS = RUN_TIMEOUT_SECONDS - START_RESERVE_SECONDS


def remote_pass_budget(elapsed: float) -> float:
    """Seconds the remote probes may use when the run has already spent `elapsed`: what is left of the run's allowance,
    at most `REMOTE_PASS_BUDGET_SECONDS` and zero once the allowance is gone."""
    return max(0.0, min(REMOTE_PASS_BUDGET_SECONDS, run_timeout_seconds() - START_RESERVE_SECONDS - elapsed))


def run_infra_health(
    home_dir: Path,
    *,
    alert: bool,
    alert_to: str | None,
    now: float | None = None,
    resend_seconds: float,
    smtp_config: SmtpConfig | None,
    state_path: Path,
    timeout: float,
) -> list[InfraResult]:
    """All results, problems first; mails and records the state only when `alert` is set."""
    # One alert run at a time per state file, from the first probe to the saved state: two overlapping runs would both
    # mail the same transition, overwrite each other's state, or apply a result observed before the other run's
    # recovery. A busy lock fails the run, it never waits.
    with _state_lock(state_path) if alert else contextlib.nullcontext():
        started = time.monotonic()
        catalog = read_infra_catalog(home_dir)
        results = [InfraResult("", problem, ROLE_CATALOG, "fail") for problem in catalog.problems]
        results.extend(probe_catalog(catalog, timeout=timeout))
        moment = time.time() if now is None else now
        results.extend(probe_rpz_feeds(now=moment))
        results.extend(probe_dynamic_dns(now=moment, record=alert))
        results.extend(probe_wardenette(home_dir=home_dir, now=moment, reports_dir=wardenette_reports_dir()))
        results.extend(
            probe_remote(home_dir=home_dir, timeout=timeout, budget=remote_pass_budget(time.monotonic() - started))
        )
        if alert:
            state = _load_state(state_path)
            _alert_on_changes(
                results,
                state,
                alert_to=alert_to,
                deadline=started + run_timeout_seconds() - ALERT_RESERVE_SECONDS,
                now=moment,
                resend_seconds=resend_seconds,
                save=lambda: _save_state(state_path, state),
                smtp_config=smtp_config,
            )
            _save_state(state_path, state)
    return results


def run_timeout_seconds() -> float:
    """The unit's start timeout in seconds: `INFRA_HEALTH_RUN_TIMEOUT_SECONDS` when it is a number between ten minutes
    and a day, else the 30 minutes the shipped unit sets."""
    try:
        value = float(os.environ.get(RUN_TIMEOUT_ENV, ""))
    except ValueError:
        return RUN_TIMEOUT_SECONDS
    return value if 600.0 < value < 86400.0 else RUN_TIMEOUT_SECONDS


def _alert_on_changes(
    results: list[InfraResult],
    state: dict,
    *,
    alert_to: str | None,
    deadline: float | None = None,
    now: float,
    resend_seconds: float,
    save: Callable[[], None] | None = None,
    smtp_config: SmtpConfig | None,
) -> None:
    # Mail is bounded: past `deadline` (monotonic) nothing more is sent and the state stays as it was for what is left,
    # so the next run sends it; each delivered notice is saved at once, so a unit stopped in the middle of a long batch
    # does not repeat what already went out.
    deferred = 0

    def late() -> bool:
        return deadline is not None and time.monotonic() > deadline

    def delivered_note() -> None:
        if save is not None:
            save()

    def is_transition(result: InfraResult) -> bool:
        if result.status == "skip":
            return False
        return (result.status == "fail") != (state.get(_key(result), {}).get("last_status") == "bad")

    seen: set[str] = set()
    # A notice that has not gone out yet (a new failure or a recovery) is sent before a resend of one that has, so a
    # run that stops at its deadline never leaves a first notice behind for the sake of a repeat.
    for result in sorted(results, key=lambda r: not is_transition(r)):
        key = _key(result)
        if result.status == "skip":
            # Not probed this time: whatever was recorded for the address stays until a probe answers again.
            seen.add(key)
            continue
        seen.add(key)
        entry = state.setdefault(key, {})
        was_bad = entry.get("last_status") == "bad"
        is_bad = result.status == "fail"
        entry["detail"] = result.detail
        label = f"{result.role} {result.address}".strip()
        stamp = format_timestamp(now)
        # The recorded status moves only once the mail went out (or could only be logged, which is as far as an
        # unconfigured relay or recipient goes): a send that failed leaves the state as it was, so the next run tries
        # the same notice again instead of staying quiet for the resend interval.
        if is_bad:
            if was_bad and now - entry.get("last_alert_epoch", 0.0) < resend_seconds:
                continue
            if late():
                deferred += 1
                continue
            delivered = _send_alert(
                subject=f"home-warden infrastructure: {label} is failing",
                body=f"{result.detail}\n\nChecked {stamp}.",
                smtp_config=smtp_config,
                alert_to=alert_to,
            )
            if delivered:
                entry["last_alert_epoch"] = now
                entry["last_status"] = "bad"
                delivered_note()
        elif was_bad:
            if late():
                deferred += 1
                continue
            delivered = _send_alert(
                subject=f"home-warden infrastructure: {label} recovered",
                body=f"{result.detail}\n\nChecked {stamp}.",
                smtp_config=smtp_config,
                alert_to=alert_to,
            )
            if delivered:
                entry["last_status"] = "good"
                delivered_note()
        else:
            entry["last_status"] = "good"
    # A service that is no longer declared is dropped, so a later return is a new failure. A catalog problem that is
    # gone is a recovery of that problem (nothing else reports it as fixed), so it is mailed before it is dropped, and
    # kept for another try when that mail failed.
    # While the catalog is incomplete a service or a problem may be missing only because its file could not be read, so
    # what the state holds is kept: the recovery or the still-failing notice then comes out right once the file reads.
    incomplete = any(result.role == ROLE_CATALOG for result in results)
    held = held_key_prefixes(results) + held_remote_prefixes(results)
    for key in [k for k in state if k not in seen]:
        entry = state[key]
        if incomplete or key.startswith(held):
            # Catalog problems included: a problem missing from this run may only be hidden by a file that could not
            # be read, so it is announced as resolved only by a run whose read of the catalog is complete.
            continue
        if key.startswith(f"{ROLE_CATALOG}:") and entry.get("last_status") == "bad":
            if late():
                deferred += 1
                continue
            delivered = _send_alert(
                subject="home-warden infrastructure: a problem reading the served config is resolved",
                body=f"{entry.get('detail', '')}\n\nChecked {format_timestamp(now)}.",
                smtp_config=smtp_config,
                alert_to=alert_to,
            )
            if not delivered:
                continue
            del state[key]
            delivered_note()
            continue
        del state[key]
    if deferred:
        print(
            f"infra-health-check: {deferred} notice(s) not sent before the run's time limit; the next run sends them",
            file=sys.stderr,
        )


def _key(result: InfraResult) -> str:
    # The detail is part of the key for a catalog problem: two problems are two things to fix, and one going away is a
    # recovery of that problem, not of the other.
    return (
        f"{result.role}:{result.address}:{result.detail}"
        if result.role == ROLE_CATALOG
        else f"{result.role}:{result.address}"
    )


@contextlib.contextmanager
def _state_lock(path: Path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path.with_name(f"{path.name}.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError(f"another infra-health-check --alert run holds the lock on {path}") from exc
        yield
    finally:
        os.close(fd)


def _load_state(path: Path) -> dict:
    """The saved state; none (a first run) when there is no file or it is not JSON. A file that exists but cannot be
    read (permissions, a directory) raises, so the run stops before it mails instead of repeating notices."""
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(state, indent=2).encode("utf-8"))
    finally:
        os.close(fd)
    tmp.replace(path)


def _send_alert(*, subject: str, body: str, smtp_config: SmtpConfig | None, alert_to: str | None) -> bool:
    """True when the mail was sent, or when nothing is configured to send it with (it is then only logged, so the
    notice is not repeated on every run); False when sending failed. Never raises: a broken relay must not hide the
    rest of this run's report."""
    if not alert_to:
        print(f"infra-health-check: ALERT (no INFRA_HEALTH_ALERT_TO configured): {subject}\n{body}", file=sys.stderr)
        return True
    if smtp_config is None or not smtp_send_ready(smtp_config):
        print(f"infra-health-check: ALERT (SMTP not configured): {subject}\n{body}", file=sys.stderr)
        return True
    params = SmtpConnectionParams(
        from_address=smtp_config.from_address,
        host=smtp_config.host,
        mail_domain=smtp_config.mail_domain,
        password=smtp_config.password,
        port=smtp_config.port,
        username=smtp_config.username,
    )
    message = build_message(from_address=params.from_address, subject=subject, body=body, to_address=alert_to)
    try:
        send_email(params, message)
    except Exception as exc:
        print(
            f"infra-health-check: ALERT SEND FAILED ({smtp_friendly_error(exc, host=params.host)}): {subject}\n{body}",
            file=sys.stderr,
        )
        return False
    return True
