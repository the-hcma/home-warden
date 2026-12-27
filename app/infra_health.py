"""Check the infrastructure services and mail on a change (#276, phase 1).

`run_infra_health` reads the services from the served-config repository (`app.infra_catalog`), probes each address
(`app.infra_probes`) and, for a real run, mails the operator once when a service starts failing, again every
`resend_seconds` while it keeps failing, and once when it recovers: the same transition and resend shape as
`scripts/healthcheck` and `app.catalog_heal`. A dry run (`alert=False`) reports and writes nothing, not even the state.
A problem reading the served-config repository is a failing result of its own (role `catalog`), so a broken or
missing file is mailed like any other failure. The changes of one pass are batched into one mail per kind (#385).
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from app.catalog_health_settings import wardenette_reports_dir
from app.host_health_config import load_host_health_settings
from app.infra_catalog import read_infra_catalog
from app.infra_dynamic_dns import probe_dynamic_dns
from app.infra_host_resources import ROLE_HOST_RESOURCES, probe_host_resources_with
from app.infra_host_resources import held_key_prefixes as held_host_prefixes
from app.infra_probes import InfraResult, probe_catalog
from app.infra_remote import held_key_prefixes as held_remote_prefixes
from app.infra_remote import probe_remote
from app.infra_rpz_freshness import probe_rpz_feeds
from app.infra_rpz_provision import probe_rpz_provision
from app.infra_wardenette import held_key_prefixes, probe_wardenette
from app.mail_identity import short_hostname, with_provenance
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
MAX_ROWS_PER_MAIL = 50
NO_ALERT_RECIPIENT = "no alert recipient configured"
REMOTE_PASS_BUDGET_SECONDS = 600.0
ROLE_CATALOG = "catalog"
LEVEL_RANK = {"": 0, "warning": 1, "high": 2, "critical": 3}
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
        results.extend(probe_rpz_provision())
        results.extend(probe_dynamic_dns(now=moment, record=alert))
        host_settings = load_host_health_settings()
        results.extend(probe_host_resources_with(host_settings, record=alert))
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
                host_alert_to=host_settings.alert_to or alert_to,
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


# The subject of a mail that carries several rows, by kind of notice.
_BATCH_SUBJECTS = {
    "failing": "home-warden infrastructure: {count} checks are failing",
    "escalated": "home-warden infrastructure: {count} checks got worse",
    "recovered": "home-warden infrastructure: {count} checks recovered",
    "resend": "home-warden infrastructure: {count} checks are still failing",
    "resolved": "home-warden infrastructure: {count} problems reading the served config are resolved",
}
# The kinds of notice, in the order they are sent.
_NOTICE_KINDS = ("failing", "escalated", "recovered", "resolved", "resend")


@dataclass(frozen=True)
class _Notice:
    """One row of a mail: what to call it, what to say, and the state change to make once the mail is out."""

    apply: Callable[[], None]
    detail: str
    label: str
    # Where this notice goes when it is not the pass's own recipient (the host resource alarms have their own address).
    to: str | None = None


# The subject of a mail that carries one row, by kind of notice.
_SINGLE_SUBJECTS = {
    "failing": "home-warden infrastructure: {label} is failing",
    "escalated": "home-warden infrastructure: {label} got worse",
    "recovered": "home-warden infrastructure: {label} recovered",
    "resend": "home-warden infrastructure: {label} is failing",
    "resolved": "home-warden infrastructure: a problem reading the served config is resolved",
}


def _alert_on_changes(
    results: list[InfraResult],
    state: dict,
    *,
    alert_to: str | None,
    deadline: float | None = None,
    host_alert_to: str | None = None,
    now: float,
    resend_seconds: float,
    save: Callable[[], None] | None = None,
    smtp_config: SmtpConfig | None,
) -> None:
    # Notices are batched: the changes of one pass go out as one mail per kind (new failures, recoveries, resolved
    # catalog problems, failures still going), at most MAX_ROWS_PER_MAIL rows to a mail, so a burst of hundreds of
    # changes is a handful of deliveries. A kind with a single row keeps its own subject. Mail is bounded: past
    # `deadline` (monotonic) nothing more is sent and the state stays as it was for what is left, so the next run sends
    # it; each delivered mail is saved at once, so a unit stopped in the middle of a long batch does not repeat what
    # a saved checkpoint covers (a stop after a mail went out and before its save can send that last batch again).
    # Kinds go in the order new failures, recoveries, resolved problems, resends, so a run that stops
    # at its deadline never leaves a first notice behind for the sake of a repeat.
    pending: dict[str, list[_Notice]] = {kind: [] for kind in _NOTICE_KINDS}

    def is_transition(result: InfraResult) -> bool:
        if result.status == "skip":
            return False
        entry = state.get(_key(result), {})
        if (result.status == "fail") != (entry.get("last_status") == "bad"):
            return True
        return result.status == "fail" and _rank(result) > LEVEL_RANK.get(str(entry.get("last_level", "")), 0)

    seen: set[str] = set()
    stamp = format_timestamp(now)
    for result in sorted(results, key=lambda r: not is_transition(r)):
        key = _key(result)
        if result.role == ROLE_CATALOG and key in seen:
            # Identical catalog problems (a repeated DHCP option) share one alert key, so they are one notice.
            continue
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
        recipient = host_alert_to if result.role == ROLE_HOST_RESOURCES else None
        # The recorded status moves only once the mail went out (or could only be logged, which is as far as an
        # unconfigured relay or recipient goes): a send that failed leaves the state as it was, so the next run tries
        # the same notice again instead of staying quiet for the resend interval.
        if is_bad:
            rank, earlier = _rank(result), LEVEL_RANK.get(str(entry.get("last_level", "")), 0)
            interval = float(getattr(result, "resend_seconds", 0.0) or 0.0) or resend_seconds
            escalated = was_bad and rank > earlier
            if was_bad and rank < earlier:
                # Eased off but still bad: remembered, not mailed, and the next reminder is due one interval of the
                # new level from now, whatever the old deadline was.
                entry["last_level"] = str(getattr(result, "level", ""))
                entry["last_alert_epoch"] = now
                continue
            if was_bad and not escalated and now - entry.get("last_alert_epoch", 0.0) < interval:
                continue
            if rank:
                label = f"{label} ({getattr(result, 'level', '')})"
            kind = "escalated" if escalated else "resend" if was_bad else "failing"
            pending[kind].append(
                _Notice(
                    label=label,
                    detail=result.detail,
                    apply=_mark_failing(entry, now, str(getattr(result, "level", ""))),
                    to=recipient,
                )
            )
        elif was_bad:
            pending["recovered"].append(
                _Notice(label=label, detail=result.detail, apply=_mark_good(entry), to=recipient)
            )
        else:
            entry["last_status"] = "good"
    # A service that is no longer declared is dropped, so a later return is a new failure. A catalog problem that is
    # gone is a recovery of that problem (nothing else reports it as fixed), so it is mailed before it is dropped, and
    # kept for another try when that mail failed.
    # While the catalog is incomplete a service or a problem may be missing only because its file could not be read, so
    # what the state holds is kept: the recovery or the still-failing notice then comes out right once the file reads.
    incomplete = any(result.role == ROLE_CATALOG for result in results)
    held = held_key_prefixes(results) + held_remote_prefixes(results) + held_host_prefixes(results)
    for key in [k for k in state if k not in seen]:
        entry = state[key]
        if incomplete or key.startswith(held):
            # Catalog problems included: a problem missing from this run may only be hidden by a file that could not
            # be read, so it is announced as resolved only by a run whose read of the catalog is complete.
            continue
        if key.startswith(f"{ROLE_CATALOG}:") and entry.get("last_status") == "bad":
            role, address, _ = key.split(":", 2)
            pending["resolved"].append(
                _Notice(
                    label=f"{role} {address}".strip(), detail=str(entry.get("detail", "")), apply=_drop_key(state, key)
                )
            )
            continue
        del state[key]
    deferred = 0
    for kind in _NOTICE_KINDS:
        # One mail per kind and recipient: the host resource alarms may go to an address of their own.
        by_recipient: dict[str | None, list[_Notice]] = {}
        for notice in pending[kind]:
            by_recipient.setdefault(notice.to or alert_to, []).append(notice)
        for to, notices in by_recipient.items():
            for start in range(0, len(notices), MAX_ROWS_PER_MAIL):
                batch = notices[start : start + MAX_ROWS_PER_MAIL]
                if deadline is not None and time.monotonic() > deadline:
                    deferred += len(batch)
                    continue
                subject, body = _compose_batch(kind, batch, stamp)
                if not _send_alert(subject=subject, body=body, smtp_config=smtp_config, alert_to=to, trigger=kind):
                    continue
                for notice in batch:
                    notice.apply()
                if save is not None:
                    save()
    if deferred:
        print(
            f"infra-health-check: {deferred} notice(s) not sent before the run's time limit; the next run sends them",
            file=sys.stderr,
        )


def _compose_batch(kind: str, notices: list[_Notice], stamp: str) -> tuple[str, str]:
    """Subject and body of one mail. A single row reads as it always did; several are listed in the body."""
    if len(notices) == 1:
        notice = notices[0]
        subject = _SINGLE_SUBJECTS[kind].format(label=notice.label)
        return subject, f"{notice.detail}\n\nChecked {stamp}."
    subject = _BATCH_SUBJECTS[kind].format(count=len(notices))
    lines = "\n\n".join(f"- {notice.label}: {notice.detail}" for notice in notices)
    return subject, f"{lines}\n\nChecked {stamp}."


def _drop_key(state: dict, key: str) -> Callable[[], None]:
    def apply() -> None:
        state.pop(key, None)

    return apply


def _key(result: InfraResult) -> str:
    # The detail is part of the key for a catalog problem: two problems are two things to fix, and one going away is a
    # recovery of that problem, not of the other.
    return (
        f"{result.role}:{result.address}:{result.detail}"
        if result.role == ROLE_CATALOG
        else f"{result.role}:{result.address}"
    )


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


def _rank(result: InfraResult) -> int:
    """How serious a failing row says it is (0 for a row that has no levels)."""
    return LEVEL_RANK.get(str(getattr(result, "level", "")), 0)


def _mark_failing(entry: dict, now: float, level: str = "") -> Callable[[], None]:
    def apply() -> None:
        entry["last_alert_epoch"] = now
        entry["last_status"] = "bad"
        entry["last_level"] = level

    return apply


def _mark_good(entry: dict) -> Callable[[], None]:
    def apply() -> None:
        entry["last_status"] = "good"
        entry["last_level"] = ""

    return apply


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(state, indent=2).encode("utf-8"))
    finally:
        os.close(fd)
    tmp.replace(path)


def _send_alert(*, subject: str, body: str, smtp_config: SmtpConfig | None, alert_to: str | None, trigger: str) -> bool:
    """True when the mail was sent, or when nothing is configured to send it with (it is then only logged, so the
    notice is not repeated on every run); False when sending failed. Never raises: a broken relay must not hide the
    rest of this run's report."""
    body = with_provenance(body, host=short_hostname(), subsystem="infrastructure", trigger=trigger)
    if not alert_to:
        print(f"infra-health-check: ALERT ({NO_ALERT_RECIPIENT}): {subject}\n{body}", file=sys.stderr)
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
    try:
        message = build_message(
            from_address=params.from_address,
            from_display_name=smtp_config.from_display_name,
            subject=subject,
            body=body,
            to_address=alert_to,
        )
        send_email(params, message)
    except Exception as exc:
        print(
            f"infra-health-check: ALERT SEND FAILED ({smtp_friendly_error(exc, host=params.host)}): {subject}\n{body}",
            file=sys.stderr,
        )
        return False
    return True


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


def next_alarm_epochs(results: Sequence[InfraResult], state_path: Path) -> dict[str, float]:
    """For each failing host resource row that has already been mailed, the epoch its next reminder is due (read-only,
    from the saved alert state; a state that cannot be read shows none). A row with no entry has not been mailed, so
    it alarms at the next scheduled pass and has no time here."""
    try:
        state = _load_state(state_path)
    except OSError:
        return {}
    due: dict[str, float] = {}
    for result in results:
        interval = float(getattr(result, "resend_seconds", 0.0) or 0.0)
        entry = state.get(_key(result))
        if result.role != ROLE_HOST_RESOURCES or result.status != "fail" or not interval or not isinstance(entry, dict):
            continue
        if entry.get("last_status") == "bad":
            due[result.address] = float(entry.get("last_alert_epoch", 0.0)) + interval
    return due
