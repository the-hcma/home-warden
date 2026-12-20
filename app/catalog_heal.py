"""Detect and heal drift across a catalog's cert/DNS/upstream health (#57):
reuses app.catalog_checks.run_all's existing four dimensions as the
trigger, then repairs what home-warden can actually fix on its own --

  cert -- ensure_cert (shared with #110's app.catalog_register: add
          server_name to conf/certbot-domains, then invoke
          scripts/cert-renewer unchanged).
  dns  -- sync_dns_record (#109's Cloudflare write path, reused as-is).

coverage, local_dns, upstream and client_cert are alert-only, not healed here.
A coverage failure (#335) means nginx serves a name the catalog does not list, so
there is nothing to renew or restart until a person adds the entry. A runtime
failure (#342) means a unit declared for this machine is not active. This module
starts that unit only when apply_runtime is set (#343): one `systemctl start`
per down unit, never `restart`, and never a unit on another host. local_dns,
upstream and client_cert stay alert-only for the reasons below.
#108 never grew a live "add a record to zones.yml" primitive (only converter +
verify + reload-on-edit), upstream health is a sibling service's own
lifecycle home-warden doesn't own (see AGENTS.md's Service Registration
Orchestration section and #57's own non-goals), and the client CRL has its
own refresh timer (#160), so a client_cert failure means that timer or the
CA needs a human -- surfacing loudly is the honest "fix" for all three.

Confirm-first, but *per dimension*: `apply_cert`/`apply_dns`/`apply_runtime`
gate cert, DNS, and unit start independently rather than sharing one flag.
None set (the CLI default) previews every dimension without changing
anything or sending any alert -- a dry run is a manual look, not a
scheduled pass, so it neither mutates flap-protection state nor counts
against the alert-resend window. A down unit previews as `would-heal`.
Cert healing is safe to run unattended (matches `scripts/cert-renewer`'s
existing daily timer, and a bad cert-renewal attempt just fails, it
doesn't point anything anywhere) so the systemd timer always passes
`--apply-cert`. External-DNS healing can silently repoint a live domain
if the drift-detection logic itself has a bug, so the timer never passes
`--apply-dns` -- a real DNS repair only happens when an operator runs
`catalog-heal --apply-dns` by hand after reading the alert. Starting the
wrong unit is worse than an alert, so the timer never passes
`--apply-runtime` either. A real run (any apply flag set) touches
`heal_state_path()` and sends mail; a dimension whose own apply flag is
unset in a real run still reports `alert-only`, not `would-heal` --
"would-heal" means "this is a dry-run preview, nothing acted", while
"alert-only" means "this run was real, but this dimension wasn't
authorized to write".
"""

from __future__ import annotations

import fcntl
import json
import os
import socket
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path

from app.catalog_checks import CheckResult, run_all, sync_dns_record
from app.catalog_coverage import CONFIG_COVERAGE_SERVICE
from app.catalog_register import ensure_cert
from app.catalog_runtime import runtime_restart_refusal, start_down_units
from app.dynamic_dns import DynamicDnsStorageError, refused_owned_name
from app.mail_identity import short_hostname, with_provenance
from app.smtp_config import SmtpConfig, smtp_send_ready
from app.smtp_service import SmtpConnectionParams, build_message, send_email, smtp_friendly_error

# CheckResult.dimension values app.catalog_heal can actually repair.
# "client_cert", "coverage", "local_dns" and "upstream" stay alert-only.
_ACTIONABLE_DIMENSIONS = frozenset({"cert", "dns", "runtime"})

# HealStepResult.action values that mean "this needs a human's attention" --
# drives both alert-worthiness and the "did this fail" exit-code check.
_ALERT_WORTHY_ACTIONS = frozenset({"alert-only", "failed", "cooldown"})


class _NoCoverage:
    """Sentinel: heal_catalog was not asked to compare the served nginx config."""


_NO_COVERAGE = _NoCoverage()


@dataclass
class HealStepResult:
    service: str
    dimension: str  # "cert" | "client_cert" | "coverage" | "dns" | "local_dns" | "runtime" | "upstream"
    # "ok" | "skip" | "would-heal" | "healed" | "alert-only" | "cooldown" | "failed"
    action: str
    detail: str


def heal_catalog(
    catalog: dict,
    *,
    certs_live_dir: Path,
    alert_days: int,
    client_ca_alert_days: int = 60,
    client_crl_alert_days: int = 3,
    cf_headers: dict[str, str] | None,
    dns_target: str | None,
    local_dns_port: int,
    timeout: float,
    max_retries: int,
    apply_cert: bool,
    apply_dns: bool,
    apply_runtime: bool = False,
    proxied: bool = False,
    cloudflare_credentials: Path,
    certbot_domains_file: Path,
    cert_renewer: Path,
    cert_timeout: float = 600.0,
    state_path: Path,
    cooldown_seconds: float,
    max_attempts_per_window: int,
    attempt_window_seconds: float,
    resend_seconds: float,
    smtp_config: SmtpConfig | None,
    alert_to: str | None,
    nginx_conf: Path | None | _NoCoverage = _NO_COVERAGE,
    coverage_error: str | None = None,
) -> list[HealStepResult]:
    # Coverage is compared here, not inside run_all, so a missing or unparseable
    # served config becomes one alert-only result. Raising would exit the timer
    # before it renewed any cert or sent that alert.
    checks = run_all(
        catalog,
        certs_live_dir=certs_live_dir,
        alert_days=alert_days,
        client_ca_alert_days=client_ca_alert_days,
        client_crl_alert_days=client_crl_alert_days,
        cf_headers=cf_headers,
        local_dns_port=local_dns_port,
        timeout=timeout,
        max_retries=max_retries,
    )
    if coverage_error is not None:
        checks.append(CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "fail", coverage_error))
    elif not isinstance(nginx_conf, _NoCoverage):
        from app.catalog_coverage import check_coverage

        try:
            checks.extend(check_coverage(catalog, nginx_conf))
        except (OSError, ValueError) as e:
            checks.append(CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "fail", str(e)))

    real_run = apply_cert or apply_dns or apply_runtime
    entries = _catalog_entries(catalog)
    # Held across load, heal, and save. The timer and a manual --apply-runtime share this
    # file, and the save replaces it, so the two passes must not interleave.
    lock = _lock_state(state_path) if real_run else nullcontext()
    with lock:
        state = _load_state(state_path) if real_run else {}
        now = time.time()
        hostname = socket.gethostname()
        # One start per unit for this whole pass, even when two entries declare it.
        unit_outcomes: dict[tuple[str, str], str] = {}

        try:
            results = [
                _heal_one(
                    check,
                    entries.get(check.service) or {},
                    state=state,
                    dns_target=dns_target,
                    cf_headers=cf_headers,
                    timeout=timeout,
                    max_retries=max_retries,
                    real_run=real_run,
                    apply_cert=apply_cert,
                    apply_dns=apply_dns,
                    apply_runtime=apply_runtime,
                    hostname=hostname,
                    proxied=proxied,
                    cloudflare_credentials=cloudflare_credentials,
                    certbot_domains_file=certbot_domains_file,
                    cert_renewer=cert_renewer,
                    cert_timeout=cert_timeout,
                    cooldown_seconds=cooldown_seconds,
                    max_attempts_per_window=max_attempts_per_window,
                    attempt_window_seconds=attempt_window_seconds,
                    unit_outcomes=unit_outcomes,
                )
                for check in checks
            ]

            if real_run:
                _fold_coverage_alert_keys(state)
                results.extend(_recovered_coverage(results, state))
                for result in results:
                    if result.dimension == "coverage":
                        continue
                    _maybe_alert(
                        result,
                        state,
                        now=now,
                        resend_seconds=resend_seconds,
                        smtp_config=smtp_config,
                        alert_to=alert_to,
                    )
                _send_coverage_alerts(
                    results, state, now=now, resend_seconds=resend_seconds, smtp_config=smtp_config, alert_to=alert_to
                )
            return results
        finally:
            # After a start is counted, a later step must not be able to drop that
            # record by raising. The next pass would start the unit again.
            if real_run:
                _save_state(state_path, state)


def _catalog_entries(catalog: dict) -> dict[str, dict]:
    """Services by name, plus each stream as `stream:<name>`.

    A runtime check for a stream is named that way. Looking up only `services`
    would refuse the start as "no unit declared" and never see the stream's unit.
    """
    entries: dict[str, dict] = {}
    for service in catalog.get("services") or []:
        entries[service.get("name", "<unnamed>")] = service
    for stream in catalog.get("streams") or []:
        name = stream.get("name")
        if isinstance(name, str) and name:
            entries[f"stream:{name}"] = stream
    return entries


def _coverage_alert_key(service: str) -> str:
    """The state key for a coverage alert. Case is not part of the identity."""
    return f"{service.casefold()}:coverage:alert"


def _fold_coverage_alert_keys(state: dict) -> None:
    """One alert entry per coverage name, so `APP.example.com` and `app.example.com` are the same alert."""
    chosen: dict[str, dict] = {}
    remove: list[str] = []
    for key, entry in state.items():
        if not isinstance(entry, dict) or not key.endswith(":coverage:alert"):
            continue
        folded = _coverage_alert_key(key.removesuffix(":coverage:alert"))
        if folded != key:
            remove.append(key)
        existing = chosen.get(folded)
        chosen[folded] = dict(entry) if existing is None else _prefer_coverage_entry(existing, entry)
    for key in remove:
        del state[key]
    state.update(chosen)


def _heal_one(
    check: CheckResult,
    service: dict,
    *,
    state: dict,
    dns_target: str | None,
    cf_headers: dict[str, str] | None,
    timeout: float,
    max_retries: int,
    real_run: bool,
    apply_cert: bool,
    apply_dns: bool,
    apply_runtime: bool,
    hostname: str,
    proxied: bool,
    cloudflare_credentials: Path,
    certbot_domains_file: Path,
    cert_renewer: Path,
    cert_timeout: float,
    cooldown_seconds: float,
    max_attempts_per_window: int,
    attempt_window_seconds: float,
    unit_outcomes: dict[tuple[str, str], str],
) -> HealStepResult:
    if check.status in ("ok", "skip"):
        return HealStepResult(check.service, check.dimension, check.status, check.detail)

    # check.status == "fail" from here.
    if check.dimension not in _ACTIONABLE_DIMENSIONS:
        return HealStepResult(check.service, check.dimension, "alert-only", check.detail)

    if check.dimension == "runtime":
        # Before the dry-run preview and the attempt counter. A declaration that cannot
        # be started is not something --apply-runtime would do, so the preview must not
        # say would-heal, and a later run must still say what is wrong.
        refusal = runtime_restart_refusal(check.service, service, hostname=hostname)
        if refusal is not None:
            return HealStepResult(check.service, "runtime", "alert-only", refusal)

    if not real_run:
        return HealStepResult(check.service, check.dimension, "would-heal", check.detail)

    if check.dimension == "cert":
        dimension_apply = apply_cert
    elif check.dimension == "dns":
        dimension_apply = apply_dns
    else:
        dimension_apply = apply_runtime
    if not dimension_apply:
        return HealStepResult(check.service, check.dimension, "alert-only", check.detail)

    if check.dimension == "dns":
        try:
            refusal = refused_owned_name(str(service.get("server_name") or ""))
        except DynamicDnsStorageError as exc:
            # Before the attempt counter. An unreadable dynamic-DNS config is not a heal attempt: a later
            # run must still say the file is broken instead of reporting a cooldown or attempt cap.
            return HealStepResult(check.service, "dns", "alert-only", str(exc))
        if refusal:
            # Before the attempt counter. A name dynamic DNS owns is not a heal attempt, and a later
            # run must still say so instead of reporting a cooldown.
            return HealStepResult(check.service, "dns", "alert-only", refusal)

    key = f"{check.service}:{check.dimension}"
    stored = state.get(key)
    entry = stored if isinstance(stored, dict) else {}
    window_start = entry.get("window_start_epoch", 0.0)
    attempts = entry.get("attempts", 0)
    last_attempt = entry.get("last_attempt_epoch", 0.0)
    # Sampled here, not at the start of the pass. A certificate renewal earlier in
    # this pass can take minutes, and the cooldown has to be measured from this attempt.
    decided_at = time.time()

    if decided_at - window_start > attempt_window_seconds:
        window_start, attempts = decided_at, 0

    if last_attempt and decided_at - last_attempt < cooldown_seconds:
        remaining = int(cooldown_seconds - (decided_at - last_attempt))
        return HealStepResult(
            check.service, check.dimension, "cooldown", f"heal cooldown active, retry in {remaining}s"
        )
    if attempts >= max_attempts_per_window:
        return HealStepResult(
            check.service,
            check.dimension,
            "cooldown",
            f"heal attempt cap reached ({attempts}/{max_attempts_per_window} in this window)",
        )

    runtime_result: HealStepResult | None = None
    if check.dimension == "runtime":
        # Before the attempt counter. A unit that is already up was not started, so it
        # must not open the cooldown or spend one of the attempts.
        runtime_result = _heal_runtime(check, service, hostname=hostname, timeout=timeout, unit_outcomes=unit_outcomes)
        if runtime_result.action not in {"failed", "healed"}:
            return runtime_result

    if not isinstance(stored, dict):
        entry = {}
        state[key] = entry
    entry["window_start_epoch"] = window_start
    entry["attempts"] = attempts + 1
    entry["last_attempt_epoch"] = time.time() if check.dimension == "runtime" else decided_at

    if check.dimension == "cert":
        return _heal_cert(check, service, cloudflare_credentials, certbot_domains_file, cert_renewer, cert_timeout)
    if check.dimension == "dns":
        return _heal_dns(check, service, dns_target, cf_headers, timeout, max_retries, proxied)
    if runtime_result is not None:
        return runtime_result
    return HealStepResult(check.service, check.dimension, "failed", "no heal for this dimension")


def _heal_runtime(
    check: CheckResult,
    service: dict,
    *,
    hostname: str,
    timeout: float,
    unit_outcomes: dict[tuple[str, str], str],
) -> HealStepResult:
    action, detail = start_down_units(
        check.service, service, hostname=hostname, timeout=timeout, outcomes=unit_outcomes
    )
    return HealStepResult(check.service, "runtime", action, detail)


def _recovered_coverage(results: list[HealStepResult], state: dict) -> list[HealStepResult]:
    """Ok results for coverage names that were alerting and are no longer missing.

    A name joins the catalog by disappearing from the check, not by coming back as ok,
    so without this the recovery notice never fires and the state entry stays bad.
    A skip, or a failure to read the config (`<nginx>` itself failing), did not compare
    the names, so nothing is marked recovered. `<nginx>` is not a hostname: `server_name nginx`
    is a missing name and must not be treated as that unread-config row. The comparison ignores
    case, matching the coverage check.
    """
    coverage = [result for result in results if result.dimension == "coverage"]
    compared = any(
        result.action == "ok" or (result.action == "alert-only" and result.service != CONFIG_COVERAGE_SERVICE)
        for result in coverage
    )
    if not compared:
        return []
    still_missing = {result.service.casefold() for result in coverage if result.action == "alert-only"}
    recovered: list[HealStepResult] = []
    for key, entry in state.items():
        if not isinstance(entry, dict) or not key.endswith(":coverage:alert") or entry.get("last_status") != "bad":
            continue
        service = key.removesuffix(":coverage:alert")
        if service.casefold() in still_missing:
            continue
        if service == CONFIG_COVERAGE_SERVICE:
            # This key is the unreadable-config alert, not a hostname. When this run already has
            # a config-level result, that result clears it. Otherwise say the config can be read again.
            if any(result.service == CONFIG_COVERAGE_SERVICE for result in coverage):
                continue
            recovered.append(
                HealStepResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "the served nginx config can be read again")
            )
            continue
        recovered.append(
            HealStepResult(service, "coverage", "ok", f"{service} is no longer served outside the catalog")
        )
    return recovered


def _heal_cert(
    check: CheckResult,
    service: dict,
    cloudflare_credentials: Path,
    certbot_domains_file: Path,
    cert_renewer: Path,
    cert_timeout: float,
) -> HealStepResult:
    step = ensure_cert(
        service,
        certbot_domains_file,
        cert_renewer,
        cloudflare_credentials=cloudflare_credentials,
        apply=True,
        cert_timeout=cert_timeout,
    )
    action = {"applied": "healed", "skip": "skip"}.get(step.status, "failed")
    return HealStepResult(check.service, "cert", action, step.detail)


def _heal_dns(
    check: CheckResult,
    service: dict,
    dns_target: str | None,
    cf_headers: dict[str, str] | None,
    timeout: float,
    max_retries: int,
    proxied: bool,
) -> HealStepResult:
    if not dns_target:
        return HealStepResult(check.service, "dns", "failed", "no dns_target configured -- cannot heal external DNS")
    try:
        refusal = refused_owned_name(str(service.get("server_name") or ""))
    except DynamicDnsStorageError as exc:
        return HealStepResult(check.service, "dns", "failed", str(exc))
    if refusal:
        # The check already failed. Leaving it alert-only keeps the mail and the exit status, and does not
        # look like a recovery, while still refusing to write a name dynamic DNS owns.
        return HealStepResult(check.service, "dns", "alert-only", refusal)
    sync = sync_dns_record(
        check.service, service, dns_target, cf_headers, timeout, max_retries, proxied=proxied, dry_run=False
    )
    action = {"created": "healed", "updated": "healed", "noop": "healed", "skip": "skip"}.get(sync.status, "failed")
    return HealStepResult(check.service, "dns", action, sync.detail)


def _maybe_alert(
    result: HealStepResult,
    state: dict,
    *,
    now: float,
    resend_seconds: float,
    smtp_config: SmtpConfig | None,
    alert_to: str | None,
) -> None:
    # Coverage notices are one message for the run. `_send_coverage_alerts` owns their records.
    if result.dimension == "coverage":
        return
    # A skip did not observe this dimension, so it must not clear an earlier failure or send a recovery.
    if result.action == "skip":
        return
    key = f"{result.service}:{result.dimension}:alert"
    entry = state.setdefault(key, {})
    was_bad = entry.get("last_status") == "bad"
    is_bad = result.action in _ALERT_WORTHY_ACTIONS
    entry["last_status"] = "bad" if is_bad else "good"

    if is_bad:
        due_for_resend = now - entry.get("last_alert_epoch", 0.0) >= resend_seconds
        if was_bad and not due_for_resend:
            return
        _send_alert(
            subject=f"home-warden catalog-heal: {result.service}/{result.dimension} needs attention",
            body=f"action={result.action}\n{result.detail}",
            smtp_config=smtp_config,
            alert_to=alert_to,
            trigger="needs attention",
        )
        entry["last_alert_epoch"] = now
    elif was_bad:
        _send_alert(
            subject=f"home-warden catalog-heal: {result.service}/{result.dimension} recovered",
            body=result.detail,
            smtp_config=smtp_config,
            alert_to=alert_to,
            trigger="recovered",
        )


def _prefer_coverage_entry(current: dict, incoming: dict) -> dict:
    """The entry to keep when two spellings of one coverage name both have state.

    A bad alert wins over a good one. When they agree, the later notice wins, so a resend is not sent early.
    """
    current_bad = current.get("last_status") == "bad"
    incoming_bad = incoming.get("last_status") == "bad"
    if incoming_bad and not current_bad:
        return incoming
    if current_bad and not incoming_bad:
        return current
    current_epoch = current.get("last_alert_epoch")
    incoming_epoch = incoming.get("last_alert_epoch")
    if not isinstance(current_epoch, int | float):
        current_epoch = 0.0
    if not isinstance(incoming_epoch, int | float):
        incoming_epoch = 0.0
    if incoming_epoch > current_epoch:
        return incoming
    return current


def _send_alert(*, subject: str, body: str, smtp_config: SmtpConfig | None, alert_to: str | None, trigger: str) -> None:
    # Never raise out of alerting -- a broken relay must not turn a
    # detected/healed drift into an unhandled traceback that skips the
    # rest of this run's reporting.
    body = with_provenance(body, host=short_hostname(), subsystem="catalog-heal", trigger=trigger)
    if not alert_to:
        print(f"catalog-heal: ALERT (no CATALOG_HEAL_ALERT_TO configured): {subject}\n{body}", file=sys.stderr)
        return
    if not smtp_send_ready(smtp_config):
        print(f"catalog-heal: ALERT (SMTP not configured): {subject}\n{body}", file=sys.stderr)
        return
    assert smtp_config is not None  # smtp_send_ready(None) is False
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
    except Exception as e:
        friendly = smtp_friendly_error(e, host=params.host)
        print(f"catalog-heal: ALERT SEND FAILED ({friendly}): {subject}\n{body}", file=sys.stderr)


def _send_coverage_alerts(
    results: list[HealStepResult],
    state: dict,
    *,
    now: float,
    resend_seconds: float,
    smtp_config: SmtpConfig | None,
    alert_to: str | None,
) -> None:
    """One notice for the coverage failures due this run, and one for the recoveries.

    Each name keeps its own alert record, so a listen range does not send once per port.
    A skip did not compare the config, so it leaves that record as it is.
    """
    failing: list[HealStepResult] = []
    recovering: list[HealStepResult] = []
    for result in results:
        if result.dimension != "coverage" or result.action == "skip":
            continue
        key = _coverage_alert_key(result.service)
        entry = state.setdefault(key, {})
        was_bad = entry.get("last_status") == "bad"
        is_bad = result.action in _ALERT_WORTHY_ACTIONS
        entry["last_status"] = "bad" if is_bad else "good"
        if is_bad:
            last_alert = entry.get("last_alert_epoch", 0.0)
            if not isinstance(last_alert, int | float):
                last_alert = 0.0
            if was_bad and now - last_alert < resend_seconds:
                continue
            failing.append(result)
        elif was_bad:
            recovering.append(result)
    if failing:
        lines = [f"{result.service}: action={result.action}\n{result.detail}" for result in failing]
        _send_alert(
            subject="home-warden catalog-heal: coverage needs attention",
            body="\n".join(lines),
            smtp_config=smtp_config,
            alert_to=alert_to,
            trigger="needs attention",
        )
        for result in failing:
            state[_coverage_alert_key(result.service)]["last_alert_epoch"] = now
    if recovering:
        lines = [f"{result.service}: {result.detail}" for result in recovering]
        _send_alert(
            subject="home-warden catalog-heal: coverage recovered",
            body="\n".join(lines),
            smtp_config=smtp_config,
            alert_to=alert_to,
            trigger="recovered",
        )


@contextmanager
def _lock_state(path: Path) -> Iterator[None]:
    """Exclusive lock for one real run's load, heal, and save.

    The timer and a manual ``--apply-runtime`` share the state file. ``_save_state``
    replaces that file, so the lock lives on a sibling that is never replaced.
    """
    lock_path = path.with_name(f"{path.name}.lock")
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _load_state(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = json.dumps(state, indent=2).encode("utf-8")
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        _write_all(fd, payload)
    finally:
        os.close(fd)
    tmp.replace(path)


def _write_all(fd: int, payload: bytes) -> None:
    """Write every byte. ``os.write`` may return after only some of them.

    Replacing the state file with a short write leaves JSON that the next load
    treats as empty, which drops the runtime cooldown.
    """
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(f"writing state stopped after {len(payload) - len(view)} of {len(payload)} bytes")
        view = view[written:]
