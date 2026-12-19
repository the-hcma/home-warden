"""The unprivileged RPZ fetcher setup as an infra-health probe (thehcma/home-warden#376).

`app.rpz_provision` checks the fetcher account, the RPZ directory, the recursor's read access, the control socket and
the installed console scripts. This probe runs its read-only checks and returns one result per check, so a permission
drift after an install is a finding with the same alert, resolve and resend behaviour as any other probe.

Not adopted (no results at all) while `RPZ_FETCH_USER` is unset, so a host that does not run the fetchers unprivileged
sees nothing. The checks use the same `RPZ_*` environment as `rpz-provision`, except that the console-scripts check
runs only when `RPZ_SCRIPTS` is set (infra-health runs from its own virtualenv, so a default path would be a guess).
A check that cannot be judged from here (the control-socket test needs root or the fetcher user) is a `skip`. A
documented exception (`RPZ_PROVISION_EXCEPTIONS`) is an `ok` row that says so: it is an accepted state, and a `skip`
would freeze the stored alert of a check that was already failing instead of resolving it.
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Mapping

from app.infra_probes import InfraResult
from app.rpz_provision import (
    STATUS_EXCEPTION,
    STATUS_FAIL,
    STATUS_FIX,
    STATUS_OK,
    STATUS_SKIP,
    System,
    build_arg_parser,
    check,
    check_names,
    config_from_env,
)

CONFIG_ADDRESS = "configuration"
ROLE_RPZ_PROVISION = "rpz-provision"


def probe_rpz_provision(*, environ: Mapping[str, str] | None = None, system: System | None = None) -> list[InfraResult]:
    """A `configuration` result, then one per provisioning check; none when `RPZ_FETCH_USER` is unset.

    The configuration row is always present once adopted, so a failure to read the settings turns `ok` again (and
    resolves its alert) when they are fixed instead of leaving a failing row that never reappears.
    """
    env = dict(os.environ if environ is None else environ)
    if not env.get("RPZ_FETCH_USER", "").strip():
        return []
    try:
        config = config_from_env(build_arg_parser().parse_args([]), env, default_scripts=False)
    except (ValueError, argparse.ArgumentError) as exc:
        return _unchecked(f"rpz-provision configuration is invalid: {exc}")
    try:
        results = check(config, system)
    except (OSError, RuntimeError) as exc:
        return _unchecked(f"rpz-provision could not run its checks: {exc}")
    return [
        InfraResult(CONFIG_ADDRESS, "rpz-provision configuration is valid", ROLE_RPZ_PROVISION, "ok"),
        *(InfraResult(result.name, result.detail, ROLE_RPZ_PROVISION, _STATUS[result.status]) for result in results),
    ]


_STATUS = {
    STATUS_EXCEPTION: "ok",
    STATUS_FAIL: "fail",
    STATUS_FIX: "fail",
    STATUS_OK: "ok",
    STATUS_SKIP: "skip",
}


def _unchecked(reason: str) -> list[InfraResult]:
    """The configuration failure and a `skip` row per check.

    The alert pass keeps the stored state of a skipped row, so an earlier incident is neither forgotten nor announced
    again once the settings are fixed.
    """
    return [
        InfraResult(CONFIG_ADDRESS, reason, ROLE_RPZ_PROVISION, "fail"),
        *(
            InfraResult(name, "not checked while rpz-provision cannot run", ROLE_RPZ_PROVISION, "skip")
            for name in check_names()
        ),
    ]
