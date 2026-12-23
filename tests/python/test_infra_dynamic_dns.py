"""Dynamic DNS watcher for infra-health (#378): injected settings, state, clock and resolver, so it runs offline."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

import pytest

from app.dynamic_dns import FAMILIES_A, DynamicDnsConfig, NameOptions
from app.infra_dynamic_dns import _peer, probe_dynamic_dns

NOW = datetime.datetime(2026, 12, 16, 20, 0, 0, tzinfo=datetime.timezone.utc).timestamp()
PEER_V6 = "2001:db8:0:1:ce48:3aff:fe09:efa5"


def _iso(seconds_ago: float, now: float = NOW) -> str:
    return datetime.datetime.fromtimestamp(now - seconds_ago, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _config(
    tmp_path: Path,
    *,
    enabled: bool = True,
    names: tuple[str, ...] = ("ny.example.com", "vpn.example.com"),
    options: bool = True,
) -> Path:
    path = tmp_path / "config.toml"
    listed = ", ".join(f'"{name}"' for name in names)
    path.write_text(
        f"[dynamic_dns]\nenabled = {str(enabled).lower()}\nnames = [{listed}]\nipv6 = true\nttl = 120\n"
        + ('\n[dynamic_dns.records."vpn.example.com"]\nfamilies = "a"\n' if options else ""),
        encoding="utf-8",
    )
    return path


def _state(
    tmp_path: Path, *, now: float = NOW, age: float = 60, ok: bool = True, error: str = "", alerting: bool = False
) -> Path:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "alerting": alerting,
                "checked_at": _iso(age, now),
                "enabled": True,
                "error": error,
                "ipv4": "203.0.113.7",
                "ipv6": "",
                "ipv6_note": "",
                "names": [
                    {
                        "a": "unchanged",
                        "aaaa": "unchanged",
                        "detail": "",
                        "ipv6": PEER_V6,
                        "ipv6_source": "peer",
                        "name": "ny.example.com",
                    },
                    {
                        "a": "unchanged",
                        "aaaa": "skipped",
                        "detail": "",
                        "ipv6": "",
                        "ipv6_source": "",
                        "name": "vpn.example.com",
                    },
                ],
                "ok": ok,
                "ttl": 120,
            }
        ),
        encoding="utf-8",
    )
    return path


def _answers(table: dict[tuple[str, str], list[str] | None]):
    def resolve(name: str, kind: str) -> list[str] | None:
        return table.get((name, kind), [])

    return resolve


GOOD = {
    ("ny.example.com", "A"): ["203.0.113.7"],
    ("ny.example.com", "AAAA"): [PEER_V6],
    ("vpn.example.com", "A"): ["203.0.113.7"],
    ("vpn.example.com", "AAAA"): [],
}


def _run(tmp_path: Path, *, resolver=None, now: float = NOW, record: bool = False, **state_args):
    return probe_dynamic_dns(
        now=now,
        record=record,
        resolver=resolver or _answers(GOOD),
        drift_path=tmp_path / "drift.json",
        state_path=_state(tmp_path, now=now, **state_args),
        config_path=_config(tmp_path),
    )


def _failures(results) -> list[str]:
    return [f"{r.address} {r.detail}".strip() for r in results if r.status == "fail"]


def test_healthy_job_has_no_failures(tmp_path: Path) -> None:
    results = _run(tmp_path)
    assert _failures(results) == []
    assert {r.role for r in results} == {"dynamic-dns"}


def test_job_never_adopted_is_skipped(tmp_path: Path) -> None:
    results = probe_dynamic_dns(
        now=NOW,
        state_path=tmp_path / "missing.json",
        config_path=_config(tmp_path, enabled=False),
        drift_path=tmp_path / "d",
    )
    assert {r.status for r in results} == {"skip"}


def test_enabled_with_no_names_fails(tmp_path: Path) -> None:
    results = probe_dynamic_dns(
        now=NOW,
        state_path=_state(tmp_path),
        config_path=_config(tmp_path, names=(), options=False),
        drift_path=tmp_path / "d",
    )
    assert _failures(results) == ["configuration dynamic DNS is on but lists no names"]


def test_enabled_with_no_state_fails(tmp_path: Path) -> None:
    results = probe_dynamic_dns(
        now=NOW, state_path=tmp_path / "missing.json", config_path=_config(tmp_path), drift_path=tmp_path / "d"
    )
    assert "never recorded a check" in _failures(results)[0]


def test_stale_check_fails_and_says_how_long(tmp_path: Path) -> None:
    results = _run(tmp_path, age=3 * 3600)
    assert "stale: the last check ran 3 h ago" in _failures(results)[0]


def test_stale_check_does_not_resolve_records(tmp_path: Path) -> None:
    def explode(name: str, kind: str) -> list[str] | None:
        raise AssertionError("must not resolve when the check is stale")

    assert _failures(_run(tmp_path, age=3 * 3600, resolver=explode))


def test_failed_last_check_carries_the_error(tmp_path: Path) -> None:
    results = _run(tmp_path, ok=False, error="router unreachable")
    assert _failures(results) == ["last check the last check failed: router unreachable"]


def test_alerting_state_fails_even_when_ok(tmp_path: Path) -> None:
    assert _failures(_run(tmp_path, alerting=True))


def test_changed_record_is_not_a_failure_inside_the_grace(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    results = _run(tmp_path, resolver=_answers(table), record=True)
    assert _failures(results) == []
    assert any("within the" in r.detail for r in results)


def test_changed_record_fails_after_the_grace(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    _run(tmp_path, resolver=_answers(table), record=True)
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert any(
        "ny.example.com A public DNS has 198.51.100.1 but 203.0.113.7 was published" in f for f in _failures(results)
    )


def test_drift_that_fixes_itself_resets_the_clock(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    _run(tmp_path, resolver=_answers(table), record=True)
    _run(tmp_path, record=True, now=NOW + 600)
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert _failures(results) == []


def test_deleted_record_fails_after_the_grace(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "AAAA"): []}
    _run(tmp_path, resolver=_answers(table), record=True)
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert any(f.startswith("ny.example.com AAAA public DNS has none") for f in _failures(results))


def test_a_only_name_with_an_unexpected_aaaa_fails(tmp_path: Path) -> None:
    table = {**GOOD, ("vpn.example.com", "AAAA"): ["2001:db8::1"]}
    _run(tmp_path, resolver=_answers(table), record=True)
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert any("vpn.example.com AAAA public DNS has 2001:db8::1" in f for f in _failures(results))


def test_a_only_name_is_not_flagged_for_lacking_an_aaaa(tmp_path: Path) -> None:
    assert _failures(_run(tmp_path)) == []


def test_unreachable_resolver_is_a_skip_not_a_failure(tmp_path: Path) -> None:
    results = _run(tmp_path, resolver=lambda name, kind: None)
    assert _failures(results) == []
    assert any(r.status == "skip" for r in results)


def test_unrecorded_run_writes_nothing(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    _run(tmp_path, resolver=_answers(table), record=False)
    assert not (tmp_path / "drift.json").exists()


def test_max_age_setting_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DYNAMIC_DNS_MAX_AGE_SEC", "30")
    assert "stale" in _failures(_run(tmp_path, age=60))[0]


def test_invalid_max_age_falls_back_to_the_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DYNAMIC_DNS_MAX_AGE_SEC", "soon")
    assert _failures(_run(tmp_path, age=60)) == []


def test_every_row_has_its_own_alert_identity(tmp_path: Path) -> None:
    results = _run(tmp_path)
    keys = [(r.role, r.address) for r in results]
    assert len(keys) == len(set(keys))


def test_a_resolver_outage_keeps_the_running_clock(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    _run(tmp_path, resolver=_answers(table), record=True)
    _run(tmp_path, resolver=lambda name, kind: None, record=True, now=NOW + 600)
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert any("ny.example.com A" in f for f in _failures(results))


def test_a_new_publication_gets_its_own_grace(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    _run(tmp_path, resolver=_answers(table), record=True)
    # The job then publishes another address; public DNS still shows the old one.
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    state["ipv4"] = "203.0.113.99"
    results = probe_dynamic_dns(
        now=NOW + 2400,
        record=True,
        resolver=_answers(table),
        drift_path=tmp_path / "drift.json",
        state_path=_write(tmp_path, state, NOW + 2400),
        config_path=tmp_path / "config.toml",
    )
    assert _failures(results) == []


def test_an_unexpected_aaaa_names_the_manual_delete(tmp_path: Path) -> None:
    table = {**GOOD, ("vpn.example.com", "AAAA"): ["2001:db8::1"]}
    _run(tmp_path, resolver=_answers(table), record=True)
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert "remove it in Cloudflare" in _failures(results)[0]


def _write(tmp_path: Path, state: dict, now: float) -> Path:
    state["checked_at"] = _iso(60, now)
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    return path


def test_stale_check_keeps_record_rows_as_skips(tmp_path: Path) -> None:
    results = _run(tmp_path, age=3 * 3600)
    assert {r.address for r in results if r.status == "skip"} == {
        "ny.example.com A",
        "ny.example.com AAAA",
        "ny.example.com flap",
        "ny.example.com peer",
        "vpn.example.com A",
        "vpn.example.com AAAA",
        "vpn.example.com flap",
        "vpn.example.com peer",
        "drift clock",
    }


def test_an_unsaveable_drift_clock_fails_when_recording(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW,
        record=True,
        resolver=_answers(GOOD),
        drift_path=blocker / "drift.json",
        state_path=_state(tmp_path),
        config_path=_config(tmp_path),
    )
    assert any(r.address == "drift clock" and r.status == "fail" for r in results)


class _Dig:
    def __init__(self, stdout: str, returncode: int = 0) -> None:
        self.stdout, self.returncode = stdout, returncode


def _dig_with(monkeypatch: pytest.MonkeyPatch, stdout: str, returncode: int = 0) -> None:
    import app.infra_dynamic_dns as module

    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: _Dig(stdout, returncode))


def test_dig_servfail_is_no_answer_not_an_empty_record(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.infra_dynamic_dns import _dig_resolver

    _dig_with(monkeypatch, ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n")
    assert _dig_resolver("a.example.com", "A") is None


def test_dig_nxdomain_and_noerror_without_records_are_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.infra_dynamic_dns import _dig_resolver

    _dig_with(monkeypatch, ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n")
    assert _dig_resolver("a.example.com", "AAAA") == []


def test_dig_reads_only_records_of_the_asked_type(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.infra_dynamic_dns import _dig_resolver

    out = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        "a.example.com. 60 IN CNAME b.example.com.\n"
        "b.example.com. 60 IN A 203.0.113.7\n"
    )
    _dig_with(monkeypatch, out)
    assert _dig_resolver("a.example.com", "A") == ["203.0.113.7"]


def test_dig_failure_or_missing_dig_is_no_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.infra_dynamic_dns as module

    def boom(*args, **kwargs):
        raise FileNotFoundError("dig")

    monkeypatch.setattr(module.subprocess, "run", boom)
    assert module._dig_resolver("a.example.com", "A") is None


def test_rows_that_are_not_run_are_held_as_skips(tmp_path: Path) -> None:
    results = probe_dynamic_dns(
        now=NOW,
        state_path=tmp_path / "none.json",
        config_path=_config(tmp_path, enabled=False),
        drift_path=tmp_path / "d",
    )
    assert {"freshness", "last check", "drift clock"} <= {r.address for r in results if r.status == "skip"}


def test_a_record_the_job_left_alone_is_held_as_a_skip(tmp_path: Path) -> None:
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["names"][0]["aaaa"] = "failed"
    state["names"][0]["ipv6"] = ""
    path = _write(tmp_path, state, NOW)
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=_config(tmp_path)
    )
    held = {r.address for r in results if r.status == "skip"}
    assert "ny.example.com AAAA" in held


def test_an_unreadable_state_file_still_holds_the_records_of_the_settings(tmp_path: Path) -> None:
    bad = tmp_path / "state.json"
    bad.write_text("{not json", encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=bad, config_path=_config(tmp_path)
    )
    assert [r.address for r in results if r.status == "fail"] == ["configuration"]
    assert {"ny.example.com A", "vpn.example.com AAAA"} <= {r.address for r in results if r.status == "skip"}


def test_dig_nxdomain_is_an_empty_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.infra_dynamic_dns import _dig_resolver

    _dig_with(monkeypatch, ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n")
    assert _dig_resolver("gone.example.com", "A") == []


def test_a_read_only_view_says_a_new_mismatch_is_not_yet_tracked(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    results = _run(tmp_path, resolver=_answers(table), record=False)
    assert _failures(results) == []
    assert any("not yet tracked" in r.detail for r in results)


def test_a_record_the_job_left_alone_keeps_its_running_clock(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "AAAA"): ["2001:db8::9"]}
    _run(tmp_path, resolver=_answers(table), record=True)
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    state["names"][0]["aaaa"] = "failed"
    state["names"][0]["ipv6"] = ""
    probe_dynamic_dns(
        now=NOW + 300,
        record=True,
        resolver=_answers(table),
        drift_path=tmp_path / "drift.json",
        state_path=_write(tmp_path, state, NOW + 300),
        config_path=tmp_path / "config.toml",
    )
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert any(f.startswith("ny.example.com AAAA") for f in _failures(results))


def test_aaaa_only_name_is_not_checked_for_an_a(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.write_text(
        config.read_text(encoding="utf-8").replace('families = "a"', 'families = "aaaa"'), encoding="utf-8"
    )
    asked: list[tuple[str, str]] = []

    def resolve(name: str, kind: str) -> list[str] | None:
        asked.append((name, kind))
        return GOOD.get((name, kind), [])

    probe_dynamic_dns(
        now=NOW, resolver=resolve, drift_path=tmp_path / "d", state_path=_state(tmp_path), config_path=config
    )
    assert ("vpn.example.com", "A") not in asked


def test_a_leftover_aaaa_fails_when_ipv6_is_turned_off(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.write_text(config.read_text(encoding="utf-8").replace("ipv6 = true", "ipv6 = false"), encoding="utf-8")
    table = {**GOOD, ("ny.example.com", "AAAA"): [PEER_V6]}
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["names"][0]["ipv6"] = ""
    state["names"][0]["aaaa"] = "skipped"
    path = _write(tmp_path, state, NOW)
    probe_dynamic_dns(
        now=NOW, record=True, resolver=_answers(table), drift_path=tmp_path / "d", state_path=path, config_path=config
    )
    path = _write(tmp_path, state, NOW + 2400)
    results = probe_dynamic_dns(
        now=NOW + 2400,
        record=True,
        resolver=_answers(table),
        drift_path=tmp_path / "d",
        state_path=path,
        config_path=config,
    )
    assert any("ny.example.com AAAA" in f and "remove it in Cloudflare" in f for f in _failures(results))


def test_a_last_check_stamped_in_the_future_fails(tmp_path: Path) -> None:
    results = _run(tmp_path, age=-3600)
    assert "in the future" in _failures(results)[0]


def test_a_small_clock_skew_is_tolerated(tmp_path: Path) -> None:
    assert _failures(_run(tmp_path, age=-30)) == []


def test_a_mismatch_inside_the_grace_is_a_skip_so_it_never_reads_as_a_recovery(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    results = _run(tmp_path, resolver=_answers(table), record=True)
    row = next(r for r in results if r.address == "ny.example.com A")
    assert row.status == "skip"


def test_a_first_seen_time_in_the_future_does_not_extend_the_grace(tmp_path: Path) -> None:
    table = {**GOOD, ("ny.example.com", "A"): ["198.51.100.1"]}
    # A clock that was ahead when the mismatch was first seen, then corrected an hour back.
    (tmp_path / "drift.json").write_text(json.dumps({"ny.example.com A 203.0.113.7": NOW + 3600}), encoding="utf-8")
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW)
    assert _failures(results) == []
    results = _run(tmp_path, resolver=_answers(table), record=True, now=NOW + 2400)
    assert any(f.startswith("ny.example.com A") for f in _failures(results))


def test_a_state_made_with_other_settings_fails_once_the_settings_are_old(tmp_path: Path) -> None:
    import os

    config = _config(tmp_path)
    os.utime(config, (NOW - 7200, NOW - 7200))
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state.update(enabled=False, names=[])
    path = _write(tmp_path, state, NOW)
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=config
    )
    assert any("different settings" in f for f in _failures(results))


def test_a_recent_settings_change_is_given_time_to_reach_the_job(tmp_path: Path) -> None:
    import os

    config = _config(tmp_path)
    os.utime(config, (NOW - 60, NOW - 60))
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state.update(enabled=False, names=[])
    path = _write(tmp_path, state, NOW)
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=config
    )
    assert _failures(results) == []


def test_a_name_removed_from_the_settings_is_not_checked(tmp_path: Path) -> None:
    config = _config(tmp_path, names=("ny.example.com",), options=False)
    table = {**GOOD, ("vpn.example.com", "A"): ["198.51.100.1"]}
    asked: list[str] = []

    def resolve(name: str, kind: str) -> list[str] | None:
        asked.append(name)
        return table.get((name, kind), [])

    probe_dynamic_dns(
        now=NOW, resolver=resolve, drift_path=tmp_path / "d", state_path=_state(tmp_path), config_path=config
    )
    assert "vpn.example.com" not in asked


def test_unreadable_settings_hold_the_records_of_the_readable_state(tmp_path: Path) -> None:
    bad = tmp_path / "config.toml"
    bad.write_text("[dynamic_dns\n", encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=_state(tmp_path), config_path=bad
    )
    assert [r.address for r in results if r.status == "fail"] == ["configuration"]
    assert {"ny.example.com A", "vpn.example.com AAAA"} <= {r.address for r in results if r.status == "skip"}


def test_a_run_that_failed_before_any_name_does_not_add_a_configuration_alert(tmp_path: Path) -> None:
    import os

    config = _config(tmp_path)
    os.utime(config, (NOW - 7200, NOW - 7200))
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state.update(ok=False, error="no IPv4 address discovered", names=[])
    path = _write(tmp_path, state, NOW)
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=config
    )
    assert _failures(results) == ["last check the last check failed: no IPv4 address discovered"]
    assert next(r for r in results if r.address == "configuration").status == "skip"


def test_a_disabled_job_with_a_corrupt_state_file_fails(tmp_path: Path) -> None:
    bad = tmp_path / "state.json"
    bad.write_text("{not json", encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW,
        resolver=_answers(GOOD),
        drift_path=tmp_path / "d",
        state_path=bad,
        config_path=_config(tmp_path, enabled=False),
    )
    assert [r.address for r in results if r.status == "fail"] == ["configuration"]
    assert "unreadable" in _failures(results)[0]


def test_a_job_switched_off_after_it_ran_fails(tmp_path: Path) -> None:
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["adopted"] = True
    state["enabled"] = False
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW,
        resolver=_answers(GOOD),
        drift_path=tmp_path / "d",
        state_path=path,
        config_path=_config(tmp_path, enabled=False),
    )
    assert [r.address for r in results if r.status == "fail"] == ["configuration"]
    assert "switched off after it had been running" in _failures(results)[0]


def test_repeated_changes_fail_the_flap_check(tmp_path: Path) -> None:
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["names"][0]["changes"] = [_iso(age) for age in (100, 200, 300, 400, 500)]
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=_config(tmp_path)
    )
    flap = next(r for r in results if r.address == "ny.example.com flap")
    assert flap.status == "fail"
    assert "5 record changes" in flap.detail
    assert next(r for r in results if r.address == "vpn.example.com flap").status == "ok"


def test_a_single_recent_change_does_not_flap(tmp_path: Path) -> None:
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["names"][0]["changes"] = [_iso(120)]
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=_config(tmp_path)
    )
    assert next(r for r in results if r.address == "ny.example.com flap").status == "ok"


def test_a_peer_silent_past_the_limit_fails(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.write_text(
        config.read_text(encoding="utf-8") + '\n[dynamic_dns.records."ny.example.com"]\nipv6_peer = "192.0.2.32"\n',
        encoding="utf-8",
    )
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["names"][0]["peer_checked"] = True
    state["names"][0]["peer_silent"] = True
    state["names"][0]["peer_silent_since"] = _iso(2 * 3600)
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=config
    )
    peer = next(r for r in results if r.address == "ny.example.com peer")
    assert peer.status == "fail"
    assert "silent" in peer.detail


def test_a_changed_peer_skips_until_the_next_probe(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.write_text(
        config.read_text(encoding="utf-8") + '\n[dynamic_dns.records."ny.example.com"]\nipv6_peer = "192.0.2.32"\n',
        encoding="utf-8",
    )
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["names"][0]["peer_checked"] = True
    state["names"][0]["peer_key"] = "192.0.2.99:4096"
    state["names"][0]["peer_silent"] = True
    state["names"][0]["peer_silent_since"] = _iso(2 * 3600)
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=config
    )
    peer = next(r for r in results if r.address == "ny.example.com peer")
    assert peer.status == "skip"
    assert "configured peer changed" in peer.detail


def test_a_short_peer_silence_is_not_a_finding(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.write_text(
        config.read_text(encoding="utf-8") + '\n[dynamic_dns.records."ny.example.com"]\nipv6_peer = "192.0.2.32"\n',
        encoding="utf-8",
    )
    state = json.loads(_state(tmp_path).read_text(encoding="utf-8"))
    state["names"][0]["peer_checked"] = True
    state["names"][0]["peer_silent"] = True
    state["names"][0]["peer_silent_since"] = _iso(600)
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    results = probe_dynamic_dns(
        now=NOW, resolver=_answers(GOOD), drift_path=tmp_path / "d", state_path=path, config_path=config
    )
    assert next(r for r in results if r.address == "ny.example.com peer").status == "ok"


def test_a_peer_is_not_judged_when_current_settings_publish_no_peer_aaaa() -> None:
    silent_since = _iso(2 * 3600)
    ipv6_off = DynamicDnsConfig(
        enabled=True,
        ipv6=False,
        names=("ny.example.com",),
        records=(NameOptions(name="ny.example.com", ipv6_peer="192.0.2.32"),),
    )
    a_only = DynamicDnsConfig(
        enabled=True,
        ipv6=True,
        names=("ny.example.com",),
        records=(NameOptions(families=FAMILIES_A, name="ny.example.com", ipv6_peer="192.0.2.32"),),
    )
    for config in (ipv6_off, a_only):
        peer = _peer(config, "ny.example.com", True, True, silent_since, NOW, "192.0.2.32:0")
        assert peer.status == "skip"
        assert "does not publish a peer AAAA" in peer.detail


def test_current_settings_beat_a_previous_aaaa_result(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.write_text(config.read_text(encoding="utf-8").replace("ipv6 = true", "ipv6 = false"), encoding="utf-8")
    table = {**GOOD, ("ny.example.com", "AAAA"): [PEER_V6]}
    # The state still says ny.example.com published PEER_V6 (a publisher on older settings).
    for moment in (NOW, NOW + 2400):
        results = probe_dynamic_dns(
            now=moment,
            record=True,
            resolver=_answers(table),
            drift_path=tmp_path / "d",
            state_path=_write(tmp_path, json.loads(_state(tmp_path, now=moment).read_text(encoding="utf-8")), moment),
            config_path=config,
        )
    assert any("ny.example.com AAAA" in f and "remove it in Cloudflare" in f for f in _failures(results))
