"""Dynamic DNS discovery, updates, settings, and the settings API (#337)."""

from __future__ import annotations

import datetime
import http.client
import ipaddress
import json
import sys
import urllib.request
from email.utils import parseaddr
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.catalog_checks import SyncResult
from app.dynamic_dns import (
    DiscoveryError,
    DynamicDnsConfig,
    DynamicDnsNameResult,
    DynamicDnsState,
    DynamicDnsStorageError,
    DynamicDnsUpdate,
    NameOptions,
    _alert,
    conflicting_owned_names,
    discover_addresses,
    discover_ipv4,
    load_dynamic_dns_config,
    load_dynamic_dns_config_strict,
    owned_names,
    run_dynamic_dns,
    save_dynamic_dns_config,
    select_stable_ipv6,
)
from app.dynamic_dns_cli import main as dynamic_dns_main
from app.smtp_config import SmtpConfig, SmtpConfigUpdate, load_smtp_config, save_smtp_config

IPV4 = "1.2.3.4"
OTHER_IPV4 = "1.2.3.5"
STABLE = "2606:4700:4700::1001"
OTHER_STABLE = "2606:4700:4700::1111"
TEMPORARY = "2606:4700:4700::1"


def _proc(address: str, flags: int) -> str:
    raw = ipaddress.IPv6Address(address).exploded.replace(":", "")
    return f"{raw} 01 40 00 {flags:02x} eth0\n"


def _config(**overrides: object) -> DynamicDnsConfig:
    values: dict[str, object] = {
        "enabled": True,
        "ipv6": True,
        "names": ("apex.example.com",),
        "router_status_url": "",
        "ttl": 120,
    }
    values.update(overrides)
    return DynamicDnsConfig(**values)  # type: ignore[arg-type]


def _heard(alerts: list[str]):
    def hear(message: str) -> bool:
        alerts.append(message)
        return True

    return hear


def _state(**overrides: object) -> DynamicDnsState:
    values: dict[str, object] = {
        "checked_at": "2026-12-08T22:00:00Z",
        "enabled": True,
        "error": "",
        "ipv4": IPV4,
        "ipv6": STABLE,
        "ipv6_note": "",
        "names": (DynamicDnsNameResult(a="unchanged", aaaa="unchanged", detail="", name="apex.example.com"),),
        "ok": True,
        "ttl": 120,
    }
    values.update(overrides)
    return DynamicDnsState(**values)  # type: ignore[arg-type]


def _agree(url: str, timeout: float) -> str:
    assert timeout > 0
    if url.endswith("/status"):
        return json.dumps({"wan": {"localIpAddress": IPV4}})
    return f"{IPV4}\n"


def test_select_stable_ipv6_ignores_temporary_and_picks_the_lowest_stable() -> None:
    text = _proc(TEMPORARY, 0x01) + _proc(OTHER_STABLE, 0x80) + _proc(STABLE, 0x80) + _proc(STABLE, 0x20)
    assert select_stable_ipv6(text) == STABLE


def test_select_stable_ipv6_is_none_when_every_address_is_temporary() -> None:
    assert select_stable_ipv6(_proc(TEMPORARY, 0x01)) is None


def test_ipv4_sources_must_agree() -> None:
    def disagree(url: str, timeout: float) -> str:
        assert timeout > 0
        if url.endswith("/status"):
            return json.dumps({"wan": {"localIpAddress": IPV4}})
        return f"{OTHER_IPV4}\n"

    with pytest.raises(Exception, match="disagree"):
        discover_ipv4("http://router.example/status", timeout=1, fetch=disagree)


def test_ipv4_uses_the_http_fallback_when_the_router_does_not_answer() -> None:
    def fallback_only(url: str, timeout: float) -> str | None:
        assert timeout > 0
        if url.endswith("/status"):
            return None
        return f"{IPV4}\n"

    assert discover_ipv4("http://router.example/status", timeout=1, fetch=fallback_only) == IPV4


def test_discover_addresses_skips_ipv6_when_disabled(tmp_path: Path) -> None:
    found = discover_addresses(_config(ipv6=False), timeout=1, fetch=_agree, proc_if_inet6=tmp_path / "missing")
    assert found.ipv4 == IPV4
    assert found.ipv6 is None


def test_discover_addresses_keeps_ipv6_when_ipv4_fails(tmp_path: Path) -> None:
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(STABLE, 0x00))
    found = discover_addresses(_config(), timeout=1, fetch=lambda _url, _timeout: None, proc_if_inet6=proc)
    assert found.ipv4 == ""
    assert "no IPv4" in found.ipv4_error
    assert found.ipv6 == STABLE


def test_run_publishes_ipv6_when_ipv4_discovery_fails(tmp_path: Path) -> None:
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(STABLE, 0x00))
    calls: list[list[str]] = []

    def sync(name, _service, targets, *_args, **_kwargs):
        calls.append(list(targets))
        kind = "AAAA" if ":" in targets[0] else "A"
        return SyncResult(name, "updated", f"{kind} set")

    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot"):
        state = run_dynamic_dns(
            _config(),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=0,
            state_path=tmp_path / "state.json",
            fetch=lambda _url, _timeout: None,
            proc_if_inet6=proc,
            alert_to=None,
            alerter=lambda _message: True,
        )
    assert calls == [[STABLE]]
    assert state.ok is False and state.names[0].a == "failed" and state.names[0].aaaa == "updated"
    assert "no IPv4" in state.error


def test_run_publishes_ipv4_when_ipv6_listing_is_unreadable(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def sync(name, _service, targets, *_args, **_kwargs):
        calls.append(list(targets))
        return SyncResult(name, "updated", "A set")

    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot"):
        state = run_dynamic_dns(
            _config(),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=0,
            state_path=tmp_path / "state.json",
            fetch=_agree,
            proc_if_inet6=tmp_path / "missing-if-inet6",
            alert_to=None,
            alerter=lambda _message: True,
        )
    assert calls == [[IPV4]]
    assert state.ok is False and state.names[0].a == "updated" and state.names[0].aaaa == "failed"
    assert "could not read IPv6" in state.error


def test_multicast_ipv4_is_rejected() -> None:
    from app.dynamic_dns import _normalize_ttl, _plain_ipv4

    assert _plain_ipv4("224.0.0.1") is None
    assert _plain_ipv4(IPV4) == IPV4
    with pytest.raises(ValueError, match="60"):
        _normalize_ttl(30)
    assert _normalize_ttl(1) == 1
    assert _normalize_ttl(60) == 60


def test_an_unreadable_state_file_is_an_error_not_a_missing_check(tmp_path: Path) -> None:
    from app.dynamic_dns import load_dynamic_dns_state

    path = tmp_path / "state.json"
    path.write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(DynamicDnsStorageError, match="could not read"):
        load_dynamic_dns_state(path)
    path.write_text("not-json\n")
    with pytest.raises(DynamicDnsStorageError, match="not valid JSON"):
        load_dynamic_dns_state(path)
    assert load_dynamic_dns_state(tmp_path / "missing.json") is None


def test_an_old_enabled_state_file_counts_as_adopted(tmp_path: Path) -> None:
    from app.dynamic_dns import load_dynamic_dns_state

    path = tmp_path / "state.json"
    path.write_text(
        json.dumps({"checked_at": "2026-12-08T22:00:00Z", "enabled": True, "ok": True, "names": []}),
        encoding="utf-8",
    )
    state = load_dynamic_dns_state(path)
    assert state is not None
    assert state.adopted is True


def test_an_explicit_unadopted_state_stays_unadopted(tmp_path: Path) -> None:
    from app.dynamic_dns import load_dynamic_dns_state

    path = tmp_path / "state.json"
    path.write_text(
        json.dumps({"adopted": False, "checked_at": "2026-12-08T22:00:00Z", "enabled": True, "ok": True, "names": []}),
        encoding="utf-8",
    )
    state = load_dynamic_dns_state(path)
    assert state is not None
    assert state.adopted is False


def test_discover_addresses_leaves_aaaa_alone_when_only_temporary_ipv6_exists(tmp_path: Path) -> None:
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(TEMPORARY, 0x01))
    found = discover_addresses(_config(), timeout=1, fetch=_agree, proc_if_inet6=proc)
    assert found.ipv4 == IPV4
    assert found.ipv6 is None
    assert "temporary" in found.ipv6_note


def test_an_unchanged_address_does_not_call_cloudflare(tmp_path: Path) -> None:
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(STABLE, 0x80))
    state_path = tmp_path / "state.json"
    previous = _state()
    state_path.write_text("{}")
    alerts: list[str] = []
    with (
        patch("app.dynamic_dns.load_dynamic_dns_state", return_value=previous),
        patch("app.dynamic_dns.sync_dns_address_set") as sync,
        patch("app.dynamic_dns._alert", side_effect=alerts.append),
    ):
        state = run_dynamic_dns(
            _config(),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=state_path,
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=_heard(alerts),
        )
    assert state.ok
    assert state.names[0].a == "unchanged"
    assert state.names[0].aaaa == "unchanged"
    sync.assert_not_called()
    assert alerts == []


def test_a_changed_address_updates_one_family_and_does_not_alert(tmp_path: Path) -> None:
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(OTHER_STABLE, 0x80))
    calls: list[tuple[str, list[str]]] = []

    def sync(name: str, _service: dict, targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        calls.append((name, targets))
        kind = "AAAA" if ":" in targets[0] else "A"
        return SyncResult(name, "noop" if kind == "A" else "updated", f"{kind} set")

    with (
        patch("app.dynamic_dns.load_dynamic_dns_state", return_value=_state()),
        patch("app.dynamic_dns.sync_dns_address_set", sync),
        patch("app.dynamic_dns._snapshot"),
    ):
        alerts: list[str] = []
        state = run_dynamic_dns(
            _config(),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=tmp_path / "state.json",
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=_heard(alerts),
        )
    assert state.ok
    assert state.names[0].a == "unchanged"
    assert state.names[0].aaaa == "updated"
    assert calls == [("apex.example.com", [IPV4]), ("apex.example.com", [OTHER_STABLE])]
    assert alerts == []


def test_a_leftover_record_stays_a_failure_instead_of_looking_unchanged(tmp_path: Path) -> None:
    alerts: list[str] = []

    def sync(name: str, _service: dict, _targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        return SyncResult(name, "manual", "leftover A 9.9.9.9")

    path = tmp_path / "state.json"
    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot"):
        first = run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
            now=0,
            resend_seconds=100,
            alerter=_heard(alerts),
        )
        second = run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
            now=10,
            resend_seconds=100,
            alerter=_heard(alerts),
        )
    assert not first.ok and first.names[0].a == "failed"
    assert "leftover" in first.error
    assert not second.ok
    assert alerts == [first.error]


def test_a_bad_router_reply_falls_through_to_the_other_source(monkeypatch: pytest.MonkeyPatch) -> None:
    class Body:
        def read(self, _n: int) -> bytes:
            return f"{IPV4}\n".encode()

        def __enter__(self) -> Body:
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

    def urlopen(request: urllib.request.Request, timeout: float):
        assert timeout > 0
        if "router" in request.full_url:
            raise http.client.BadStatusLine("bad")
        return Body()

    monkeypatch.setattr("app.dynamic_dns.urllib.request.urlopen", urlopen)
    assert discover_ipv4("http://router.example/status", timeout=1) == IPV4


def test_a_failed_write_alerts(tmp_path: Path) -> None:
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(STABLE, 0x80))

    def sync(name: str, _service: dict, _targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        return SyncResult(name, "failed", "Cloudflare write failed")

    alerts: list[str] = []
    with (
        patch("app.dynamic_dns.load_dynamic_dns_state", return_value=None),
        patch("app.dynamic_dns.sync_dns_address_set", sync),
        patch("app.dynamic_dns._snapshot"),
    ):
        state = run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=tmp_path / "state.json",
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=_heard(alerts),
        )
    assert not state.ok
    assert state.names[0].a == "failed"
    assert alerts == ["apex.example.com: Cloudflare write failed"]


def test_save_roundtrips_names_and_keeps_the_smtp_table(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="alerts@example.com",
            host="smtp.example.com",
            mail_domain="example.com",
            password="s3cret",
            port=587,
            username="alerts",
        ),
        path,
    )
    saved = save_dynamic_dns_config(
        DynamicDnsUpdate(
            enabled=True,
            ipv6=True,
            names=("Apex.Example.com", "www.example.com"),
            router_status_url="http://router.example/status",
            ttl=120,
        ),
        path,
    )
    assert saved.names == ("apex.example.com", "www.example.com")
    assert load_dynamic_dns_config(path).names == saved.names
    assert load_smtp_config(path) is not None
    assert load_smtp_config(path).password == "s3cret"  # type: ignore[union-attr]
    assert owned_names(path) == frozenset({"apex.example.com", "www.example.com"})
    assert conflicting_owned_names(["www.example.com", "other.example.com"], owned_names(path)) == ["www.example.com"]


def test_owned_names_are_empty_when_the_job_is_disabled(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_dynamic_dns_config(
        DynamicDnsUpdate(enabled=False, ipv6=True, names=("apex.example.com",), router_status_url="", ttl=120),
        path,
    )
    assert owned_names(path) == frozenset()


def test_a_bad_name_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="DNS name"):
        save_dynamic_dns_config(
            DynamicDnsUpdate(enabled=True, ipv6=False, names=("not a name",), router_status_url="", ttl=120),
            tmp_path / "config.toml",
        )


def _client() -> TestClient:
    client = TestClient(
        create_app(authenticate_user=lambda _username, _password: True, session_secret="test-session-secret"),
        base_url="https://testserver",
    )
    assert client.post("/auth/login", json={"username": "tester", "password": "irrelevant"}).status_code == 200
    return client


def test_settings_and_state_routes(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    state_file = tmp_path / "state.json"
    client = _client()
    with (
        patch("app.api.dynamic_dns_routes.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns.config_path", return_value=config_file),
        patch("app.dynamic_dns.dynamic_dns_state_path", return_value=state_file),
    ):
        initial = client.get("/settings/dynamic-dns")
        assert initial.status_code == 200
        assert initial.json()["enabled"] is False
        saved = client.put(
            "/settings/dynamic-dns",
            json={
                "enabled": True,
                "ipv6": False,
                "names": ["apex.example.com"],
                "router_status_url": "",
                "ttl": 120,
            },
        )
        assert saved.status_code == 200
        assert saved.json()["names"] == ["apex.example.com"]
        assert client.get("/settings/dynamic-dns/state").json() is None
        state_file.write_text(
            json.dumps(
                {
                    "checked_at": "2026-12-08T22:44:00Z",
                    "enabled": True,
                    "error": "",
                    "ipv4": IPV4,
                    "ipv6": "",
                    "ipv6_note": "",
                    "names": [{"a": "unchanged", "aaaa": "skipped", "detail": "", "name": "apex.example.com"}],
                    "ok": True,
                    "ttl": 120,
                }
            )
        )
        body = client.get("/settings/dynamic-dns/state").json()
    assert body["ok"] is True
    assert body["names"][0]["a"] == "unchanged"
    assert "2026-12-08" in body["checked_at_display"]


def _noop(name: str, _service: dict, _targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
    return SyncResult(name, "noop", "")


def test_a_discovery_failure_alerts_once_until_the_resend_interval_then_on_recovery(tmp_path: Path) -> None:
    alerts: list[str] = []
    path = tmp_path / "state.json"

    def run(now: float, fetch):
        return run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=fetch,
            now=now,
            resend_seconds=100,
            alerter=_heard(alerts),
        )

    first = run(1_000, lambda _url, _timeout: None)
    second = run(1_050, lambda _url, _timeout: None)
    third = run(1_100, lambda _url, _timeout: None)
    assert first.error == second.error
    assert alerts == [first.error, first.error]
    assert second.alert_epoch == 1_000 and third.alert_epoch == 1_100
    with patch("app.dynamic_dns.sync_dns_address_set", _noop), patch("app.dynamic_dns._snapshot"):
        recovered = run(1_200, _agree)
        quiet = run(1_300, _agree)
    assert recovered.ok and not recovered.alerting and not recovered.pending_recovery
    assert quiet.ok and alerts == [first.error, first.error, "recovered"]


def test_a_failed_recovery_mail_does_not_suppress_a_later_outage(tmp_path: Path) -> None:
    alerts: list[str] = []
    path = tmp_path / "state.json"
    deliver = True

    def alerter(message: str) -> bool:
        alerts.append(message)
        return deliver

    def run(now: float, fetch):
        return run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=fetch,
            now=now,
            resend_seconds=100,
            alerter=alerter,
        )

    first = run(1_000, lambda _url, _timeout: None)
    assert first.alerting and alerts == [first.error]
    deliver = False
    with patch("app.dynamic_dns.sync_dns_address_set", _noop), patch("app.dynamic_dns._snapshot"):
        recovered = run(1_010, _agree)
    assert recovered.ok and not recovered.alerting and recovered.pending_recovery
    assert alerts == [first.error, "recovered"]
    deliver = True
    later = run(1_020, lambda _url, _timeout: None)
    assert later.alerting and not later.pending_recovery
    assert alerts == [first.error, "recovered", later.error]


def test_releasing_all_names_clears_the_publish_snapshot(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    with patch("app.dynamic_dns.sync_dns_address_set", _noop), patch("app.dynamic_dns._snapshot"):
        first = run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
        )
    assert first.snapshot_key
    cleared = run_dynamic_dns(
        _config(ipv6=False, names=()),
        cf_headers={"Authorization": "Bearer t"},
        timeout=1,
        max_retries=1,
        state_path=path,
        fetch=_agree,
    )
    assert cleared.ok and cleared.snapshot_key == ""


def test_missing_credentials_alert_once_per_resend_interval(tmp_path: Path) -> None:
    alerts: list[str] = []
    path = tmp_path / "state.json"

    def run(now: float) -> None:
        state = run_dynamic_dns(
            _config(ipv6=False),
            cf_headers=None,
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
            now=now,
            resend_seconds=100,
            alerter=_heard(alerts),
        )
        assert state.error == "no Cloudflare credentials configured"

    run(0)
    run(50)
    assert alerts == ["no Cloudflare credentials configured"]


def test_ttl_names_and_enabling_are_not_an_unchanged_check(tmp_path: Path) -> None:
    calls: list[str] = []

    def sync(name: str, _service: dict, _targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        calls.append(name)
        return SyncResult(name, "noop", "")

    path = tmp_path / "state.json"
    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot"):
        run_dynamic_dns(
            _config(enabled=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
        )
        assert calls == []
        run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
        )
        assert calls == ["apex.example.com"]
        calls.clear()
        run_dynamic_dns(
            _config(ipv6=False, ttl=300),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
        )
        assert calls == ["apex.example.com"]
        calls.clear()
        run_dynamic_dns(
            _config(ipv6=False, names=("apex.example.com", "www.example.com")),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
        )
    assert calls == ["apex.example.com", "www.example.com"]


def test_a_failed_write_is_retried_without_a_new_snapshot_until_the_address_changes(tmp_path: Path) -> None:
    snaps: list[str] = []
    alerts: list[str] = []

    def sync(name: str, _service: dict, _targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        return SyncResult(name, "failed", "Cloudflare write failed")

    def snapshot(*_args: object, **_kwargs: object) -> None:
        snaps.append("snap")

    path = tmp_path / "state.json"
    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot", snapshot):
        run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
            now=0,
            resend_seconds=100,
            alerter=_heard(alerts),
        )
        run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
            now=10,
            resend_seconds=100,
            alerter=_heard(alerts),
        )
        assert snaps == ["snap"]
        assert alerts == ["apex.example.com: Cloudflare write failed"]

        def other(url: str, timeout: float) -> str:
            assert timeout > 0
            return f"{OTHER_IPV4}\n"

        run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=other,
            now=20,
            resend_seconds=100,
            alerter=_heard(alerts),
        )
    assert snaps == ["snap", "snap"]
    assert len(alerts) == 1


def test_cli_dry_run_says_what_it_would_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    config_file = tmp_path / "config.toml"
    save_dynamic_dns_config(
        DynamicDnsUpdate(enabled=True, ipv6=False, names=("apex.example.com",), router_status_url="", ttl=120),
        config_file,
    )
    creds = tmp_path / "cloudflare.ini"
    creds.write_text("dns_cloudflare_api_token = supersecret\n")
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "dynamic-dns",
            "--dry-run",
            "--timeout",
            "1",
            "--cloudflare-credentials",
            str(creds),
            "--state-file",
            str(state_file),
            "--snapshot-dir",
            str(tmp_path / "snaps"),
        ],
    )
    monkeypatch.setattr("app.dynamic_dns_cli.enforce_host_guard", lambda _caller: True)
    monkeypatch.setattr(
        "app.dynamic_dns_cli.load_dynamic_dns_config_strict", lambda: load_dynamic_dns_config(config_file)
    )

    def would(name: str, _service: dict, _targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        return SyncResult(name, "would-update", "A set")

    def no_snapshot(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("snapshot")

    monkeypatch.setattr("app.dynamic_dns._fetch_text", lambda _url, _timeout: f"{IPV4}\n")
    monkeypatch.setattr("app.dynamic_dns.sync_dns_address_set", would)
    monkeypatch.setattr("app.dynamic_dns._snapshot", no_snapshot)
    assert dynamic_dns_main() == 0
    assert "would update apex.example.com" in capsys.readouterr().out
    assert not state_file.exists()


def test_cli_refuses_an_undesignated_host_and_a_bad_timeout(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["dynamic-dns"])
    monkeypatch.setattr("app.dynamic_dns_cli.enforce_host_guard", lambda _caller: False)
    assert dynamic_dns_main() == 2
    assert "designated" in capsys.readouterr().err

    monkeypatch.setattr(sys, "argv", ["dynamic-dns", "--timeout", "0"])
    monkeypatch.setattr("app.dynamic_dns_cli.enforce_host_guard", lambda _caller: True)
    monkeypatch.setattr("app.dynamic_dns_cli.load_dynamic_dns_config_strict", lambda: _config(enabled=False, names=()))
    assert dynamic_dns_main() == 2
    assert "timeout" in capsys.readouterr().err


def test_a_mistyped_setting_is_refused_instead_of_looking_disabled(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('[dynamic_dns]\nenabled = "true"\nnames = ["apex.example.com"]\nttl = 120\n')
    with pytest.raises(DynamicDnsStorageError, match="enabled"):
        load_dynamic_dns_config_strict(path)
    path.write_text('[dynamic_dns]\nenabled = true\nnames = ["not a name"]\nttl = 120\n')
    with pytest.raises(DynamicDnsStorageError, match="DNS name"):
        owned_names(path)


def test_cli_a_bad_credentials_file_is_a_failed_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    creds = tmp_path / "cloudflare.ini"
    creds.write_text("nothing = here\n")
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(
        sys,
        "argv",
        ["dynamic-dns", "--timeout", "1", "--cloudflare-credentials", str(creds), "--state-file", str(state_file)],
    )
    monkeypatch.setattr("app.dynamic_dns_cli.enforce_host_guard", lambda _caller: True)
    monkeypatch.setattr("app.dynamic_dns_cli.load_dynamic_dns_config_strict", lambda: _config(ipv6=False))

    def refuse_sync(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("sync")

    monkeypatch.setattr("app.dynamic_dns._fetch_text", lambda _url, _timeout: f"{IPV4}\n")
    monkeypatch.setattr("app.dynamic_dns.sync_dns_address_set", refuse_sync)
    assert dynamic_dns_main() == 1
    assert "usable Cloudflare credentials" in capsys.readouterr().err
    saved = json.loads(state_file.read_text())
    assert saved["ok"] is False and "credentials" in saved["error"]


def test_cli_an_unreadable_credentials_file_is_a_failed_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    creds = tmp_path / "cloudflare.ini"
    creds.write_text("dns_cloudflare_api_token = supersecrettokenvaluehere\n")
    creds.chmod(0o000)
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(
        sys,
        "argv",
        ["dynamic-dns", "--timeout", "1", "--cloudflare-credentials", str(creds), "--state-file", str(state_file)],
    )
    monkeypatch.setattr("app.dynamic_dns_cli.enforce_host_guard", lambda _caller: True)
    monkeypatch.setattr("app.dynamic_dns_cli.load_dynamic_dns_config_strict", lambda: _config(ipv6=False))
    monkeypatch.setattr("app.dynamic_dns._fetch_text", lambda _url, _timeout: f"{IPV4}\n")
    monkeypatch.setattr(
        "app.dynamic_dns.sync_dns_address_set",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("sync")),
    )
    try:
        assert dynamic_dns_main() == 1
    finally:
        creds.chmod(0o600)
    err = capsys.readouterr().err
    assert "Permission" in err or "permission" in err or "denied" in err
    saved = json.loads(state_file.read_text())
    assert saved["ok"] is False and saved["error"]


def test_cli_a_discovery_failure_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    creds = tmp_path / "cloudflare.ini"
    creds.write_text("dns_cloudflare_api_token = supersecret\n")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "dynamic-dns",
            "--timeout",
            "1",
            "--cloudflare-credentials",
            str(creds),
            "--state-file",
            str(tmp_path / "s.json"),
        ],
    )
    monkeypatch.setattr("app.dynamic_dns_cli.enforce_host_guard", lambda _caller: True)
    monkeypatch.setattr("app.dynamic_dns_cli.load_dynamic_dns_config_strict", lambda: _config(ipv6=False))
    monkeypatch.setattr("app.dynamic_dns._fetch_text", lambda _url, _timeout: None)
    assert dynamic_dns_main() == 1
    assert "failed" in capsys.readouterr().err


def test_a_notice_that_was_not_delivered_is_tried_on_the_next_run(tmp_path: Path) -> None:
    alerts: list[str] = []

    def missed(message: str) -> bool:
        alerts.append(message)
        return False

    path = tmp_path / "state.json"
    with patch("app.dynamic_dns.sync_dns_address_set", _noop), patch("app.dynamic_dns._snapshot"):
        for moment in (0, 10):
            run_dynamic_dns(
                _config(ipv6=False),
                cf_headers=None,
                timeout=1,
                max_retries=1,
                state_path=path,
                fetch=_agree,
                now=moment,
                resend_seconds=100,
                alerter=missed,
            )
    assert alerts == ["no Cloudflare credentials configured", "no Cloudflare credentials configured"]


def test_turning_the_job_off_does_not_mail_that_it_recovered(tmp_path: Path) -> None:
    alerts: list[str] = []
    path = tmp_path / "state.json"
    with patch("app.dynamic_dns.sync_dns_address_set", _noop), patch("app.dynamic_dns._snapshot"):
        run_dynamic_dns(
            _config(ipv6=False),
            cf_headers=None,
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
            now=0,
            resend_seconds=100,
            alerter=_heard(alerts),
        )
        run_dynamic_dns(
            _config(enabled=False),
            cf_headers=None,
            timeout=1,
            max_retries=1,
            state_path=path,
            fetch=_agree,
            now=10,
            alerter=_heard(alerts),
        )
    assert alerts == ["no Cloudflare credentials configured"]


def test_alert_is_logged_when_there_is_no_recipient(capsys: pytest.CaptureFixture[str]) -> None:
    assert _alert("the check failed", None) is True
    assert "no DYNAMIC_DNS_ALERT_TO configured" in capsys.readouterr().err


def test_alert_mail_uses_the_display_name_from_and_a_provenance_line() -> None:
    config = SmtpConfig(
        from_address="hw@example.test",
        from_display_name="House Warden",
        host="smtp.example.test",
        mail_domain="example.test",
        password="x",
        port=587,
        username="u",
    )
    with (
        patch("app.dynamic_dns.load_smtp_config", return_value=config),
        patch("app.dynamic_dns.smtp_send_ready", return_value=True),
        patch("app.dynamic_dns.send_email") as send_mock,
    ):
        assert _alert("the check failed", "ops@example.test") is True
    sent = send_mock.call_args.args[1]
    display_name, envelope = parseaddr(str(sent["From"]))
    assert display_name == "House Warden"
    assert envelope == "hw@example.test"
    assert send_mock.call_args.args[0].from_address == "hw@example.test"
    assert "Sent by: Home Warden on " in sent.get_content()
    assert "dynamic DNS (check failed)" in sent.get_content()


def test_the_router_address_is_used_when_the_fallback_does_not_answer() -> None:
    def router_only(url: str, timeout: float) -> str | None:
        assert timeout > 0
        if url.endswith("/status"):
            return json.dumps({"wan": {"localIpAddress": IPV4}})
        return None

    assert discover_ipv4("http://router.example/status", timeout=1, fetch=router_only) == IPV4


def test_a_discovery_response_over_the_read_limit_is_not_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    class Body:
        def read(self, n: int) -> bytes:
            return b"{" * n

        def __enter__(self) -> Body:
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

    monkeypatch.setattr("app.dynamic_dns.urllib.request.urlopen", lambda *_a, **_k: Body())
    with pytest.raises(DiscoveryError, match="larger than"):
        discover_ipv4("http://router.example/status", timeout=1)


def test_an_oversized_router_response_does_not_block_the_fallback() -> None:
    def oversized_router(url: str, timeout: float) -> str:
        assert timeout > 0
        if url.endswith("/status"):
            raise DiscoveryError(f"response from {url} is larger than 1 bytes")
        return f"{IPV4}\n"

    assert discover_ipv4("http://router.example/status", timeout=1, fetch=oversized_router) == IPV4


def test_a_failed_snapshot_refuses_to_write(tmp_path: Path) -> None:
    writes: list[str] = []

    def sync(name: str, _service: dict, _targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        writes.append(name)
        return SyncResult(name, "noop", "")

    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot", boom):
        state = run_dynamic_dns(
            _config(ipv6=False),
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=tmp_path / "state.json",
            fetch=_agree,
            alerter=_heard([]),
        )
    assert state is not None and not state.ok
    assert "snapshot" in state.error
    assert writes == []


def test_ipv6_turning_on_or_off_or_losing_the_stable_address_is_published(tmp_path: Path) -> None:
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(STABLE, 0x80))
    calls: list[list[str]] = []

    def sync(name: str, _service: dict, targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        calls.append(targets)
        return SyncResult(name, "noop", "")

    path = tmp_path / "state.json"
    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot"):

        def run(config: DynamicDnsConfig) -> object:
            return run_dynamic_dns(
                config,
                cf_headers={"Authorization": "Bearer t"},
                timeout=1,
                max_retries=1,
                state_path=path,
                fetch=_agree,
                proc_if_inet6=proc,
            )

        run(_config(ipv6=False))
        assert calls == [[IPV4]]
        calls.clear()
        run(_config())
        assert calls == [[IPV4], [STABLE]]
        calls.clear()
        run(_config())
        assert calls == []
        run(_config(ipv6=False))
        assert calls == [[IPV4]]
        calls.clear()
        run(_config())
        calls.clear()
        proc.write_text(_proc(TEMPORARY, 0x01))
        lost = run(_config())
    assert calls == [[IPV4]]
    assert isinstance(lost, DynamicDnsState)
    assert lost.names[0].aaaa == "skipped"
    assert lost.ipv6 == ""


def test_settings_routes_report_a_bad_value_and_an_unreadable_file(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text('fqdn = "warden.example.com"\n')
    client = _client()
    with (
        patch("app.api.dynamic_dns_routes.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns.config_path", return_value=config_file),
    ):
        bad_name = client.put(
            "/settings/dynamic-dns",
            json={"enabled": True, "ipv6": False, "names": ["not a name"], "router_status_url": "", "ttl": 120},
        )
        bad_ttl = client.put(
            "/settings/dynamic-dns",
            json={"enabled": False, "ipv6": True, "names": [], "router_status_url": "", "ttl": 0},
        )
        assert bad_name.status_code == 422
        assert bad_ttl.status_code == 422
        # Inject the storage error: chmod(0) is not reliable on a privileged runner that can still read the file.
        with (
            patch(
                "app.api.dynamic_dns_routes.load_dynamic_dns_config_strict",
                side_effect=DynamicDnsStorageError("injected"),
            ),
            patch(
                "app.api.dynamic_dns_routes.save_dynamic_dns_config",
                side_effect=DynamicDnsStorageError("injected"),
            ),
        ):
            assert client.get("/settings/dynamic-dns").status_code == 500
            unreadable = client.put(
                "/settings/dynamic-dns",
                json={"enabled": False, "ipv6": True, "names": [], "router_status_url": "", "ttl": 120},
            )
            assert unreadable.status_code == 409


def test_setup_refuses_to_install_the_timer_without_uv() -> None:
    text = (Path(__file__).resolve().parents[2] / "scripts" / "setup-service").read_text()
    start = text.index('if [[ ! -x "${repo_dir}/scripts/dynamic-dns" ]]; then')
    block = text[start : text.index("if ((catalog_heal_enabled)); then", start)]
    assert "uv not found" in block and "dynamic-dns unit" in block and "missing=1" in block
    assert "for ddns_label in repo_dir HOME scratch_dir conf_dir XDG_CONFIG_HOME; do" in block
    assert "the dynamic-dns unit cannot be installed with it" in block


def test_dynamic_dns_alert_resend_seconds_rejects_non_finite_values(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.catalog_health_settings import dynamic_dns_alert_resend_seconds

    monkeypatch.setenv("DYNAMIC_DNS_RESEND_SEC", "3600")
    assert dynamic_dns_alert_resend_seconds() == 3600.0
    for bad in ("nan", "inf", "-1", "nope"):
        monkeypatch.setenv("DYNAMIC_DNS_RESEND_SEC", bad)
        with pytest.raises(ValueError, match="DYNAMIC_DNS_RESEND_SEC"):
            dynamic_dns_alert_resend_seconds()


def test_the_timer_can_read_the_catalog_heal_recipient(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    service = (Path(__file__).resolve().parents[2] / "etc" / "systemd" / "home-warden-dynamic-dns.service").read_text()
    certbot = service.index("EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-certbot.env")
    own = service.index("EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-dynamic-dns.env")
    scratch = service.index('Environment="SCRATCH_DIR=@@SCRATCH_DIR@@"')
    assert "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-catalog-heal.env" not in service
    assert scratch < certbot < own
    assert "Group=@@OWNER@@" not in service
    assert 'ExecStart="@@REPO_DIR@@/scripts/dynamic-dns"' in service
    example = (Path(__file__).resolve().parents[2] / "etc" / "home-warden-dynamic-dns.env.example").read_text()
    assert "DYNAMIC_DNS_ALERT_TO" in example
    from app.catalog_health_settings import heal_alert_to

    config_dir = tmp_path / ".config"
    config_dir.mkdir()
    (config_dir / "home-warden-catalog-heal.env").write_text(
        "CATALOG_HEAL_ALERT_TO=ops@example.com\nSCRATCH_DIR=/tmp/wrong\n"
    )
    monkeypatch.delenv("CATALOG_HEAL_ALERT_TO", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "other-xdg"))
    assert heal_alert_to() == "ops@example.com"
    (config_dir / "home-warden-catalog-heal.env").write_text(
        "CATALOG_HEAL_ALERT_TO=old@example.com\nCATALOG_HEAL_ALERT_TO = new@example.com\n"
    )
    assert heal_alert_to() == "new@example.com"
    (config_dir / "home-warden-catalog-heal.env").write_bytes(b"CATALOG_HEAL_ALERT_TO=\xff\xff\n")
    assert heal_alert_to() is None


def test_record_config_failure_clears_stale_per_name_results(tmp_path: Path) -> None:
    from app.dynamic_dns import record_config_failure

    state_path = tmp_path / "state.json"
    recent = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    previous = _state(
        names=(
            DynamicDnsNameResult(
                a="unchanged",
                aaaa="unchanged",
                detail="",
                name="apex.example.com",
                changes=(recent,),
                peer_checked=True,
                peer_key="192.0.2.32:0",
                peer_silent=True,
                peer_silent_since="2026-12-08T20:00:00Z",
            ),
        )
    )
    state_path.write_text("{}")
    alerts: list[str] = []
    with (
        patch("app.dynamic_dns.load_dynamic_dns_state", return_value=previous),
        patch("app.dynamic_dns._alert", side_effect=lambda message, _to: alerts.append(message) or True),
    ):
        state = record_config_failure("injected config error", state_path=state_path, alert_to="ops@example.com")
    assert state.ok is False and state.error == "injected config error"
    assert len(state.names) == 1
    assert state.names[0].name == "apex.example.com"
    assert state.names[0].a == "" and state.names[0].aaaa == ""
    assert state.names[0].changes == (recent,)
    assert state.names[0].peer_checked is False
    assert state.names[0].peer_silent is True
    assert state.names[0].peer_silent_since == "2026-12-08T20:00:00Z"
    assert state.names[0].peer_key == "192.0.2.32:0"
    assert alerts and "injected config error" in alerts[0]


def test_a_disabled_pass_keeps_flap_history(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    recent = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    previous = _state(
        adopted=True,
        names=(
            DynamicDnsNameResult(
                a="updated",
                aaaa="unchanged",
                detail="",
                name="apex.example.com",
                changes=(recent,),
            ),
        ),
    )
    path.write_text("{}")
    with patch("app.dynamic_dns.load_dynamic_dns_state", return_value=previous):
        state = run_dynamic_dns(
            _config(enabled=False),
            cf_headers=None,
            timeout=1,
            max_retries=0,
            state_path=path,
        )
    assert state.adopted is True
    assert state.enabled is False
    assert state.names[0].changes == (recent,)
    assert state.names[0].a == "" and state.names[0].aaaa == ""


def test_a_disabled_pass_clears_the_peer_silence_clock(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    recent = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    previous = _state(
        adopted=True,
        names=(
            DynamicDnsNameResult(
                a="unchanged",
                aaaa="unchanged",
                detail="",
                name="apex.example.com",
                changes=(recent,),
                peer_checked=True,
                peer_key="192.0.2.32:0",
                peer_silent=True,
                peer_silent_since="2026-12-08T20:00:00Z",
            ),
        ),
    )
    path.write_text("{}")
    config = _config(
        enabled=False,
        records=(NameOptions(name="apex.example.com", ipv6_peer="192.0.2.32"),),
    )
    with patch("app.dynamic_dns.load_dynamic_dns_state", return_value=previous):
        state = run_dynamic_dns(
            config,
            cf_headers=None,
            timeout=1,
            max_retries=0,
            state_path=path,
        )
    assert state.names[0].changes == (recent,)
    assert state.names[0].peer_key == ""
    assert state.names[0].peer_silent is False
    assert state.names[0].peer_silent_since == ""


def test_a_failed_pass_drops_a_peer_clock_the_settings_no_longer_publish(tmp_path: Path) -> None:
    from app.dynamic_dns import _finish

    state_path = tmp_path / "state.json"
    previous = _state(
        names=(
            DynamicDnsNameResult(
                a="unchanged",
                aaaa="unchanged",
                detail="",
                name="apex.example.com",
                peer_checked=True,
                peer_key="192.0.2.32:0",
                peer_silent=True,
                peer_silent_since="2026-12-08T20:00:00Z",
            ),
        )
    )
    state = _finish(
        _config(),
        previous=previous,
        resolved_state=state_path,
        dry_run=False,
        notify=lambda _message: True,
        now=datetime.datetime(2026, 12, 8, 22, 0, tzinfo=datetime.timezone.utc).timestamp(),
        resend_seconds=3600,
        ipv4="",
        ipv6="",
        ipv6_note="",
        names=(),
        error="no public address discovered",
        ok=False,
        snapshot_key=None,
    )
    assert state.names[0].peer_key == ""
    assert state.names[0].peer_silent is False
    assert state.names[0].peer_silent_since == ""


def test_successive_publisher_runs_record_both_updates_and_the_peer_silence_clock(tmp_path: Path) -> None:
    from app.dynamic_dns_peer import PeerResult

    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(STABLE, 0x80))
    path = tmp_path / "state.json"
    peer_address = {"value": ""}

    def resolve_peer(peer: str, **_kwargs: object) -> PeerResult:
        assert peer == "192.0.2.32"
        if peer_address["value"]:
            return PeerResult(peer_address["value"], "")
        return PeerResult("", "peer did not answer")

    def sync(name: str, _service: dict, targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        kind = "AAAA" if ":" in targets[0] else "A"
        return SyncResult(name, "updated", f"{kind} set")

    config = _config(records=(NameOptions(name="apex.example.com", ipv6_peer="192.0.2.32"),))

    def run() -> DynamicDnsState:
        return run_dynamic_dns(
            config,
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=0,
            state_path=path,
            fetch=_agree,
            proc_if_inet6=proc,
            resolve_peer=resolve_peer,
        )

    with patch("app.dynamic_dns.sync_dns_address_set", sync), patch("app.dynamic_dns._snapshot"):
        silent = run()
        peer_address["value"] = STABLE
        answered = run()
    assert silent.names[0].a == "updated" and silent.names[0].aaaa == "skipped"
    assert len(silent.names[0].changes) == 1
    assert silent.names[0].peer_checked and silent.names[0].peer_silent
    assert silent.names[0].peer_key == "192.0.2.32:0"
    started = silent.names[0].peer_silent_since
    assert started
    assert answered.names[0].a == "updated" and answered.names[0].aaaa == "updated"
    assert len(answered.names[0].changes) == len(silent.names[0].changes) + 2
    assert answered.names[0].peer_checked and not answered.names[0].peer_silent
    assert answered.names[0].peer_silent_since == ""


def test_a_run_that_does_not_probe_keeps_the_recorded_peer() -> None:
    from app.dynamic_dns import _with_watch_history

    previous = DynamicDnsState(
        checked_at="2026-12-08T20:00:00Z",
        enabled=True,
        error="",
        ipv4="192.0.2.10",
        ipv6="",
        ipv6_note="",
        names=(
            DynamicDnsNameResult(
                a="unchanged",
                aaaa="unchanged",
                detail="",
                name="apex.example.com",
                peer_checked=True,
                peer_key="192.0.2.32:0",
                peer_silent=True,
                peer_silent_since="2026-12-08T20:00:00Z",
            ),
        ),
        ok=True,
        ttl=120,
    )
    current = (
        DynamicDnsNameResult(
            a="unchanged", aaaa="skipped", detail="", name="apex.example.com", peer_key="192.0.2.32:0"
        ),
    )
    kept = _with_watch_history(current, previous, "2026-12-08T20:02:00Z")
    assert kept[0].peer_key == "192.0.2.32:0"
    assert kept[0].peer_silent is True
    assert kept[0].peer_silent_since == "2026-12-08T20:00:00Z"
    assert kept[0].peer_checked is False
    stopped = (DynamicDnsNameResult(a="unchanged", aaaa="skipped", detail="", name="apex.example.com", peer_key=""),)
    cleared = _with_watch_history(stopped, previous, "2026-12-08T20:04:00Z")
    assert cleared[0].peer_key == ""
    assert cleared[0].peer_silent is False
    assert cleared[0].peer_silent_since == ""


def test_cli_records_a_config_failure_only_when_the_job_was_already_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"enabled": True, "ok": True, "names": [], "ttl": 120}))
    monkeypatch.setattr(
        "sys.argv",
        ["dynamic-dns", "--state-file", str(state_path), "--alert-to", "ops@example.com"],
    )
    alerts: list[str] = []
    with (
        patch("app.dynamic_dns_cli.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns_cli.load_dynamic_dns_config_strict", side_effect=DynamicDnsStorageError("bad toml")),
        patch("app.dynamic_dns._alert", side_effect=lambda message, _to: alerts.append(message) or True),
    ):
        assert dynamic_dns_main() == 1
    saved = json.loads(state_path.read_text())
    assert saved["ok"] is False and saved["error"] == "bad toml" and saved["names"] == []
    assert alerts and "bad toml" in alerts[0]

    before = state_path.read_text()
    monkeypatch.setattr(
        "sys.argv",
        ["dynamic-dns", "--state-file", str(state_path), "--alert-to", "ops@example.com", "--dry-run"],
    )
    with (
        patch("app.dynamic_dns_cli.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns_cli.load_dynamic_dns_config_strict", side_effect=DynamicDnsStorageError("bad toml")),
    ):
        assert dynamic_dns_main() == 1
    assert state_path.read_text() == before

    disabled = tmp_path / "disabled.json"
    disabled.write_text(json.dumps({"enabled": False, "ok": True, "names": [], "ttl": 120}))
    monkeypatch.setattr("sys.argv", ["dynamic-dns", "--state-file", str(disabled)])
    with (
        patch("app.dynamic_dns_cli.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns_cli.load_dynamic_dns_config_strict", side_effect=DynamicDnsStorageError("bad toml")),
        patch("app.dynamic_dns.record_config_failure") as record,
    ):
        assert dynamic_dns_main() == 2
    record.assert_not_called()
    assert json.loads(disabled.read_text())["ok"] is True

    monkeypatch.setattr(
        "sys.argv",
        ["dynamic-dns", "--state-file", str(tmp_path / "never-ran.json")],
    )
    with (
        patch("app.dynamic_dns_cli.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns_cli.load_dynamic_dns_config_strict", side_effect=DynamicDnsStorageError("bad toml")),
    ):
        assert dynamic_dns_main() == 2
    assert not (tmp_path / "never-ran.json").exists()


def test_state_route_reports_a_corrupt_state_file(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text("not-json\n")
    client = _client()
    with (
        patch("app.api.dynamic_dns_routes.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns.dynamic_dns_state_path", return_value=state_file),
    ):
        response = client.get("/settings/dynamic-dns/state")
    assert response.status_code == 500
    assert "not valid JSON" in response.json()["detail"]


def test_dynamic_dns_routes_require_a_session() -> None:
    client = TestClient(create_app(session_secret="test-session-secret"), base_url="https://testserver")
    assert client.get("/settings/dynamic-dns").status_code == 401
    assert client.get("/settings/dynamic-dns/state").status_code == 401
    assert (
        client.put(
            "/settings/dynamic-dns",
            json={"enabled": False, "ipv6": True, "names": [], "router_status_url": "", "ttl": 120},
        ).status_code
        == 401
    )
