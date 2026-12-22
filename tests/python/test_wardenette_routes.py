"""POST /api/v1/wardenette/report and the end-to-end alert path through infra-health (#383)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.infra_health import run_infra_health
from app.wardenette_report import MAX_BODY_BYTES, host_from_client_dn

_RESEND = 3600.0


def _client(identity=None) -> TestClient:
    app = create_app(session_secret="test-session-secret", wardenette_identity=identity)
    return TestClient(app, base_url="https://testserver")


def _as_alpha(request: Request) -> str | None:
    return "alpha"


def _body(checks=None, **changes) -> dict:
    data = {
        "schema": 1,
        "host": "alpha",
        "sent_at": "2026-12-16T22:40:00Z",
        "interval_s": 300,
        "checks": checks if checks is not None else [{"id": "disk:/data", "status": "ok", "detail": "plenty"}],
    }
    data.update(changes)
    return data


def _stored(name: str = "alpha") -> Path:
    return Path(os.environ["WARDENETTE_REPORTS_DIR"]) / f"{name}.json"


def test_with_no_identity_wired_every_report_is_refused() -> None:
    resp = _client().post("/api/v1/wardenette/report", json=_body())
    assert resp.status_code == 403
    assert not _stored().exists()


def test_a_header_naming_a_host_is_not_an_identity() -> None:
    resp = _client().post(
        "/api/v1/wardenette/report", json=_body(), headers={"X-Client-Cert-CN": "wardenette-alpha", "X-Host": "alpha"}
    )
    assert resp.status_code == 403
    assert not _stored().exists()


def test_trusted_loopback_headers_identify_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDENETTE_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("WARDENETTE_PROXY_TOKEN", "test-hop-token")
    app = create_app(session_secret="test-session-secret")

    async def record_peer(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] == "http":
            scope = dict(scope)
            scope["warden_tcp_peer"] = ("127.0.0.1", 9)
            scope["client"] = ("203.0.113.9", 9)
        await app(scope, receive, send)

    client = TestClient(record_peer, base_url="https://testserver")
    resp = client.post(
        "/api/v1/wardenette/report",
        json=_body(),
        headers={
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-DN": "CN=wardenette-alpha",
            "X-Warden-Proxy-Token": "test-hop-token",
        },
    )
    assert resp.status_code == 204
    assert _stored().exists()


def test_a_rewritten_loopback_client_without_a_recorded_peer_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDENETTE_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("WARDENETTE_PROXY_TOKEN", "test-hop-token")
    app = create_app(session_secret="test-session-secret")

    async def rewrite_client(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] == "http":
            scope = dict(scope)
            scope["client"] = ("127.0.0.1", 9)
        await app(scope, receive, send)

    client = TestClient(rewrite_client, base_url="https://testserver")
    resp = client.post(
        "/api/v1/wardenette/report",
        json=_body(),
        headers={
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-DN": "CN=wardenette-alpha",
            "X-Warden-Proxy-Token": "test-hop-token",
        },
    )
    assert resp.status_code == 403
    assert not _stored().exists()


def test_a_missing_or_wrong_proxy_token_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDENETTE_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("WARDENETTE_PROXY_TOKEN", "test-hop-token")
    app = create_app(session_secret="test-session-secret")

    async def record_peer(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] == "http":
            scope = dict(scope)
            scope["warden_tcp_peer"] = ("127.0.0.1", 9)
        await app(scope, receive, send)

    client = TestClient(record_peer, base_url="https://testserver")
    headers = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-DN": "CN=wardenette-alpha"}
    assert client.post("/api/v1/wardenette/report", json=_body(), headers=headers).status_code == 403
    wrong = {**headers, "X-Warden-Proxy-Token": "other-token"}
    assert client.post("/api/v1/wardenette/report", json=_body(), headers=wrong).status_code == 403
    # HTTP clients refuse a non-ASCII header. Starlette still decodes the raw bytes as latin-1, so the route
    # must refuse that value instead of raising from the token comparison.
    body = json.dumps(_body()).encode()
    status = {"code": 0}

    async def post_raw_token() -> None:
        messages: list[object] = []

        async def receive() -> dict[str, object]:
            return {"body": body, "more_body": False, "type": "http.request"}

        async def send(message: object) -> None:
            messages.append(message)

        scope = {
            "asgi": {"version": "3.0"},
            "client": ("127.0.0.1", 9),
            "headers": [
                (b"content-type", b"application/json"),
                (b"host", b"testserver"),
                (b"x-ssl-client-dn", b"CN=wardenette-alpha"),
                (b"x-ssl-client-verify", b"SUCCESS"),
                (b"x-warden-proxy-token", "tökén".encode("latin-1")),
            ],
            "http_version": "1.1",
            "method": "POST",
            "path": "/api/v1/wardenette/report",
            "query_string": b"",
            "raw_path": b"/api/v1/wardenette/report",
            "scheme": "https",
            "server": ("testserver", 443),
            "type": "http",
            "warden_tcp_peer": ("127.0.0.1", 9),
        }
        await app(scope, receive, send)
        start = next(
            message
            for message in messages
            if isinstance(message, dict) and message.get("type") == "http.response.start"
        )
        status["code"] = int(start["status"])

    asyncio.run(post_raw_token())
    assert status["code"] == 403
    assert not _stored().exists()


def test_forwarded_headers_from_the_test_client_are_not_an_identity() -> None:
    resp = _client().post(
        "/api/v1/wardenette/report",
        json=_body(),
        headers={"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-DN": "CN=wardenette-alpha"},
    )
    assert resp.status_code == 403
    assert not _stored().exists()


def test_the_report_needs_no_web_session_when_the_host_is_identified() -> None:
    resp = _client(_as_alpha).post("/api/v1/wardenette/report", json=_body())
    assert resp.status_code == 204
    assert json.loads(_stored().read_text())["checks"][0]["id"] == "disk:/data"


def test_the_identity_comes_from_the_resolver_and_can_be_built_from_a_subject() -> None:
    def from_header(request: Request) -> str | None:
        return host_from_client_dn(request.headers.get("x-verified-subject"))

    client = _client(from_header)
    assert client.post("/api/v1/wardenette/report", json=_body()).status_code == 403
    ok = client.post(
        "/api/v1/wardenette/report", json=_body(), headers={"x-verified-subject": "CN=wardenette-alpha,O=House"}
    )
    assert ok.status_code == 204


def test_a_body_naming_another_host_is_refused_and_nothing_is_stored() -> None:
    resp = _client(_as_alpha).post("/api/v1/wardenette/report", json=_body(host="beta"))
    assert resp.status_code == 422
    assert "different host" in resp.json()["detail"]
    assert list(Path(os.environ["WARDENETTE_REPORTS_DIR"]).glob("*")) == []


@pytest.mark.parametrize("payload", [b"not json", b"[]", json.dumps({"schema": 9}).encode()])
def test_malformed_bodies_are_refused(payload: bytes) -> None:
    resp = _client(_as_alpha).post(
        "/api/v1/wardenette/report", content=payload, headers={"content-type": "application/json"}
    )
    assert resp.status_code == 422


def test_an_oversized_body_is_refused() -> None:
    resp = _client(_as_alpha).post(
        "/api/v1/wardenette/report",
        content=b"x" * (MAX_BODY_BYTES + 1),
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 413


def test_a_report_that_cannot_be_stored_is_a_server_error() -> None:
    with patch("app.api.wardenette_routes.save_report", side_effect=OSError("disk full")):
        resp = _client(_as_alpha).post("/api/v1/wardenette/report", json=_body())
    assert resp.status_code == 500
    assert "disk full" not in resp.text


def test_the_other_routes_still_need_a_session() -> None:
    assert _client(_as_alpha).get("/health/infrastructure").status_code == 401


def test_a_stored_report_alerts_through_infra_health_and_recovers(tmp_path: Path) -> None:
    home, state = tmp_path / "home", tmp_path / "state.json"
    (home / "hosts" / "alpha" / "home-wardenette").mkdir(parents=True)
    (home / "hosts" / "alpha" / "home-wardenette" / "checks.yml").write_text(
        "checks:\n  - id: disk:/data\n    kind: disk\n", encoding="utf-8"
    )
    os.utime(home / "hosts" / "alpha" / "home-wardenette" / "checks.yml", (1, 1))
    client = _client(_as_alpha)

    def run(now: float):
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", return_value=[]),
            patch("app.infra_health.read_infra_catalog") as catalog,
            patch("app.infra_health._send_alert") as send,
        ):
            catalog.return_value.problems = ()
            results = run_infra_health(
                home,
                alert=True,
                alert_to="ops@example.test",
                now=now,
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=state,
                timeout=1.0,
            )
        return {r.address: r for r in results}, send

    def send_report(status: str) -> float:
        with patch("app.api.wardenette_routes.time.time", return_value=current):
            resp = client.post(
                "/api/v1/wardenette/report",
                json=_body([{"id": "disk:/data", "status": status, "detail": f"disk is {status}"}]),
            )
        assert resp.status_code == 204
        return current

    current = 10_000_000.0
    send_report("fail")
    rows, send = run(current)
    assert rows["alpha: disk:/data"].status == "fail"
    assert [c.kwargs["subject"] for c in send.call_args_list] == [
        "home-warden infrastructure: wardenette alpha: disk:/data is failing"
    ]

    # The host goes silent: its rows are held, so the old failure is neither repeated nor read as a recovery.
    rows, send = run(current + 3 * 300 + 60)
    assert rows["alpha reporting"].status == "fail"
    assert rows["alpha: disk:/data"].status == "skip"
    subjects = [c.kwargs["subject"] for c in send.call_args_list]
    assert subjects == ["home-warden infrastructure: wardenette alpha reporting is failing"]

    current += 4000.0
    send_report("ok")
    rows, send = run(current)
    # Both recoveries of the pass are one mail that lists each row.
    assert [c.kwargs["subject"] for c in send.call_args_list] == ["home-warden infrastructure: 2 checks recovered"]
    body = send.call_args.kwargs["body"]
    assert "- wardenette alpha reporting:" in body
    assert "- wardenette alpha: disk:/data:" in body


def test_a_failure_survives_an_unreadable_inventory_and_still_recovers(tmp_path: Path) -> None:
    """failure -> the reports directory cannot be read -> recovery: no repeat alert, and the recovery is mailed."""
    home, state = tmp_path / "home", tmp_path / "state.json"
    (home / "hosts" / "alpha" / "home-wardenette").mkdir(parents=True)
    (home / "hosts" / "alpha" / "home-wardenette" / "checks.yml").write_text(
        "checks:\n  - id: disk\n    kind: disk\n", encoding="utf-8"
    )
    os.utime(home / "hosts" / "alpha" / "home-wardenette" / "checks.yml", (1, 1))
    client = _client(_as_alpha)
    clock = {"now": 10_000_000.0}

    def run():
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", return_value=[]),
            patch("app.infra_health.read_infra_catalog") as catalog,
            patch("app.infra_health._send_alert") as send,
        ):
            catalog.return_value.problems = ()
            run_infra_health(
                home,
                alert=True,
                alert_to="ops@example.test",
                now=clock["now"],
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=state,
                timeout=1.0,
            )
        return _Mails(
            [c.kwargs["subject"] for c in send.call_args_list], [c.kwargs["body"] for c in send.call_args_list]
        )

    def report(status: str) -> None:
        with patch("app.api.wardenette_routes.time.time", return_value=clock["now"]):
            resp = client.post(
                "/api/v1/wardenette/report", json=_body([{"id": "disk", "status": status, "detail": status}])
            )
        assert resp.status_code == 204

    report("fail")
    assert run() == ["home-warden infrastructure: wardenette alpha: disk is failing"]
    reports_dir = Path(os.environ["WARDENETTE_REPORTS_DIR"])
    moved = reports_dir.with_name("moved-away")
    reports_dir.rename(moved)
    reports_dir.write_text("a file where the directory was")
    clock["now"] += 60
    subjects = run()
    assert "home-warden infrastructure: wardenette alpha: disk is failing" not in subjects
    assert not any("recovered" in s for s in subjects)
    reports_dir.unlink()
    moved.rename(reports_dir)
    clock["now"] += 60
    report("ok")
    mails = run()
    assert mails == ["home-warden infrastructure: 2 checks recovered"]
    assert "wardenette alpha: disk" in mails.bodies[0] and "wardenette reports" in mails.bodies[0]


class _Mails(list):
    """The subjects of the mails a pass sent; `bodies` holds their bodies in the same order."""

    def __init__(self, subjects: list[str], bodies: list[str]) -> None:
        super().__init__(subjects)
        self.bodies = bodies


def _alert_rig(tmp_path: Path):
    """A home checkout with host alpha declaring `disk` and `mem`, and a runner of the scheduled alert pass."""
    home, state = tmp_path / "home", tmp_path / "state.json"
    directory = home / "hosts" / "alpha" / "home-wardenette"
    directory.mkdir(parents=True)
    checks = directory / "checks.yml"
    checks.write_text("checks:\n  - id: disk\n  - id: mem\n", encoding="utf-8")
    os.utime(checks, (1, 1))
    clock = {"now": 10_000_000.0}

    def run(catalog_problems=()) -> _Mails:
        with (
            patch("app.infra_health.probe_catalog", return_value=[]),
            patch("app.infra_health.probe_rpz_feeds", return_value=[]),
            patch("app.infra_health.probe_dynamic_dns", return_value=[]),
            patch("app.infra_health.read_infra_catalog") as catalog,
            patch("app.infra_health._send_alert") as send,
        ):
            catalog.return_value.problems = catalog_problems
            run_infra_health(
                home,
                alert=True,
                alert_to="ops@example.test",
                now=clock["now"],
                resend_seconds=_RESEND,
                smtp_config=None,
                state_path=state,
                timeout=1.0,
            )
        return _Mails(
            [c.kwargs["subject"] for c in send.call_args_list], [c.kwargs["body"] for c in send.call_args_list]
        )

    def report(checks_status: dict[str, str]) -> None:
        body = _body([{"id": i, "status": st, "detail": st} for i, st in checks_status.items()])
        with patch("app.api.wardenette_routes.time.time", return_value=clock["now"]):
            assert _client(_as_alpha).post("/api/v1/wardenette/report", json=body).status_code == 204

    return home, checks, clock, run, report


def test_an_unreadable_list_keeps_a_missing_checks_alert_until_the_list_reads_again(tmp_path: Path) -> None:
    home, checks, clock, run, report = _alert_rig(tmp_path)
    report({"disk": "ok"})
    assert run() == ["home-warden infrastructure: wardenette alpha: mem is failing"]
    checks.write_text("checks: [", encoding="utf-8")
    os.utime(checks, (1, 1))
    clock["now"] += 60
    report({"disk": "ok"})
    subjects = run()
    assert "home-warden infrastructure: wardenette alpha: mem is failing" not in subjects
    checks.write_text("checks:\n  - id: disk\n  - id: mem\n", encoding="utf-8")
    os.utime(checks, (1, 1))
    clock["now"] += 60
    report({"disk": "ok", "mem": "ok"})
    mails = run()
    assert mails == ["home-warden infrastructure: 2 checks recovered"]
    assert "wardenette alpha: mem" in mails.bodies[0] and "wardenette alpha checks.yml" in mails.bodies[0]


def test_a_hosts_directory_that_cannot_be_listed_keeps_alert_state(tmp_path: Path) -> None:
    home, checks, clock, run, report = _alert_rig(tmp_path)
    report({"disk": "fail", "mem": "ok"})
    assert "home-warden infrastructure: wardenette alpha: disk is failing" in run()
    hosts = home / "hosts"
    hosts.chmod(0)
    try:
        if os.access(hosts, os.R_OK):
            pytest.skip("directory permissions are not enforced for this user")
        clock["now"] += 60
        report({"disk": "fail", "mem": "ok"})
        subjects = run()
    finally:
        hosts.chmod(0o700)
    assert "home-warden infrastructure: wardenette alpha: disk is failing" not in subjects
    clock["now"] += 60
    report({"disk": "ok", "mem": "ok"})
    mails = run()
    assert mails == ["home-warden infrastructure: 2 checks recovered"]
    assert "wardenette alpha: disk" in mails.bodies[0] and "wardenette declarations" in mails.bodies[0]


def test_one_corrupt_host_report_does_not_freeze_the_cleanup_of_other_state(tmp_path: Path) -> None:
    home, checks, clock, run, report = _alert_rig(tmp_path)
    report({"disk": "ok", "mem": "ok"})
    run(("a problem reading the served config",))
    # A retired host's corrupt, never-updated report is only that host's problem.
    (Path(os.environ["WARDENETTE_REPORTS_DIR"]) / "retired.json").write_text("{", encoding="utf-8")
    clock["now"] += 60
    report({"disk": "ok", "mem": "ok"})
    subjects = run(())
    assert "home-warden infrastructure: a problem reading the served config is resolved" in subjects


def test_a_bad_list_for_one_host_holds_only_that_hosts_state(tmp_path: Path) -> None:
    home, checks, clock, run, report = _alert_rig(tmp_path)
    report({"disk": "ok", "mem": "ok"})
    run(("a problem reading the served config",))
    checks.write_text("checks: [", encoding="utf-8")
    os.utime(checks, (1, 1))
    clock["now"] += 60
    report({"disk": "ok", "mem": "ok"})
    # The served-config problem is resolved and mailed even while alpha's list is unreadable.
    assert "home-warden infrastructure: a problem reading the served config is resolved" in run(())


def test_a_never_reported_host_keeps_its_alert_while_its_list_is_unreadable(tmp_path: Path) -> None:
    home, checks, clock, run, report = _alert_rig(tmp_path)
    clock["now"] = 10_000_000.0 + 2 * 3600
    assert run() == ["home-warden infrastructure: wardenette alpha reporting is failing"]
    checks.write_text("checks: [", encoding="utf-8")
    os.utime(checks, (1, 1))
    clock["now"] += 60
    assert not any("recovered" in s or "reporting is failing" in s for s in run())
    checks.write_text("checks:\n  - id: disk\n", encoding="utf-8")
    os.utime(checks, (1, 1))
    clock["now"] += 60
    assert "home-warden infrastructure: wardenette alpha reporting is failing" not in run()
