"""Tests for app.catalog_heal_cli."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from app.catalog_heal import HealStepResult
from app.catalog_heal_cli import main


def _write_credentials(tmp_path: Path) -> Path:
    path = tmp_path / "cloudflare.ini"
    path.write_text("dns_cloudflare_api_token = supersecret\n")
    return path


def _write_catalog(tmp_path: Path) -> Path:
    path = tmp_path / "services.json"
    path.write_text(json.dumps({"services": [{"name": "svc", "kind": "static", "server_name": "app.example.com"}]}))
    return path


def test_catalog_heal_unit_passes_only_apply_cert() -> None:
    unit = Path(__file__).resolve().parents[2] / "etc" / "systemd" / "home-warden-catalog-heal.service"
    exec_starts = [line.strip() for line in unit.read_text().splitlines() if line.startswith("ExecStart=")]
    assert exec_starts == ["ExecStart=@@REPO_DIR@@/scripts/catalog-heal --apply-cert"]


def test_cli_help_exits_cleanly() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "app.catalog_heal_cli", "--help"], capture_output=True, text=True, timeout=10
    )
    assert proc.returncode == 0
    assert "--apply-cert" in proc.stdout
    assert "--apply-dns" in proc.stdout
    assert "--apply-runtime" in proc.stdout


def test_cli_non_positive_timeout_exits_2(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["catalog-heal", "--timeout", "0"])
    assert main() == 2
    assert "--timeout" in capsys.readouterr().err


def test_cli_out_of_range_local_dns_port_exits_2(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["catalog-heal", "--local-dns-port", "0"])
    assert main() == 2
    assert "--local-dns-port" in capsys.readouterr().err


def test_cli_negative_alert_days_exits_2(monkeypatch, capsys) -> None:
    # Without this guard, a negative --alert-days (or ALERT_DAYS=-1 in the
    # environment) reaches run_all's own `if alert_days < 0: raise
    # ValueError(...)` unguarded -- an uncaught traceback and exit 1, not
    # the documented exit 2 usage-error contract every other flag here has.
    monkeypatch.setattr(sys, "argv", ["catalog-heal", "--alert-days", "-1"])
    assert main() == 2
    assert "--alert-days" in capsys.readouterr().err


def test_cli_host_guard_refused(monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["catalog-heal"])
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: False)
    assert main() == 2


def test_cli_missing_catalog_file_exits_2(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(sys, "argv", ["catalog-heal", "--services-json", str(tmp_path / "missing.json")])
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    assert main() == 2


def test_cli_exits_0_when_nothing_needs_attention(monkeypatch, tmp_path: Path, capsys) -> None:
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-heal", "--services-json", str(catalog_path), "--cloudflare-credentials", str(creds)],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    monkeypatch.setattr(
        "app.catalog_heal_cli.heal_catalog",
        lambda *a, **kw: [HealStepResult("svc", "cert", "ok", "valid"), HealStepResult("svc", "dns", "skip", "n/a")],
    )
    exit_code = main()
    out = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert [r["action"] for r in out] == ["ok", "skip"]


def test_cli_exits_1_when_something_needs_attention(monkeypatch, tmp_path: Path, capsys) -> None:
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-heal", "--services-json", str(catalog_path), "--cloudflare-credentials", str(creds)],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    monkeypatch.setattr(
        "app.catalog_heal_cli.heal_catalog",
        lambda *a, **kw: [HealStepResult("svc", "local_dns", "alert-only", "no record")],
    )
    exit_code = main()
    out = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert out[0]["action"] == "alert-only"


def test_cli_exits_1_on_cooldown_result(monkeypatch, tmp_path: Path, capsys) -> None:
    # _NEEDS_ATTENTION has three members ("alert-only", "cooldown",
    # "failed") -- exercise the other two explicitly so dropping one from
    # that set can't keep the whole suite green.
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-heal", "--services-json", str(catalog_path), "--cloudflare-credentials", str(creds)],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    monkeypatch.setattr(
        "app.catalog_heal_cli.heal_catalog",
        lambda *a, **kw: [HealStepResult("svc", "cert", "cooldown", "cooling down")],
    )
    exit_code = main()
    out = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert out[0]["action"] == "cooldown"


def test_cli_exits_1_on_failed_result(monkeypatch, tmp_path: Path, capsys) -> None:
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-heal", "--services-json", str(catalog_path), "--cloudflare-credentials", str(creds)],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    monkeypatch.setattr(
        "app.catalog_heal_cli.heal_catalog",
        lambda *a, **kw: [HealStepResult("svc", "dns", "failed", "zone not found")],
    )
    exit_code = main()
    out = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert out[0]["action"] == "failed"


def test_cli_wires_apply_flags_and_target_into_heal_catalog(monkeypatch, tmp_path: Path) -> None:
    # A swapped wire-up (e.g. either flag always False) would silently make
    # --apply-cert/--apply-dns a no-op with every other CLI test still
    # passing, since they discard the kwargs heal_catalog was actually
    # called with -- capture them here instead of just returning a fixed
    # result.
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "catalog-heal",
            "--services-json",
            str(catalog_path),
            "--cloudflare-credentials",
            str(creds),
            "--target",
            "203.0.113.10",
            "--apply-cert",
            "--apply-dns",
            "--proxied",
        ],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    conf = tmp_path / "nginx.conf"
    monkeypatch.setattr("app.catalog_heal_cli.served_nginx_conf", lambda: conf)
    captured: dict = {}

    def _capture(catalog, **kw):
        captured["kwargs"] = kw
        return [HealStepResult("svc", "cert", "ok", "valid")]

    monkeypatch.setattr("app.catalog_heal_cli.heal_catalog", _capture)
    main()
    assert captured["kwargs"]["apply_cert"] is True
    assert captured["kwargs"]["apply_dns"] is True
    assert captured["kwargs"]["apply_runtime"] is False
    assert captured["kwargs"]["proxied"] is True
    assert captured["kwargs"]["dns_target"] == "203.0.113.10"
    assert captured["kwargs"]["nginx_conf"] == conf
    assert captured["kwargs"]["coverage_error"] is None


def test_cli_missing_nginx_conf_is_a_coverage_error_not_a_crash(monkeypatch, tmp_path: Path, capsys) -> None:
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-heal", "--services-json", str(catalog_path), "--cloudflare-credentials", str(creds), "--apply-cert"],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)

    def _missing() -> None:
        raise FileNotFoundError("HOME_NGINX_CONF does not exist: /missing.conf")

    monkeypatch.setattr("app.catalog_heal_cli.served_nginx_conf", _missing)
    captured: dict = {}

    def _capture(catalog, **kw):
        captured["kwargs"] = kw
        return [HealStepResult("nginx", "coverage", "alert-only", kw["coverage_error"])]

    monkeypatch.setattr("app.catalog_heal_cli.heal_catalog", _capture)
    assert main() == 1
    assert "Traceback" not in capsys.readouterr().err
    assert captured["kwargs"]["nginx_conf"] is None
    assert captured["kwargs"]["coverage_error"] == "HOME_NGINX_CONF does not exist: /missing.conf"


def test_cli_unreadable_nginx_conf_is_a_coverage_error_not_a_crash(monkeypatch, tmp_path: Path, capsys) -> None:
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-heal", "--services-json", str(catalog_path), "--cloudflare-credentials", str(creds), "--apply-cert"],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)

    def _unreadable() -> None:
        raise ValueError("cannot read /blocked/nginx.conf: [Errno 13] Permission denied")

    monkeypatch.setattr("app.catalog_heal_cli.served_nginx_conf", _unreadable)
    captured: dict = {}

    def _capture(catalog, **kw):
        captured["kwargs"] = kw
        return [HealStepResult("nginx", "coverage", "alert-only", kw["coverage_error"])]

    monkeypatch.setattr("app.catalog_heal_cli.heal_catalog", _capture)
    assert main() == 1
    assert "Traceback" not in capsys.readouterr().err
    assert captured["kwargs"]["nginx_conf"] is None
    assert captured["kwargs"]["coverage_error"] == "cannot read /blocked/nginx.conf: [Errno 13] Permission denied"


def test_cli_apply_cert_without_apply_dns_wires_independently(monkeypatch, tmp_path: Path) -> None:
    # The systemd timer only ever passes --apply-cert -- pin that
    # --apply-dns stays False when omitted, independently of --apply-cert.
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "catalog-heal",
            "--services-json",
            str(catalog_path),
            "--cloudflare-credentials",
            str(creds),
            "--apply-cert",
        ],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    captured: dict = {}

    def _capture(catalog, **kw):
        captured["kwargs"] = kw
        return [HealStepResult("svc", "cert", "ok", "valid")]

    monkeypatch.setattr("app.catalog_heal_cli.heal_catalog", _capture)
    main()
    assert captured["kwargs"]["apply_cert"] is True
    assert captured["kwargs"]["apply_dns"] is False
    assert captured["kwargs"]["apply_runtime"] is False


def test_cli_apply_runtime_alone_does_not_apply_cert_or_dns(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "catalog-heal",
            "--services-json",
            str(catalog_path),
            "--cloudflare-credentials",
            str(creds),
            "--apply-runtime",
        ],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    captured: dict = {}

    def _capture(catalog: object, **kw: object) -> list[HealStepResult]:
        captured["kwargs"] = kw
        return [HealStepResult("svc", "runtime", "would-heal", "example.service is inactive")]

    monkeypatch.setattr("app.catalog_heal_cli.heal_catalog", _capture)
    main()
    assert captured["kwargs"]["apply_cert"] is False
    assert captured["kwargs"]["apply_dns"] is False
    assert captured["kwargs"]["apply_runtime"] is True


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__]))


def test_cli_heals_the_catalog_including_the_web_ui_service(monkeypatch, tmp_path: Path) -> None:
    config_dir = tmp_path / "xdg" / "home-warden"
    config_dir.mkdir(parents=True)
    (config_dir / "config.toml").write_text('fqdn = "warden.example.com"\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    catalog_path = _write_catalog(tmp_path)
    creds = _write_credentials(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-heal", "--services-json", str(catalog_path), "--cloudflare-credentials", str(creds)],
    )
    monkeypatch.setattr("app.catalog_heal_cli.enforce_host_guard", lambda caller: True)
    seen: list[dict] = []

    def _fake_heal(catalog: dict, **kwargs: object) -> list[HealStepResult]:
        seen.append(catalog)
        return []

    monkeypatch.setattr("app.catalog_heal_cli.heal_catalog", _fake_heal)

    assert main() == 0
    assert "home-warden" in [s["name"] for s in seen[0]["services"]]
