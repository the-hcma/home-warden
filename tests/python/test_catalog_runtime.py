"""The runtime dimension reports a declared unit and does not restart it (#342)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from app.catalog_checks import CheckResult, run_all
from app.catalog_runtime import check_runtime


def test_activating_unit_fails() -> None:
    result, run = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("activating"),
    )

    assert result == CheckResult("svc", "runtime", "fail", "example.service is activating")
    assert "start" not in run.call_args.args[0]
    assert "restart" not in run.call_args.args[0]


def test_active_system_unit_passes_without_the_user_flag() -> None:
    result, run = _run({"host": "box.example", "scope": "system", "unit": "example.service"})

    assert result == CheckResult("svc", "runtime", "ok", "example.service is active")
    command = run.call_args.args[0]
    assert command[0] == "systemctl"
    assert "--user" not in command
    assert "--value" not in command
    assert "show" in command
    assert "--no-ask-password" in command
    assert "--property=ActiveState" in command
    assert "--property=LoadState" in command
    assert command[-1] == "example.service"
    assert run.call_args.kwargs["timeout"] == 5


def test_another_host_is_skipped_without_systemctl() -> None:
    result, run = _run({"host": "backend.example.internal", "scope": "system", "unit": "example.service"})

    assert result == CheckResult("svc", "runtime", "skip", "units run on backend.example.internal, not this machine")
    run.assert_not_called()


def test_deactivating_unit_fails() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("deactivating"),
    )

    assert result.status == "fail"
    assert result.detail == "example.service is deactivating"


def test_escaped_instance_name_is_checked() -> None:
    result, run = _run({"host": "box.example", "scope": "system", "unit": "app@foo\\x2dbar.service"})

    assert result.status == "ok"
    assert run.call_args.args[0][-1] == "app@foo\\x2dbar.service"


def test_escaped_space_in_an_instance_name_is_checked() -> None:
    result, run = _run({"host": "box.example", "scope": "system", "unit": "worker@some\\x20instance.service"})

    assert result.status == "ok"
    assert run.call_args.args[0][-1] == "worker@some\\x20instance.service"


def test_failed_unit_fails() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("failed"),
    )

    assert result.detail == "example.service is failed"


def test_first_label_matches_this_machine() -> None:
    result, run = _run({"host": "box", "scope": "system", "unit": "example.service"}, hostname="box.example")

    assert result.status == "ok"
    run.assert_called_once()


def test_hostname_comparison_does_not_resolve_dns(tmp_path: Path) -> None:
    catalog = {
        "services": [
            {
                "kind": "static",
                "managed_by": {"host": "box", "scope": "system", "unit": "example.service"},
                "name": "svc",
                "server_name": "app.example.com",
            }
        ]
    }
    with (
        patch("socket.getfqdn", side_effect=AssertionError("dns")),
        patch("socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", return_value=_show("active")),
    ):
        results = run_all(
            catalog,
            certs_live_dir=tmp_path,
            alert_days=10,
            cf_headers=None,
            local_dns_port=853,
            timeout=1,
            max_retries=0,
            skip_cert=True,
            skip_client_cert=True,
            skip_dns=True,
            skip_local_dns=True,
            skip_upstream=True,
        )

    assert results == [CheckResult("svc", "runtime", "ok", "example.service is active")]


def test_hostname_match_ignores_case() -> None:
    result, run = _run({"host": "Box.Example", "scope": "system", "unit": "example.service"}, hostname="box.example")

    assert result.status == "ok"
    run.assert_called_once()


def test_inactive_unit_fails() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("inactive"),
    )

    assert result == CheckResult("svc", "runtime", "fail", "example.service is inactive")


def test_invalid_scope_fails_the_entry_without_probing() -> None:
    result, run = _run({"host": "box.example", "scope": "local", "unit": "example.service"})

    assert result.status == "fail"
    assert result.detail == "managed_by.scope must be user or system"
    run.assert_not_called()


def test_leading_underscore_unit_name_is_checked() -> None:
    result, run = _run({"host": "box.example", "scope": "system", "unit": "_worker.service"})

    assert result == CheckResult("svc", "runtime", "ok", "_worker.service is active")
    run.assert_called_once()


def test_load_state_before_active_state_still_names_the_active_state() -> None:
    ok, _ok_run = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("active", load_first=True),
    )
    failed, _failed_run = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("inactive", load_first=True),
    )

    assert ok == CheckResult("svc", "runtime", "ok", "example.service is active")
    assert failed.detail == "example.service is inactive"


def test_malformed_managed_by_fails_the_entry() -> None:
    result, run = _run(["example.service"])

    assert result.status == "fail"
    assert "must be an object" in result.detail
    run.assert_not_called()


def test_masked_unit_fails() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("active", "masked"),
    )

    assert result.detail == "example.service is active (masked)"


def test_missing_host_fails_without_probing() -> None:
    result, run = _run({"scope": "system", "unit": "example.service"})

    assert result == CheckResult("svc", "runtime", "fail", "declaration does not name a host")
    run.assert_not_called()


def test_missing_scope_fails_without_probing() -> None:
    result, run = _run({"host": "box.example", "unit": "example.service"})

    assert result == CheckResult("svc", "runtime", "fail", "example.service has no scope")
    run.assert_not_called()


def test_missing_scope_on_another_host_fails_without_probing() -> None:
    result, run = _run({"host": "other.example", "unit": "a.service"})

    assert result == CheckResult("svc", "runtime", "fail", "a.service has no scope")
    run.assert_not_called()


def test_missing_unit_is_not_installed() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("inactive", "not-found"),
    )

    assert result.detail == "example.service is not installed"


def test_no_unit_is_a_skip() -> None:
    result, run = _run(None)

    assert result == CheckResult("svc", "runtime", "skip", "no unit declared")
    run.assert_not_called()


def test_note_without_a_unit_is_a_skip() -> None:
    result, run = _run({"host": "backend.example.internal", "note": "distro package"})

    assert result.status == "skip"
    assert result.detail == "no unit declared"
    run.assert_not_called()


def test_one_missing_scope_does_not_probe_the_others() -> None:
    with patch("app.catalog_runtime.subprocess.run") as run:
        result = check_runtime(
            "svc",
            {
                "managed_by": {
                    "host": "box.example",
                    "units": [
                        {"scope": "system", "unit": "example.service"},
                        {"unit": "example-db.service"},
                    ],
                }
            },
            hostname="box.example",
            timeout=5,
        )

    assert result.status == "fail"
    assert result.detail == "example-db.service has no scope"
    run.assert_not_called()


def test_reloading_unit_passes() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("reloading"),
    )

    assert result == CheckResult("svc", "runtime", "ok", "example.service is reloading")


def test_repo_only_is_a_skip() -> None:
    result, run = _run({"repo": "the-hcma/example"})

    assert result.status == "skip"
    run.assert_not_called()


def test_root_mount_unit_name_is_checked() -> None:
    result, run = _run({"host": "box.example", "scope": "system", "unit": "-.mount"})

    assert result == CheckResult("svc", "runtime", "ok", "-.mount is active")
    assert run.call_args.args[0][-2] == "--"
    assert run.call_args.args[0][-1] == "-.mount"


def test_run_all_checks_a_stream_unit(tmp_path: Path) -> None:
    catalog = {
        "streams": [
            {
                "listen_port": 8883,
                "managed_by": {"host": "box", "scope": "user", "unit": "mqtt.service"},
                "name": "mqtt",
                "upstream": {"host": "backend.example.internal", "port": 1883},
            }
        ]
    }
    with (
        patch("socket.gethostname", return_value="box.example"),
        patch("app.catalog_runtime.subprocess.run", return_value=_show("active")) as run,
    ):
        results = run_all(
            catalog,
            certs_live_dir=tmp_path,
            alert_days=10,
            cf_headers=None,
            local_dns_port=853,
            timeout=1,
            max_retries=0,
            skip_local_dns=True,
            skip_upstream=True,
        )

    assert results == [CheckResult("stream:mqtt", "runtime", "ok", "mqtt.service is active")]
    assert "--user" in run.call_args.args[0]


def test_several_units_fail_when_one_is_down() -> None:
    with patch(
        "app.catalog_runtime.subprocess.run",
        side_effect=[_show("active"), _show("inactive")],
    ):
        result = check_runtime(
            "svc",
            {
                "managed_by": {
                    "host": "box.example",
                    "units": [
                        {"scope": "system", "unit": "example.service"},
                        {"scope": "system", "unit": "example-db.service"},
                    ],
                }
            },
            hostname="box.example",
            timeout=5,
        )

    assert result.status == "fail"
    assert result.detail == "example-db.service is inactive"


def test_several_units_pass_when_each_is_active() -> None:
    with patch("app.catalog_runtime.subprocess.run", return_value=_show("active")) as run:
        result = check_runtime(
            "svc",
            {
                "managed_by": {
                    "host": "box.example",
                    "unit": "example.service",
                    "scope": "system",
                    "units": [{"scope": "user", "unit": "example-db.service"}],
                }
            },
            hostname="box.example",
            timeout=5,
        )

    assert result.status == "ok"
    assert "example.service is active" in result.detail
    assert "example-db.service is active" in result.detail
    assert run.call_count == 2


def test_system_bus_unreachable_is_reported() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("", "", returncode=1, stderr="Failed to connect to bus: No such file or directory\n"),
    )

    assert result.detail == "example.service: system bus is not reachable"


def test_systemctl_error_is_reported() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "system", "unit": "example.service"},
        show=_show("", "", returncode=1, stderr="Access denied\n"),
    )

    assert result.status == "fail"
    assert "Access denied" in result.detail


def test_systemctl_timeout_fails() -> None:
    with patch(
        "app.catalog_runtime.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="systemctl", timeout=5),
    ):
        result = check_runtime(
            "svc",
            {"managed_by": {"host": "box.example", "scope": "system", "unit": "example.service"}},
            hostname="box.example",
            timeout=5,
        )

    assert result.status == "fail"
    assert "timed out" in result.detail


def test_unit_listed_twice_is_checked_once() -> None:
    with patch("app.catalog_runtime.subprocess.run", return_value=_show("active")) as run:
        check_runtime(
            "svc",
            {
                "managed_by": {
                    "host": "box.example",
                    "scope": "system",
                    "unit": "example.service",
                    "units": [{"scope": "system", "unit": "example.service"}],
                }
            },
            hostname="box.example",
            timeout=5,
        )

    run.assert_called_once()


def test_unit_name_with_a_slash_is_not_probed() -> None:
    result, run = _run({"host": "box.example", "scope": "system", "unit": "a/b.service"})

    assert result.status == "fail"
    assert "systemd unit name" in result.detail
    run.assert_not_called()


def test_units_member_without_a_unit_fails_without_probing() -> None:
    with patch("app.catalog_runtime.subprocess.run") as run:
        result = check_runtime(
            "svc",
            {
                "managed_by": {
                    "host": "box.example",
                    "units": [
                        {"scope": "system", "unit": "example.service"},
                        {"name": "db.service", "scope": "system"},
                    ],
                }
            },
            hostname="box.example",
            timeout=5,
        )

    assert result.status == "fail"
    assert result.detail == "managed_by.units[1].unit must be a non-empty string"
    run.assert_not_called()


def test_user_manager_unreachable_is_not_reported_inactive() -> None:
    result, _run_call = _run(
        {"host": "box.example", "scope": "user", "unit": "example.service"},
        show=_show("", "", returncode=1, stderr="Failed to connect to bus: No such file or directory\n"),
    )

    assert result.status == "fail"
    assert result.detail == "example.service: user manager is not reachable"
    assert "inactive" not in result.detail


def test_user_scope_sets_the_runtime_directory() -> None:
    _result, run = _run({"host": "box.example", "scope": "user", "unit": "example.service"})

    assert "--user" in run.call_args.args[0]
    assert run.call_args.kwargs["env"]["XDG_RUNTIME_DIR"] == f"/run/user/{os.getuid()}"


def test_web_ui_vhost_is_skipped_even_with_a_unit() -> None:
    with patch("app.catalog_runtime.subprocess.run") as run:
        result = check_runtime(
            "home-warden",
            {"managed_by": {"host": "box.example", "scope": "system", "unit": "home-warden.service"}},
            hostname="box.example",
            timeout=5,
        )

    assert result == CheckResult("home-warden", "runtime", "skip", "web UI vhost has no unit of its own")
    run.assert_not_called()


def _run(
    managed_by: object,
    *,
    hostname: str = "box.example",
    show: subprocess.CompletedProcess[str] | None = None,
) -> tuple[CheckResult, MagicMock]:
    entry: dict[str, object] = {"name": "svc"}
    if managed_by is not None:
        entry["managed_by"] = managed_by
    completed = show if show is not None else _show("active")
    with patch("app.catalog_runtime.subprocess.run", return_value=completed) as run:
        result = check_runtime("svc", entry, hostname=hostname, timeout=5)
    return result, run


def _show(
    active: str,
    load: str = "loaded",
    *,
    returncode: int = 0,
    stderr: str = "",
    load_first: bool = False,
) -> subprocess.CompletedProcess[str]:
    active_line = f"ActiveState={active}"
    load_line = f"LoadState={load}"
    stdout = f"{load_line}\n{active_line}\n" if load_first else f"{active_line}\n{load_line}\n"
    return subprocess.CompletedProcess(
        args=["systemctl"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )
