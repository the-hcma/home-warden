"""Offline checks for the unattended deploy slice (home-warden#395).

The sudoers fragment and the installed helper must name the same no-argument command.
The stage validators refuse destinations and names the helper must not install.
"""

from __future__ import annotations

import os
import pwd
import shlex
import shutil
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEPLOY_ENTRY = ROOT / "scripts" / "deploy"
DEPLOY_HELPER = "/usr/local/libexec/home-warden/setup-service-apply"
HELPER_SOURCE = ROOT / "scripts" / "setup-service-apply"
SETUP_SERVICE = ROOT / "scripts" / "setup-service"
STAGE_LIB = ROOT / "scripts" / "lib" / "deploy-stage"
SUDOERS_TEMPLATE = ROOT / "etc" / "sudoers" / "home-warden-deploy"


def bash(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", f'set -euo pipefail\nsource "{STAGE_LIB}"\n{script}'],
        capture_output=True,
        text=True,
        env={**os.environ},
    )


def rendered_sudoers() -> str:
    text = SUDOERS_TEMPLATE.read_text()
    return text.replace("@@OWNER@@", "example-operator").replace("@@DEPLOY_HELPER@@", DEPLOY_HELPER)


def test_deploy_entry_runs_setup_service() -> None:
    text = DEPLOY_ENTRY.read_text()
    assert '"${script_dir}/setup-service" "$@"' in text
    assert DEPLOY_ENTRY.stat().st_mode & stat.S_IXUSR


def _run_deploy_with_setup_stub(tmp_path: Path, setup_exit: int) -> subprocess.CompletedProcess[str]:
    deploy = tmp_path / "deploy"
    deploy.write_text(DEPLOY_ENTRY.read_text())
    deploy.chmod(0o755)
    stub = tmp_path / "setup-service"
    stub.write_text(f"#!/usr/bin/env bash\nexit {setup_exit}\n")
    stub.chmod(0o755)
    return subprocess.run(
        ["bash", str(deploy)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_deploy_maps_setup_service_success_to_on_deploy_changed(tmp_path: Path) -> None:
    result = _run_deploy_with_setup_stub(tmp_path, 0)
    assert result.returncode == 0


def test_deploy_maps_setup_service_posix_failure_to_on_deploy_error(tmp_path: Path) -> None:
    result = _run_deploy_with_setup_stub(tmp_path, 1)
    assert result.returncode == 2


def test_deploy_keeps_setup_service_error_status_above_one(tmp_path: Path) -> None:
    result = _run_deploy_with_setup_stub(tmp_path, 2)
    assert result.returncode == 2


def _helper_command(*args: str) -> list[str]:
    command = ["bash", str(HELPER_SOURCE), *args]
    if os.geteuid() != 0:
        return command
    setpriv = ["setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups", "--"]
    return [*setpriv, *command]


def test_helper_refuses_arguments_and_non_root() -> None:
    refused_args = subprocess.run(
        _helper_command("apply"),
        capture_output=True,
        text=True,
    )
    assert refused_args.returncode == 2
    assert "Usage: setup-service-apply" in refused_args.stderr
    refused_user = subprocess.run(
        _helper_command(),
        capture_output=True,
        text=True,
    )
    assert refused_user.returncode == 2
    assert "run via sudo/root" in refused_user.stderr


def test_plan_get_reads_a_value_without_evaluating_the_file(tmp_path: Path) -> None:
    plan = tmp_path / "plan"
    plan.write_text("owner=example-operator\nscratch_dir=/home/example-operator/scratch/home-warden\n")
    result = bash(f'hw_deploy_plan_get "{plan}" owner')
    assert result.returncode == 0
    assert result.stdout.strip() == "example-operator"
    missing = bash(f'hw_deploy_plan_get "{plan}" missing')
    assert missing.returncode != 0
    link = tmp_path / "plan-link"
    link.symlink_to(plan)
    linked = bash(f'hw_deploy_plan_get "{link}" owner')
    assert linked.returncode != 0


def test_plan_get_reads_the_named_file_when_plan_is_readonly(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot-plan"
    other = tmp_path / "other-plan"
    snapshot.write_text("owner=snapshot-owner\n")
    other.write_text("owner=other-owner\n")
    result = bash(f'readonly plan="{snapshot}"\nhw_deploy_plan_get "{other}" owner')
    assert result.returncode == 0
    assert result.stdout.strip() == "other-owner"
    helper = HELPER_SOURCE.read_text()
    assert "readonly plan\n" in helper
    assert "local -r plan=" not in STAGE_LIB.read_text()
    assert "local -r plan\n" not in STAGE_LIB.read_text()
    assert "local -r owner_home" not in STAGE_LIB.read_text()


def test_setup_service_fails_fast_without_the_sudoers_rule() -> None:
    text = SETUP_SERVICE.read_text()
    assert "--install-sudoers" in text
    assert "fail_missing_unattended_deploy" in text
    assert 'sudo -n "${deploy_helper_dest}"' in text
    assert "require_sudo" in text
    assert "require_marker_value scratch_dir" in text
    assert "require_marker_value conf_dir" in text
    assert "require_marker_value client_pki_key_secret" in text
    assert "require_marker_value repo_dir" in text
    assert "require_marker_value service_user" in text
    assert "require_marker_value service_group" in text
    assert '[[ ! -f "${deploy_sudoers_dest}" ]]' not in text
    assert "/nonexistent" in text
    assert "nologin" in text
    assert "printf 'remove\\t-\\t%s\\t-\\n'" in text
    # A normal deploy must not fall back to an interactive sudo prompt.
    main = text[text.index("main() {") :]
    unattended = main[main.index("require_unattended_deploy") :]
    assert "require_sudo" not in unattended.split("prepare_scratch", 1)[0]
    assert "run sudo" not in unattended


def test_stage_list_parser_accepts_install_and_remove_records() -> None:
    install_line = "install\\t644\\t/etc/systemd/system/home-warden-nginx.service\\thome-warden-nginx.service"
    install = bash(f"hw_deploy_parse_list_line $'{install_line}'")
    assert install.returncode == 0
    expected_install = "install\t644\t/etc/systemd/system/home-warden-nginx.service\thome-warden-nginx.service"
    assert install.stdout.strip() == expected_install
    remove = bash("hw_deploy_parse_list_line $'remove\\t-\\t/etc/logrotate.d/home-warden\\t-'")
    assert remove.returncode == 0
    assert remove.stdout.strip() == "remove\t-\t/etc/logrotate.d/home-warden\t-"
    old_remove = bash("hw_deploy_parse_list_line $'remove\\t/etc/logrotate.d/home-warden'")
    assert old_remove.returncode != 0
    foreign = bash("hw_deploy_parse_list_line $'install\\t644\\t/etc/systemd/system/nginx.service\\tnginx.service'")
    assert foreign.returncode != 0


def test_stage_validators_accept_only_home_warden_destinations() -> None:
    allowed = bash("hw_deploy_dest_allowed /etc/systemd/system/home-warden-nginx.service")
    assert allowed.returncode == 0
    web = bash("hw_deploy_dest_allowed /etc/systemd/system/home-warden.service")
    assert web.returncode == 0
    dropin = bash("hw_deploy_dest_allowed /etc/systemd/system/home-warden-nginx.socket.d/home-warden-ipv6.conf")
    assert dropin.returncode == 0
    refused = bash("hw_deploy_dest_allowed /etc/systemd/system/nginx.service")
    assert refused.returncode != 0
    traversal = bash("hw_deploy_dest_allowed /etc/systemd/system/home-warden-nginx.service/../sshd.service")
    assert traversal.returncode != 0
    assert bash("hw_deploy_stage_name_ok home-warden-nginx.service").returncode == 0
    assert bash("hw_deploy_stage_name_ok ../escape").returncode != 0
    assert bash("hw_deploy_account_ok home-warden-nginx").returncode == 0
    assert bash("hw_deploy_account_ok 'root;id'").returncode != 0
    assert bash("hw_deploy_flag_ok 1").returncode == 0
    assert bash("hw_deploy_flag_ok yes").returncode != 0


def test_absolute_paths_reject_dot_segments_and_symlinks(tmp_path: Path) -> None:
    assert bash("hw_deploy_abs_path_ok /home/example-operator/scratch/home-warden").returncode == 0
    assert bash("hw_deploy_abs_path_ok /home/example-operator/../etc/passwd").returncode != 0
    assert bash("hw_deploy_abs_path_ok /home/example-operator/./scratch").returncode != 0
    assert bash("hw_deploy_abs_path_ok /home/example-operator//scratch").returncode != 0
    assert bash("hw_deploy_abs_path_ok /home/example-operator/scratch/").returncode != 0
    # macOS /var is a symlink to /private/var; walk the resolved path.
    base = Path(os.path.realpath(tmp_path))
    real = base / "real"
    real.mkdir()
    link = base / "link"
    link.symlink_to(real)
    assert bash(f'hw_deploy_path_symlink_free "{real}"').returncode == 0
    assert bash(f'hw_deploy_path_symlink_free "{link}"').returncode != 0
    nested = real / "nested"
    nested.symlink_to(real)
    assert bash(f'hw_deploy_tree_symlink_free "{real}"').returncode != 0


def test_cert_tree_allows_certbot_live_links_and_refuses_an_escape(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    certs = base / "certs"
    archive = certs / "archive" / "example"
    live = certs / "live" / "example"
    archive.mkdir(parents=True)
    live.mkdir(parents=True)
    target = archive / "fullchain1.pem"
    target.write_text("cert\n")
    (live / "fullchain.pem").symlink_to(Path("../../archive/example/fullchain1.pem"))
    assert bash(f'hw_deploy_cert_tree_ok "{certs}"').returncode == 0
    outside = base / "outside.pem"
    outside.write_text("secret\n")
    (live / "escape.pem").symlink_to(outside)
    assert bash(f'hw_deploy_cert_tree_ok "{certs}"').returncode != 0
    (live / "escape.pem").unlink()
    (live / "dangling.pem").symlink_to(archive / "missing.pem")
    assert bash(f'hw_deploy_cert_tree_ok "{certs}"').returncode != 0


def test_copy_regular_refuses_a_symlink_and_does_not_copy_its_target(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    target = base / "secret"
    target.write_text("keep\n")
    link = base / "staged"
    link.symlink_to(target)
    copied = base / "copied"
    result = bash(f'hw_deploy_copy_regular "{link}" "{copied}"')
    assert result.returncode != 0
    assert not copied.exists()
    regular = base / "unit"
    regular.write_text("User=example-operator\n")
    assert bash(f'hw_deploy_copy_regular "{regular}" "{copied}"').returncode == 0
    assert copied.read_text() == "User=example-operator\n"
    outside = base / "outside"
    outside.mkdir()
    (outside / "shadow").write_text("secret\n")
    parent = base / "files"
    parent.symlink_to(outside)
    swapped = base / "swapped"
    refused_parent = bash(f'hw_deploy_copy_regular "{parent}/shadow" "{swapped}"')
    assert refused_parent.returncode != 0
    assert not swapped.exists()


def test_nginx_pid_repair_refuses_a_symlink_pid_file(tmp_path: Path) -> None:
    scratch = tmp_path / "scratch"
    logs = scratch / "logs"
    logs.mkdir(parents=True)
    target = tmp_path / "outside"
    target.write_text("keep\n")
    (logs / "nginx.pid").symlink_to(target)
    nginx_pid = ROOT / "scripts" / "lib" / "nginx-pid"
    result = subprocess.run(
        [
            "bash",
            "-c",
            f'set -euo pipefail\nsource "{nginx_pid}"\nhw_fix_nginx_pid_ownership "{scratch}" example-operator',
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "refusing symlink" in result.stderr
    assert target.read_text() == "keep\n"


def test_ip_literal_accepts_ipv6_with_a_dotted_ipv4_tail() -> None:
    assert bash("hw_deploy_ip_literal_ok '::ffff:127.0.0.1'").returncode == 0
    assert bash("hw_deploy_ip_literal_ok '127.0.0.1'").returncode == 0
    assert bash("hw_deploy_ip_literal_ok '::1'").returncode == 0
    assert bash("hw_deploy_ip_literal_ok 'not-an-address'").returncode != 0


def test_nginx_statement_parser_splits_directives_that_share_a_line(tmp_path: Path) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text('worker_processes 1; load_module /home/example-operator/module.so;\ninclude "/tmp/other.conf";\n')
    result = bash(f'hw_deploy_nginx_each_statement "{conf}"')
    assert result.returncode == 0
    assert result.stdout.splitlines() == [
        "worker_processes 1",
        "load_module /home/example-operator/module.so",
        'include "/tmp/other.conf"',
    ]
    split = tmp_path / "split.conf"
    split.write_text('pid "/tmp/scratch/x\n/../../etc/cron.d/evil.pid";\n')
    refused = bash(f'hw_deploy_nginx_each_statement "{split}"')
    assert refused.returncode != 0
    assert refused.stdout == ""
    tokens = tmp_path / "tokens.conf"
    tokens.write_text(
        "error_log logs/e.log#notcomment; pid logs/nginx.pid;\n"
        "worker_processes 1;# comment\n"
        'include rel"x".conf;\n'
        "include 'quoted.conf';\n"
        "error_log logs/e.log\\#x; pid logs/other.pid;\n"
    )
    parsed = bash(f'hw_deploy_nginx_each_statement "{tokens}"')
    assert parsed.returncode == 0
    assert parsed.stdout.splitlines() == [
        "error_log logs/e.log#notcomment",
        "pid logs/nginx.pid",
        "worker_processes 1",
        'include rel"x".conf',
        "include 'quoted.conf'",
        "error_log logs/e.log\\#x",
        "pid logs/other.pid",
    ]
    braced = tmp_path / "braced.conf"
    braced.write_text('env X=${"; load_module /tmp/evil.so;\n')
    braced_parsed = bash(f'hw_deploy_nginx_each_statement "{braced}"')
    assert braced_parsed.returncode == 0
    assert braced_parsed.stdout.splitlines() == [
        'env X=${"',
        "load_module /tmp/evil.so",
    ]


def test_helper_pins_reload_commands_and_generated_dropins() -> None:
    helper = HELPER_SOURCE.read_text()
    assert "/usr/local/libexec/home-warden/nginx-test-and-reload" in helper
    assert "/usr/local/libexec/home-warden/pdns-test-and-reload" in helper
    assert "plan_repo_dir}/scripts/nginx-test-and-reload" not in helper
    assert "plan_repo_dir}/scripts/pdns-test-and-reload" not in helper
    assert "hw_deploy_dropin_ok" in helper
    assert "hw_deploy_exec_path" in helper
    assert "hw_deploy_nginx_each_statement" in helper
    assert "hw_deploy_nginx_write_path_ok" in helper
    assert "hw_deploy_only_exec_start" in helper
    assert "hw_deploy_unit_privilege_ok" in helper
    assert "must stay under" in helper


def _write(path: Path, text: str) -> Path:
    path.write_text(text)
    return path


def test_dropin_validator_accepts_generated_formats_and_refuses_an_exec_hook(tmp_path: Path) -> None:
    header = "# GENERATED by home-warden scripts/setup-service -- do not edit.\n"
    owner_home = str(Path(os.path.realpath(tmp_path)) / "example-operator")
    Path(owner_home, "home", "dns").mkdir(parents=True)
    nginx_service = _write(
        tmp_path / "nginx-service.conf",
        header + "[Service]\nEnvironment=NGINX=3:4:5;\n",
    )
    assert (
        bash(
            "hw_deploy_dropin_ok /etc/systemd/system/home-warden-nginx.service.d/home-warden-ipv6.conf "
            f'"{nginx_service}" "{owner_home}"'
        ).returncode
        == 0
    )
    hooked = _write(
        tmp_path / "nginx-service-hook.conf",
        header + "[Service]\nEnvironment=NGINX=3:4;\nExecStartPost=+/bin/true\n",
    )
    assert (
        bash(
            "hw_deploy_dropin_ok /etc/systemd/system/home-warden-nginx.service.d/home-warden-ipv6.conf "
            f'"{hooked}" "{owner_home}"'
        ).returncode
        != 0
    )
    socket = _write(
        tmp_path / "nginx-socket.conf",
        header + "[Socket]\nBindIPv6Only=ipv6-only\nListenStream=[::]:80\nListenStream=[::]:443\n",
    )
    assert (
        bash(
            "hw_deploy_dropin_ok /etc/systemd/system/home-warden-nginx.socket.d/home-warden-ipv6.conf "
            f'"{socket}" "{owner_home}"'
        ).returncode
        == 0
    )
    pdns = _write(
        tmp_path / "pdns.conf",
        header + f"[Service]\nProtectHome=tmpfs\nBindReadOnlyPaths=-{owner_home}/home/dns\n",
    )
    assert (
        bash(
            f'hw_deploy_dropin_ok /etc/systemd/system/pdns.service.d/home-warden.conf "{pdns}" "{owner_home}"'
        ).returncode
        == 0
    )
    escaped = _write(
        tmp_path / "pdns-escape.conf",
        header + "[Service]\nProtectHome=tmpfs\nBindReadOnlyPaths=-/etc/pdns\n",
    )
    assert (
        bash(
            f'hw_deploy_dropin_ok /etc/systemd/system/pdns.service.d/home-warden.conf "{escaped}" "{owner_home}"'
        ).returncode
        != 0
    )
    remount = _write(
        tmp_path / "pdns-remount.conf",
        header + f"[Service]\nProtectHome=tmpfs\nBindReadOnlyPaths=-{owner_home}/bind:/etc\n",
    )
    assert (
        bash(
            f'hw_deploy_dropin_ok /etc/systemd/system/pdns.service.d/home-warden.conf "{remount}" "{owner_home}"'
        ).returncode
        != 0
    )
    resolved = _write(
        tmp_path / "resolved.conf",
        header + "[Resolve]\nDNS=127.0.0.1\nDomains=~example.com\n",
    )
    assert (
        bash(
            f'hw_deploy_dropin_ok /etc/systemd/resolved.conf.d/home-warden-local-zones.conf "{resolved}" "{owner_home}"'
        ).returncode
        == 0
    )
    catch_all = _write(
        tmp_path / "resolved-catch-all.conf",
        header + "[Resolve]\nDNS=203.0.113.9\nDomains=~.\n",
    )
    assert (
        bash(
            "hw_deploy_dropin_ok /etc/systemd/resolved.conf.d/home-warden-local-zones.conf "
            f'"{catch_all}" "{owner_home}"'
        ).returncode
        != 0
    )
    bad_dns = _write(
        tmp_path / "resolved-bad-dns.conf",
        header + "[Resolve]\nDNS=not-an-address\nDomains=~example.com\n",
    )
    assert (
        bash(
            f'hw_deploy_dropin_ok /etc/systemd/resolved.conf.d/home-warden-local-zones.conf "{bad_dns}" "{owner_home}"'
        ).returncode
        != 0
    )
    watch = _write(
        tmp_path / "watch.conf",
        header + f"[Path]\nPathModified={owner_home}/home/conf/pki/public\n",
    )
    assert (
        bash(
            "hw_deploy_dropin_ok /etc/systemd/system/home-warden-reload.path.d/home-warden-client-pki.conf "
            f'"{watch}" "{owner_home}"'
        ).returncode
        == 0
    )
    bad_watch = _write(
        tmp_path / "watch-exec.conf",
        header + f"[Path]\nPathModified={owner_home}/home/conf/pki/public\nExecStart=/bin/true\n",
    )
    assert (
        bash(
            "hw_deploy_dropin_ok /etc/systemd/system/home-warden-reload.path.d/home-warden-client-pki.conf "
            f'"{bad_watch}" "{owner_home}"'
        ).returncode
        != 0
    )
    assert (
        bash(
            f'hw_deploy_dropin_ok /etc/systemd/system/sshd.service.d/extra.conf "{nginx_service}" "{owner_home}"'
        ).returncode
        != 0
    )


def test_exec_path_strips_quotes_and_arguments() -> None:
    plain = bash("hw_deploy_exec_path '/home/example-operator/home-warden/scripts/healthcheck --alert'")
    assert plain.returncode == 0
    assert plain.stdout.strip() == "/home/example-operator/home-warden/scripts/healthcheck"
    quoted = bash("hw_deploy_exec_path '\"/home/example-operator/home-warden/scripts/healthcheck\" --alert'")
    assert quoted.returncode == 0
    assert quoted.stdout.strip() == "/home/example-operator/home-warden/scripts/healthcheck"


def test_exec_prefix_check_strips_partial_quotes() -> None:
    assert bash("hw_deploy_exec_command_ok '/usr/bin/true'").returncode == 0
    assert bash("hw_deploy_exec_command_ok '-\"+/home/example-operator/script\"'").returncode != 0
    assert bash("hw_deploy_exec_command_ok \"-+'/home/example-operator/script'\"").returncode != 0
    assert bash("hw_deploy_exec_command_ok '\"+/home/example-operator/script\"'").returncode != 0


def test_root_reload_unit_allows_only_exec_start(tmp_path: Path) -> None:
    unit = _write(
        tmp_path / "reload.service",
        "[Service]\nType=oneshot\nExecStart=/home/example-operator/home-warden/scripts/nginx-test-and-reload\n",
    )
    assert bash(f'hw_deploy_only_exec_start "{unit}"').returncode == 0
    hooked = _write(
        tmp_path / "reload-hook.service",
        "[Service]\nType=oneshot\nExecStart=/home/example-operator/home-warden/scripts/nginx-test-and-reload\n"
        "ExecStopPost=/bin/true\n",
    )
    assert bash(f'hw_deploy_only_exec_start "{hooked}"').returncode != 0
    spaced = _write(
        tmp_path / "reload-spaced.service",
        "[Service]\nExecStartPre = +/bin/sh\n"
        "ExecStart=/home/example-operator/home-warden/scripts/nginx-test-and-reload\n",
    )
    assert bash(f'hw_deploy_only_exec_start "{spaced}"').returncode != 0
    spaced_user = _write(tmp_path / "reload-user.service", "[Service]\nUser = root\nExecStart=/bin/true\n")
    assigned = bash(f'hw_deploy_unit_assignment "{spaced_user}" User')
    assert assigned.returncode == 0
    assert assigned.stdout.strip() == "root"
    trimmed = bash('hw_deploy_trim_into out "  User = root  "; printf "%s\\n" "${out}"')
    assert trimmed.returncode == 0
    assert trimmed.stdout == "User = root\n"
    named_value = bash('value="  User = root  "; hw_deploy_trim_into value "${value}"; printf "%s\\n" "${value}"')
    assert named_value.returncode == 0
    assert named_value.stdout == "User = root\n"
    printed = bash('hw_deploy_trim "  User = root  "')
    assert printed.stdout == trimmed.stdout
    pre = _write(
        tmp_path / "reload-pre.service",
        "[Service]\nExecStartPre=/bin/true\n"
        "ExecStart=/home/example-operator/home-warden/scripts/nginx-test-and-reload\n",
    )
    assert bash(f'hw_deploy_only_exec_start "{pre}"').returncode != 0
    repeated = _write(
        tmp_path / "reload-repeated.service",
        "[Service]\nExecStart=/home/example-operator/home-warden/scripts/nginx-test-and-reload\nExecStart=/bin/true\n",
    )
    assert bash(f'hw_deploy_only_exec_start "{repeated}"').returncode != 0
    outside = _write(
        tmp_path / "reload-outside.service",
        "[Unit]\nUser=root\n[Service]\nUser=example-operator\n",
    )
    assigned = bash(f'hw_deploy_unit_assignment "{outside}" User Service')
    assert assigned.returncode == 0
    assert assigned.stdout.strip() == "example-operator"


def test_unit_privilege_validator_allows_only_the_generated_exceptions(tmp_path: Path) -> None:
    secret = "/etc/home-warden/client-pki-key-secret"
    owner_home = str(Path(os.path.realpath(tmp_path)) / "example-operator")
    scratch = f"{owner_home}/scratch/home-warden"
    Path(scratch).mkdir(parents=True)
    certbot = _write(
        tmp_path / "certbot.service",
        "[Unit]\nOnSuccess=home-warden-reload.service\n[Service]\nUser=example-operator\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{certbot}" /etc/systemd/system/home-warden-certbot.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    certbot_stop = _write(
        tmp_path / "certbot-stop.service",
        "[Service]\nUser=example-operator\nExecStopPost=-+/usr/bin/systemctl start home-warden-reload.service\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{certbot_stop}" /etc/systemd/system/home-warden-certbot.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    certbot_failure = _write(
        tmp_path / "certbot-failure.service",
        "[Unit]\nOnFailure=home-warden-reload.service\n[Service]\nUser=example-operator\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{certbot_failure}" /etc/systemd/system/home-warden-certbot.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    heal = _write(
        tmp_path / "heal.service",
        "[Unit]\nOnFailure=home-warden-reload.service\nOnSuccess=home-warden-reload.service\n"
        "[Service]\nUser=example-operator\n",
    )
    bare_hook = _write(
        tmp_path / "bare-hook.service",
        "[Service]\nUser=example-operator\n"
        "ExecStartPost=-+/usr/bin/systemctl try-reload-or-restart home-warden-nginx.service\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{bare_hook}" /etc/systemd/system/home-warden-certbot.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{heal}" /etc/systemd/system/home-warden-catalog-heal.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    other_reload = _write(
        tmp_path / "other-reload.service",
        "[Unit]\nOnSuccess=home-warden-reload.service\n[Service]\nUser=example-operator\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{other_reload}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    pipe_hook = _write(
        tmp_path / "pipe-hook.service",
        "[Service]\nUser=example-operator\nExecStart=|+/usr/bin/id\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{pipe_hook}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    plus_pipe = _write(
        tmp_path / "plus-pipe.service",
        "[Service]\nUser=example-operator\nExecStart=+|/usr/bin/id\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{plus_pipe}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    other = _write(
        tmp_path / "other.service",
        "[Service]\nUser=example-operator\nExecStart=+/bin/true\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{other}" /etc/systemd/system/home-warden-healthcheck.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    spaced_hook = _write(
        tmp_path / "spaced-hook.service",
        "[Service]\nUser=example-operator\nExecStartPre = +/bin/sh\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{spaced_hook}" /etc/systemd/system/home-warden-healthcheck.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    crl = _write(
        tmp_path / "crl.service",
        f"[Service]\nUser=example-operator\nLoadCredential=tiny-pki-key:{secret}\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{crl}" /etc/systemd/system/home-warden-client-pki-crl.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    crl_other = _write(
        tmp_path / "crl-other.service",
        "[Service]\nUser=example-operator\nLoadCredential=tiny-pki-key:/etc/shadow\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{crl_other}" /etc/systemd/system/home-warden-client-pki-crl.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    journal = _write(
        tmp_path / "healthcheck.service",
        "[Service]\nUser=example-operator\nSupplementaryGroups=systemd-journal\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{journal}" /etc/systemd/system/home-warden-healthcheck.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    journal_other = _write(
        tmp_path / "journal-other.service",
        "[Service]\nUser=example-operator\nSupplementaryGroups=systemd-journal\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{journal_other}" /etc/systemd/system/home-warden-certbot.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    nginx = _write(
        tmp_path / "nginx.service",
        "[Service]\nUser=home-warden-nginx\nBindReadOnlyPaths=/home/example-operator/home/nginx\n"
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{nginx}" /etc/systemd/system/home-warden-nginx.service "{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    nginx_bind_elsewhere = _write(
        tmp_path / "bind-elsewhere.service",
        "[Service]\nUser=example-operator\nBindPaths=/etc\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{nginx_bind_elsewhere}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    colon_hook = _write(
        tmp_path / "colon-hook.service",
        "[Service]\nUser=example-operator\nExecStart=:+/bin/true\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{colon_hook}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    escaped_hook = _write(
        tmp_path / "escaped-hook.service",
        "[Service]\nUser=example-operator\nExecStartPost=\\x2b/bin/true\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{escaped_hook}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    stdio = _write(
        tmp_path / "stdio.service",
        "[Service]\nUser=example-operator\nStandardOutput=append:/etc/sudoers\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{stdio}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    stdio_file = _write(
        tmp_path / "stdio-file.service",
        f"[Service]\nUser=example-operator\nStandardOutput=append:{scratch}/healthcheck.log\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{stdio_file}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    stdio_ok = _write(
        tmp_path / "stdio-ok.service",
        "[Service]\nUser=example-operator\nStandardOutput=journal\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{stdio_ok}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    unset_outside = _write(
        tmp_path / "unset-outside.service",
        "[Unit]\nOnSuccess=home-warden-reload.service\n"
        "[Service]\nUser=example-operator\n"
        "UnsetEnvironment=BASHOPTS BASH_ENV ENV LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT "
        "LD_LIBRARY_PATH LD_PRELOAD SHELLOPTS\n",
    )
    assert (
        bash(
            "hw_deploy_unit_privilege_ok "
            f'"{unset_outside}" /etc/systemd/system/home-warden-certbot.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    env_dir = Path(owner_home) / ".config"
    env_dir.mkdir(parents=True)
    env_target = env_dir / "healthcheck.env"
    env_target.write_text("HEALTHCHECK_EMAIL_TO=ops@example.com\n")
    env_link = env_dir / "healthcheck-link.env"
    env_link.symlink_to(env_target)
    env_symlink = _write(
        tmp_path / "env-symlink.service",
        f"[Service]\nUser=example-operator\nEnvironmentFile=-{env_link}\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{env_symlink}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    env_ok = _write(
        tmp_path / "env-ok.service",
        f"[Service]\nUser=example-operator\nEnvironmentFile=-{env_target}\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{env_ok}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    env_protected = _write(
        tmp_path / "env-protected.service",
        "[Service]\nUser=example-operator\n"
        "EnvironmentFile=-/usr/local/etc/home-warden/environment/home-warden-healthcheck.env\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{env_protected}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )
    quoted = _write(
        tmp_path / "quoted-hook.service",
        '[Service]\nUser=example-operator\nExecStart="+/bin/true"\n',
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{quoted}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    quoted_colon = _write(
        tmp_path / "quoted-colon-hook.service",
        "[Service]\nUser=example-operator\nExecStart=':+/bin/true'\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{quoted_colon}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    multi_env = _write(
        tmp_path / "multi-env.service",
        '[Service]\nUser=example-operator\nEnvironment="SAFE=1" "LD_PRELOAD=/tmp/hook.so"\nExecStart=/bin/true\n',
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{multi_env}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    command_list = _write(
        tmp_path / "command-list.service",
        "[Service]\nUser=example-operator\nExecStartPost=/usr/bin/true ; +/usr/bin/id\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{command_list}" /etc/systemd/system/home-warden-healthcheck.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        != 0
    )
    nginx_exec = _write(
        tmp_path / "nginx-exec.service",
        "[Service]\nUser=home-warden-nginx\n"
        "ExecStart=/usr/sbin/nginx -p /scratch/ -c /conf/nginx.conf -g 'daemon off;'\n",
    )
    assert (
        bash(
            f'hw_deploy_unit_privilege_ok "{nginx_exec}" /etc/systemd/system/home-warden-nginx.service '
            f'"{secret}" "{scratch}" "{owner_home}"'
        ).returncode
        == 0
    )


def test_unit_keys_accept_a_generated_subset_and_refuse_unlisted_directives(tmp_path: Path) -> None:
    subset = _write(
        tmp_path / "subset.service",
        "[Service]\nType=oneshot\nUser=example-operator\nExecStart=/bin/true\n",
    )
    assert (
        bash(f'hw_deploy_unit_keys_ok "{subset}" /etc/systemd/system/home-warden-healthcheck.service').returncode == 0
    )
    state = _write(
        tmp_path / "state.service",
        "[Service]\nUser=example-operator\nExecStart=/bin/true\nStateDirectory=dpkg\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{state}" /etc/systemd/system/home-warden-healthcheck.service').returncode != 0
    socket = _write(
        tmp_path / "make.socket",
        "[Socket]\nListenStream=0.0.0.0:80\nMakeDirectory=yes\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{socket}" /etc/systemd/system/home-warden-nginx.socket').returncode != 0
    path_unit = _write(
        tmp_path / "make.path",
        "[Path]\nPathModified=/home/example-operator/home/nginx/conf\nMakeDirectory=yes\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{path_unit}" /etc/systemd/system/home-warden-reload.path').returncode != 0
    timer = _write(
        tmp_path / "timer.timer",
        "[Timer]\nOnCalendar=daily\nPersistent=true\nUnit=home-warden-healthcheck.service\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{timer}" /etc/systemd/system/home-warden-healthcheck.timer').returncode == 0
    stdin = _write(
        tmp_path / "stdin.service",
        "[Service]\nUser=example-operator\nExecStart=/bin/true\nStandardInput=file:/etc/shadow\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{stdin}" /etc/systemd/system/home-warden-healthcheck.service').returncode != 0
    opened = _write(
        tmp_path / "open.service",
        "[Service]\nUser=example-operator\nExecStart=/bin/true\nOpenFile=/etc/shadow:shadow:read-only\n",
    )
    assert (
        bash(f'hw_deploy_unit_keys_ok "{opened}" /etc/systemd/system/home-warden-healthcheck.service').returncode != 0
    )
    start_only = _write(
        tmp_path / "start-only.service",
        "[Service]\nUser=example-operator\nExecStart=/bin/true\nPermissionsStartOnly=true\n",
    )
    assert (
        bash(f'hw_deploy_unit_keys_ok "{start_only}" /etc/systemd/system/home-warden-healthcheck.service').returncode
        != 0
    )
    fifo = _write(
        tmp_path / "fifo.socket",
        "[Socket]\nListenStream=0.0.0.0:80\nListenFIFO=/run/home-warden.fifo\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{fifo}" /etc/systemd/system/home-warden-nginx.socket').returncode != 0
    special = _write(
        tmp_path / "special.socket",
        "[Socket]\nListenStream=0.0.0.0:80\nListenSpecial=/dev/log\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{special}" /etc/systemd/system/home-warden-nginx.socket').returncode != 0
    path_listen = _write(
        tmp_path / "path-listen.socket",
        "[Socket]\nListenStream=/run/home-warden.sock\n",
    )
    assert bash(f'hw_deploy_unit_keys_ok "{path_listen}" /etc/systemd/system/home-warden-nginx.socket').returncode != 0
    generated_listen = _write(
        tmp_path / "generated-listen.socket",
        "[Socket]\nListenStream=0.0.0.0:80\nListenStream=0.0.0.0:443\n",
    )
    assert (
        bash(f'hw_deploy_unit_keys_ok "{generated_listen}" /etc/systemd/system/home-warden-nginx.socket').returncode
        == 0
    )


def test_unit_sandbox_pins_nginx_binds_and_writable_paths(tmp_path: Path) -> None:
    owner_home = str(Path(os.path.realpath(tmp_path)) / "example-operator")
    scratch = f"{owner_home}/scratch/home-warden"
    conf = f"{owner_home}/conf/home-warden"
    repo = f"{owner_home}/home-warden"
    pki = f"{owner_home}/conf/pki"
    Path(scratch).mkdir(parents=True)

    def sandbox(unit: Path, dest: str, store: str = pki) -> int:
        return bash(
            f'hw_deploy_unit_sandbox_ok "{unit}" {dest} "{scratch}" "{conf}" "{repo}" "{owner_home}" "{store}"'
        ).returncode

    nginx = _write(
        tmp_path / "nginx-sandbox.service",
        "[Service]\nUser=home-warden-nginx\n"
        f"BindPaths={scratch}\n"
        f"BindReadOnlyPaths={owner_home}/home/nginx/conf -{owner_home}/home/nginx/certs\n"
        "CapabilityBoundingSet=\n",
    )
    assert sandbox(nginx, "/etc/systemd/system/home-warden-nginx.service") == 0
    other_home = _write(
        tmp_path / "nginx-other-home.service",
        "[Service]\nUser=home-warden-nginx\n"
        f"BindPaths={scratch}\n"
        "BindReadOnlyPaths=/home/www/site\n"
        "CapabilityBoundingSet=\n",
    )
    assert sandbox(other_home, "/etc/systemd/system/home-warden-nginx.service") == 0
    assert (
        bash(
            "hw_deploy_unit_sandbox_ok "
            f'"{nginx}" /etc/systemd/system/home-warden-nginx.service "{scratch}" "{conf}" "{repo}" "{owner_home}"'
        ).returncode
        != 0
    )
    capable = _write(
        tmp_path / "nginx-capable.service",
        nginx.read_text().replace("CapabilityBoundingSet=\n", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"),
    )
    assert sandbox(capable, "/etc/systemd/system/home-warden-nginx.service") != 0
    outside = _write(
        tmp_path / "nginx-outside.service",
        "[Service]\nUser=home-warden-nginx\n"
        f"BindPaths={scratch}\n"
        "BindReadOnlyPaths=/etc/nginx\n"
        "CapabilityBoundingSet=\n",
    )
    assert sandbox(outside, "/etc/systemd/system/home-warden-nginx.service") != 0
    writable = _write(
        tmp_path / "reload-sandbox.service",
        f'[Service]\nType=oneshot\nReadWritePaths="{scratch}"\n',
    )
    assert sandbox(writable, "/etc/systemd/system/home-warden-reload.service") == 0
    certbot = _write(
        tmp_path / "certbot-sandbox.service",
        f'[Service]\nType=oneshot\nReadWritePaths="{conf}" "{scratch}"\n',
    )
    assert sandbox(certbot, "/etc/systemd/system/home-warden-certbot.service") == 0
    escaped = _write(
        tmp_path / "reload-escaped.service",
        '[Service]\nType=oneshot\nReadWritePaths="/etc"\n',
    )
    assert sandbox(escaped, "/etc/systemd/system/home-warden-reload.service") != 0
    etc_store = "/etc/home-warden-pki"
    crl = _write(
        tmp_path / "crl-sandbox.service",
        f'[Service]\nType=oneshot\nReadWritePaths="{etc_store}" "{scratch}"\n',
    )
    assert sandbox(crl, "/etc/systemd/system/home-warden-client-pki-crl.service", etc_store) == 0
    assert sandbox(crl, "/etc/systemd/system/home-warden-client-pki-crl.service") != 0
    spaced_bind = _write(
        tmp_path / "nginx-spaced-bind.service",
        "[Service]\nUser=home-warden-nginx\n"
        f'BindPaths="{scratch}"\n'
        f'BindReadOnlyPaths="{owner_home}/home/nginx/my conf"\n'
        "CapabilityBoundingSet=\n",
    )
    assert sandbox(spaced_bind, "/etc/systemd/system/home-warden-nginx.service") == 0
    remount_bind = _write(
        tmp_path / "nginx-remount-bind.service",
        "[Service]\nUser=home-warden-nginx\n"
        f"BindPaths={scratch}\n"
        f"BindReadOnlyPaths={owner_home}/bind:/etc\n"
        "CapabilityBoundingSet=\n",
    )
    assert sandbox(remount_bind, "/etc/systemd/system/home-warden-nginx.service") != 0
    spaced_rw = _write(
        tmp_path / "reload-spaced-rw.service",
        f'[Service]\nType=oneshot\nReadWritePaths="{scratch}/my dir"\n',
    )
    assert sandbox(spaced_rw, "/etc/systemd/system/home-warden-reload.service") == 0


def test_nginx_write_path_stays_under_scratch_and_refuses_a_symlink(tmp_path: Path) -> None:
    scratch = Path(os.path.realpath(tmp_path)) / "scratch"
    logs = scratch / "logs"
    logs.mkdir(parents=True)
    assert bash(f'hw_deploy_nginx_write_path_ok "pid {scratch}/nginx.pid" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok \'"pid" {scratch}/nginx.pid\' "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "error_log logs/error.log" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "error_log \\"logs/request trace.log\\"" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "access_log off" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "pid off" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "error_log off" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "worker_processes 1" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "pid /etc/nginx.pid" "{scratch}"').returncode != 0
    assert bash(f'hw_deploy_nginx_write_path_ok "pid {scratch}/../nginx.pid" "{scratch}"').returncode != 0
    target = Path(os.path.realpath(tmp_path)) / "outside"
    target.write_text("keep\n")
    (scratch / "off").symlink_to(target)
    assert bash(f'hw_deploy_nginx_write_path_ok "pid off" "{scratch}"').returncode != 0
    assert bash(f'hw_deploy_nginx_write_path_ok "error_log off" "{scratch}"').returncode != 0
    (scratch / "off").unlink()
    (scratch / "nginx.pid").symlink_to(target)
    assert bash(f'hw_deploy_nginx_write_path_ok "pid {scratch}/nginx.pid" "{scratch}"').returncode != 0
    assert bash(f'hw_deploy_nginx_write_path_ok "client_body_temp_path client_body_temp" "{scratch}"').returncode == 0
    assert bash(f'hw_deploy_nginx_write_path_ok "proxy_temp_path /var/lib/nginx/proxy" "{scratch}"').returncode != 0
    assert (
        bash(
            f'hw_deploy_nginx_write_path_ok "proxy_cache_path {scratch}/cache keys_zone=one:1m" "{scratch}"'
        ).returncode
        == 0
    )
    assert (
        bash(
            f'hw_deploy_nginx_write_path_ok "fastcgi_cache_path {scratch}/fastcgi keys_zone=two:1m" "{scratch}"'
        ).returncode
        == 0
    )
    assert (
        bash(
            f'hw_deploy_nginx_write_path_ok "scgi_cache_path /var/cache/nginx/scgi keys_zone=three:1m" "{scratch}"'
        ).returncode
        != 0
    )
    assert (
        bash(
            f'hw_deploy_nginx_write_path_ok "uwsgi_cache_path /var/cache/nginx/uwsgi keys_zone=four:1m" "{scratch}"'
        ).returncode
        != 0
    )
    assert bash('hw_deploy_nginx_user_ok "user home-warden-nginx" home-warden-nginx').returncode == 0
    assert bash('hw_deploy_nginx_user_ok "user root" home-warden-nginx').returncode != 0
    assert bash('hw_deploy_nginx_user_ok "worker_processes 1" home-warden-nginx').returncode == 0
    assert bash("hw_deploy_nginx_user_ok '\"user\" root' home-warden-nginx").returncode != 0


def test_logrotate_stanza_checks_every_path_and_refuses_a_parent_segment() -> None:
    scratch = "/home/example-operator/scratch/home-warden"
    accepted = f"{scratch}/*.log {scratch}/logs/*.log {{"
    assert bash(f'hw_deploy_logrotate_stanza_ok "{accepted}" "{scratch}"').returncode == 0
    outside = f"{scratch}/x.log /etc/foo {{"
    assert bash(f'hw_deploy_logrotate_stanza_ok "{outside}" "{scratch}"').returncode != 0
    parent = f"{scratch}/../../etc/foo {{"
    assert bash(f'hw_deploy_logrotate_stanza_ok "{parent}" "{scratch}"').returncode != 0
    assert bash(f'hw_deploy_logrotate_stanza_ok "{{" "{scratch}"').returncode != 0


def test_logrotate_file_requires_one_stanza_that_rotates_as_the_operator(tmp_path: Path) -> None:
    scratch = "/home/example-operator/scratch/home-warden"
    owner = "example-operator"
    accepted = tmp_path / "accepted"
    accepted.write_text(f"{scratch}/*.log {{\n    daily\n    su {owner} {owner}\n}}\n")
    assert bash(f'hw_deploy_logrotate_file_ok "{accepted}" "{scratch}" "{owner}"').returncode == 0
    missing_su = tmp_path / "missing-su"
    missing_su.write_text(f"{scratch}/*.log {{\n    daily\n}}\n")
    assert bash(f'hw_deploy_logrotate_file_ok "{missing_su}" "{scratch}" "{owner}"').returncode != 0
    second = tmp_path / "second"
    second.write_text(f"{scratch}/*.log {{\n    su {owner} {owner}\n}}\n{scratch}/logs/*.log {{\n    daily\n}}\n")
    assert bash(f'hw_deploy_logrotate_file_ok "{second}" "{scratch}" "{owner}"').returncode != 0


def test_quoted_nginx_directive_names_keep_the_following_argument() -> None:
    rest = bash("hw_deploy_nginx_rest '\"include\" /etc/nginx/mime.types'")
    assert rest.returncode == 0
    assert rest.stdout.strip() == "/etc/nginx/mime.types"
    assert bash("hw_deploy_nginx_execution_ok '\"ssl_certificate\" engine:pkcs11:id'").returncode != 0
    assert bash("hw_deploy_nginx_execution_ok '\"ssl_certificate\" /etc/ssl/cert.pem'").returncode == 0


def test_root_controlled_alias_refuses_a_user_owned_symlink(tmp_path: Path) -> None:
    target = Path(os.path.realpath(tmp_path)) / "mime.types"
    target.write_text("types {}\n")
    alias = Path(os.path.realpath(tmp_path)) / "warden-include.conf"
    alias.symlink_to(target)
    assert bash(f'hw_deploy_root_controlled_alias_ok "{alias}"').returncode != 0


def test_root_ancestry_refuses_a_user_owned_path(tmp_path: Path) -> None:
    secret = Path(os.path.realpath(tmp_path)) / "client-pki-key-secret"
    secret.write_text("sentinel\n")
    secret.chmod(0o600)
    assert bash(f'hw_deploy_root_ancestry_ok "{secret}"').returncode != 0


def test_timer_and_path_units_must_name_the_matching_service() -> None:
    timer = "/etc/systemd/system/home-warden-healthcheck.timer"
    path = "/etc/systemd/system/home-warden-reload.path"
    assert bash(f'hw_deploy_timer_path_unit_ok "{timer}" home-warden-healthcheck.service').returncode == 0
    assert bash(f'hw_deploy_timer_path_unit_ok "{timer}" ""').returncode == 0
    assert bash(f'hw_deploy_timer_path_unit_ok "{timer}" ssh.service').returncode != 0
    assert bash(f'hw_deploy_timer_path_unit_ok "{path}" home-warden-reload.service').returncode == 0
    assert bash(f'hw_deploy_timer_path_unit_ok "{path}" home-warden-healthcheck.service').returncode != 0


def test_nginx_restart_follows_deploy_flags_and_the_running_commit() -> None:
    assert bash("hw_deploy_nginx_restart_needed 0 0 0 abc123 abc123").returncode != 0
    assert bash("hw_deploy_nginx_restart_needed 1 0 0 abc123 abc123").returncode == 0
    assert bash("hw_deploy_nginx_restart_needed 0 1 0 abc123 abc123").returncode == 0
    assert bash("hw_deploy_nginx_restart_needed 0 0 1 abc123 abc123").returncode == 0
    assert bash("hw_deploy_nginx_restart_needed 0 0 0 def456 abc123").returncode == 0
    assert bash('hw_deploy_nginx_restart_needed 0 0 0 def456 ""').returncode == 0
    assert bash('hw_deploy_nginx_restart_needed 0 0 0 "" abc123').returncode != 0


def test_nginx_activation_stamp_matches_the_commit_and_invocation(tmp_path: Path) -> None:
    stamp = Path(os.path.realpath(tmp_path)) / "nginx-activation"
    stamp.write_text("commit=abc123\ninvocation=inv-1\n")
    assert bash(f'hw_deploy_nginx_activation_matches "{stamp}" abc123 inv-1').returncode == 0
    assert bash(f'hw_deploy_nginx_activation_matches "{stamp}" abc123 inv-2').returncode != 0
    assert bash(f'hw_deploy_nginx_activation_matches "{stamp}" def456 inv-1').returncode != 0
    missing = Path(os.path.realpath(tmp_path)) / "missing-activation"
    assert bash(f'hw_deploy_nginx_activation_matches "{missing}" abc123 inv-1').returncode != 0
    link = Path(os.path.realpath(tmp_path)) / "activation-link"
    link.symlink_to(stamp)
    assert bash(f'hw_deploy_nginx_activation_matches "{link}" abc123 inv-1').returncode != 0


def test_on_deploy_activation_stays_pending_until_apply_succeeds(tmp_path: Path) -> None:
    marker = Path(os.path.realpath(tmp_path)) / "on-deploy-activation-pending"
    assert bash(f'hw_deploy_on_deploy_activation_needed 0 "{marker}"').returncode == 0
    assert bash(f'hw_deploy_on_deploy_activation_needed 1 "{marker}"').returncode != 0
    marker.write_text("pending\n")
    assert bash(f'hw_deploy_on_deploy_activation_needed 1 "{marker}"').returncode == 0
    marker.unlink()
    marker.symlink_to(tmp_path / "missing-target")
    assert bash(f'hw_deploy_on_deploy_activation_needed 1 "{marker}"').returncode == 0


def test_deployed_commit_defaults_to_the_checkout_head(tmp_path: Path) -> None:
    repo = Path(os.path.realpath(tmp_path)) / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Example",
            "-c",
            "user.email=ops@example.com",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "init",
        ],
        check=True,
    )
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    resolved = bash(f'hw_deploy_resolve_commit "" "{repo}"')
    assert resolved.returncode == 0
    assert resolved.stdout.strip() == head
    explicit = bash(f'hw_deploy_resolve_commit "abc1234" "{repo}"')
    assert explicit.returncode == 0
    assert explicit.stdout.strip() == "abc1234"
    assert bash(f'hw_deploy_resolve_commit "not-a-commit" "{repo}"').returncode != 0
    setup = SETUP_SERVICE.read_text()
    assert 'hw_deploy_resolve_commit "${DEPLOYED_COMMIT:-}" "${repo_dir}"' in setup
    assert "readonly deployed_commit" in setup
    assert 'deployed_commit="$(git -C "${repo_dir}" rev-parse HEAD' not in setup
    # setup-service declares `readonly repo_dir` before it sources this library.
    # A `local repo_dir` then fails, and git would read the caller's checkout
    # instead of the path the function was given.
    other = Path(os.path.realpath(tmp_path)) / "other"
    other.mkdir()
    subprocess.run(["git", "init", "--quiet", str(other)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(other),
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Example",
            "-c",
            "user.email=ops@example.com",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "other",
        ],
        check=True,
    )
    other_head = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert other_head != head
    readonly_call = bash(
        f'readonly repo_dir="{other}"\n'
        f'resolved="$(hw_deploy_resolve_commit "" "{repo}")"\n'
        'printf "%s\\n" "${resolved}"\n'
    )
    assert "readonly variable" not in readonly_call.stderr, readonly_call.stderr
    assert readonly_call.returncode == 0, readonly_call.stderr
    assert readonly_call.stdout.strip() == head
    assert "local -r repo_dir" not in STAGE_LIB.read_text()


def test_deployed_commit_is_read_from_the_unit_and_the_process_environment(tmp_path: Path) -> None:
    unit = _write(
        tmp_path / "nginx.service",
        "[Service]\nEnvironment=NGINX=3:4;\nEnvironment = DEPLOYED_COMMIT=abc123\n",
    )
    commit = bash(f'hw_deploy_environment_value "{unit}" DEPLOYED_COMMIT')
    assert commit.returncode == 0
    assert commit.stdout.strip() == "abc123"
    environ = tmp_path / "environ"
    environ.write_bytes(b"PATH=/bin\0DEPLOYED_COMMIT=abc123\0")
    running = bash(f'hw_deploy_proc_environ_value "{environ}" DEPLOYED_COMMIT')
    assert running.returncode == 0
    assert running.stdout.strip() == "abc123"


def test_nginx_include_resolves_from_the_main_config_directory() -> None:
    main = "/home/example-operator/home/nginx/conf/nginx.conf"
    relative = bash(f'hw_deploy_nginx_include_path rel.conf "{main}"')
    assert relative.returncode == 0
    assert relative.stdout.strip() == "/home/example-operator/home/nginx/conf/rel.conf"
    decoded = bash("hw_deploy_nginx_arg \"'quoted.conf'\"")
    assert decoded.returncode == 0
    quoted = bash(f'hw_deploy_nginx_include_path "{decoded.stdout.strip()}" "{main}"')
    assert quoted.returncode == 0
    assert quoted.stdout.strip() == "/home/example-operator/home/nginx/conf/quoted.conf"
    nested = bash(f'hw_deploy_nginx_include_path "\'quoted.conf\'" "{main}"')
    assert nested.returncode == 0
    assert nested.stdout.strip() == "/home/example-operator/home/nginx/conf/'quoted.conf'"
    absolute = bash(f'hw_deploy_nginx_include_path /etc/nginx/mime.types "{main}"')
    assert absolute.returncode == 0
    assert absolute.stdout.strip() == "/etc/nginx/mime.types"
    assert bash(f'hw_deploy_nginx_include_path ../escape.conf "{main}"').returncode != 0
    assert bash(f'hw_deploy_nginx_include_path "rel\\\\x.conf" "{main}"').returncode != 0
    unquoted = bash("hw_deploy_nginx_unquote \"'quoted.conf'\"")
    assert unquoted.returncode == 0
    assert unquoted.stdout.strip() == "quoted.conf"


def test_nginx_include_must_be_readable_by_the_operator(tmp_path: Path) -> None:
    owner = pwd.getpwuid(os.getuid()).pw_name
    readable = Path(os.path.realpath(tmp_path)) / "readable.conf"
    readable.write_text("worker_processes 1;\n")
    assert bash(f'hw_deploy_nginx_include_readable "{readable}" "{owner}"').returncode == 0
    missing = Path(os.path.realpath(tmp_path)) / "missing.conf"
    assert bash(f'hw_deploy_nginx_include_readable "{missing}" "{owner}"').returncode != 0
    if os.geteuid() != 0:
        hidden = Path(os.path.realpath(tmp_path)) / "hidden.conf"
        hidden.write_text("worker_processes 1;\n")
        hidden.chmod(0)
        try:
            assert bash(f'hw_deploy_nginx_include_readable "{hidden}" "{owner}"').returncode != 0
        finally:
            hidden.chmod(0o644)


def test_nginx_glob_matches_keep_a_newline_inside_the_filename(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    weird = base / "site\nname.conf"
    weird.write_text("server {}\n")
    matched = bash(f"hw_deploy_nginx_glob_matches '{base}/*.conf'")
    assert matched.returncode == 0
    assert matched.stdout.encode() == str(weird).encode() + b"\0"


def test_nginx_execution_directives_and_script_modules_are_refused() -> None:
    refused = (
        "perl_require /tmp/operator.pl",
        "js_import main.js",
        "content_by_lua_block {}",
        "access_by_lua_file /tmp/operator.lua",
        "ssl_engine pkcs11",
        "ssl_certificate engine:pkcs11:id",
        "ssl_certificate_key engine:pkcs11:id",
        "proxy_ssl_certificate engine:pkcs11:id",
        "proxy_ssl_certificate_key engine:pkcs11:id",
        "grpc_ssl_certificate engine:pkcs11:id",
        "grpc_ssl_certificate_key engine:pkcs11:id",
        "uwsgi_ssl_certificate engine:pkcs11:id",
        "uwsgi_ssl_certificate_key engine:pkcs11:id",
    )
    for statement in refused:
        assert bash(f"hw_deploy_nginx_execution_ok {statement!r}").returncode != 0
    assert bash("hw_deploy_nginx_execution_ok 'worker_processes 1'").returncode == 0
    assert bash("hw_deploy_nginx_execution_ok 'ssl_certificate /etc/ssl/cert.pem'").returncode == 0
    refused_modules = (
        "ngx_http_perl_module.so",
        "ngx_http_lua_module.so",
        "ngx_http_js_module.so",
        "ngx_stream_js_module.so",
    )
    for name in refused_modules:
        assert bash(f"hw_deploy_nginx_module_name_ok {name!r}").returncode != 0
        assert bash(f"hw_deploy_nginx_module_ok /usr/lib/nginx/modules/{name} /tmp").returncode != 0
    assert bash("hw_deploy_nginx_module_name_ok ngx_http_ssl_module.so").returncode == 0


def test_nginx_module_check_refuses_a_safe_name_that_resolves_to_lua(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    target = base / "ngx_http_lua_module.so"
    target.write_text("module\n")
    link = base / "safe.so"
    link.symlink_to(target)
    assert bash("hw_deploy_nginx_module_name_ok safe.so").returncode == 0
    assert bash("hw_deploy_nginx_module_name_ok ngx_http_lua_module.so").returncode != 0
    assert bash(f'hw_deploy_nginx_module_ok "{link}" "{base}"').returncode != 0
    assert 'hw_deploy_nginx_module_name_ok "${resolved##*/}"' in STAGE_LIB.read_text()


def test_nginx_reload_scan_accepts_a_plain_server_and_refuses_lua(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    conf = base / "nginx.conf"
    conf.write_text("server {\n    listen 443 ssl;\n}\n")
    assert bash(f'hw_deploy_nginx_reload_config_ok "{conf}" "{base}"').returncode == 0
    lua = base / "lua.conf"
    lua.write_text("server {\n    content_by_lua_block {{}}\n}\n")
    assert bash(f'hw_deploy_nginx_reload_config_ok "{lua}" "{base}"').returncode != 0
    included = base / "conf.d"
    included.mkdir()
    (included / "site.conf").write_text("server {\n    listen 443 ssl;\n}\n")
    conf.write_text(f"include {included}/*.conf;\n")
    listed = bash(f'hw_deploy_nginx_reload_paths "{conf}" "{base}"')
    assert listed.returncode == 0
    paths = [part for part in listed.stdout.split("\0") if part]
    assert str(conf) in paths
    assert str(included) in paths
    assert str(included / "site.conf") in paths
    nested = base / "sites" / "empty"
    nested.mkdir(parents=True)
    conf.write_text(f"include {base}/sites/*/*.conf;\n")
    nested_listed = bash(f'hw_deploy_nginx_reload_paths "{conf}" "{base}"')
    assert nested_listed.returncode == 0
    nested_paths = [part for part in nested_listed.stdout.split("\0") if part]
    assert str(base / "sites") in nested_paths
    assert str(nested) in nested_paths


def test_nginx_glob_dirs_keep_a_space_inside_the_component(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    matched = base / "sites" / "site foo"
    matched.mkdir(parents=True)
    listed = bash(f"hw_deploy_nginx_glob_dirs '{base}/sites/site */*.conf'")
    assert listed.returncode == 0
    paths = [part for part in listed.stdout.split("\0") if part]
    assert str(base / "sites") in paths
    assert str(matched) in paths


def test_nginx_pid_path_uses_the_configured_file_under_scratch(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    conf = base / "nginx.conf"
    conf.write_text("worker_processes 1;\n")
    default = bash(f'hw_deploy_nginx_pid_path "{conf}" "{base}"')
    assert default.returncode == 0
    assert default.stdout.strip() == f"{base}/logs/nginx.pid"
    conf.write_text("pid logs/custom.pid;\n")
    custom = bash(f'hw_deploy_nginx_pid_path "{conf}" "{base}"')
    assert custom.returncode == 0
    assert custom.stdout.strip() == f"{base}/logs/custom.pid"
    conf.write_text("pid /tmp/outside.pid;\n")
    assert bash(f'hw_deploy_nginx_pid_path "{conf}" "{base}"').returncode != 0


def test_protected_nginx_files_refuse_a_user_owned_or_foreign_path(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    owned = base / "module.so"
    owned.write_text("module\n")
    owned.chmod(0o666)
    assert bash(f'hw_deploy_protected_file_ok "{owned}" "{base}"').returncode != 0
    assert bash(f'hw_deploy_nginx_module_ok "{owned}" "{base}"').returncode != 0
    hosts = Path("/etc/hosts")
    if hosts.is_file() and hosts.stat().st_uid == 0 and (hosts.stat().st_mode & 0o022) == 0:
        assert bash("hw_deploy_protected_file_ok /etc/hosts /etc").returncode == 0
        assert bash("hw_deploy_protected_file_ok /etc/hosts /usr/lib/nginx/modules").returncode != 0


def test_environment_single_refuses_a_second_assignment() -> None:
    accepted = bash('hw_deploy_environment_single "SAFE=1"')
    assert accepted.returncode == 0
    assert accepted.stdout.strip() == "SAFE=1"
    quoted = bash("hw_deploy_environment_single '\"SAFE=1\"'")
    assert quoted.returncode == 0
    assert quoted.stdout.strip() == "SAFE=1"
    assert bash('hw_deploy_environment_single \'"SAFE=1" "LD_PRELOAD=/tmp/hook.so"\'').returncode != 0
    assert bash('hw_deploy_environment_single "SAFE=1 LD_PRELOAD=/tmp/hook.so"').returncode != 0


def _sudoers_listing_ok(listing: str, helper: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "bash",
            "-c",
            'set -euo pipefail\nsource "$1"\nhw_deploy_sudoers_nopasswd_ok "$2" "$3"',
            "bash",
            str(STAGE_LIB),
            listing,
            helper,
        ],
        capture_output=True,
        text=True,
        env={**os.environ},
    )


def test_sudoers_nopasswd_listing_requires_the_exact_no_argument_grant() -> None:
    helper = DEPLOY_HELPER
    granted = f'    (root) NOPASSWD: {helper} ""\n'
    assert _sudoers_listing_ok(granted, helper).returncode == 0
    password = f'    (root) {helper} ""\n'
    assert _sudoers_listing_ok(password, helper).returncode != 0
    preview = "    (root) NOPASSWD: /usr/local/libexec/home-warden/nginx-test\n"
    assert _sudoers_listing_ok(preview, helper).returncode != 0
    mixed = f'    (root) NOPASSWD: /usr/bin/true, PASSWD: {helper} ""\n'
    assert _sudoers_listing_ok(mixed, helper).returncode != 0


def test_root_reload_environment_matches_the_generated_unit(tmp_path: Path) -> None:
    home = "/home/example-operator"
    scratch = f"{home}/scratch/home-warden"
    nginx_conf = f"{home}/home/nginx/conf/nginx.conf"
    repo = f"{home}/home-warden"
    unit = _write(
        tmp_path / "reload.service",
        "[Service]\n"
        f"Environment=HOME={home}\n"
        f"Environment=HOME_NGINX_CONF={nginx_conf}\n"
        f"Environment=SCRATCH_DIR={scratch}\n"
        "Environment=OWNER=example-operator\n"
        "Environment=SERVICE_GROUP=home-warden-nginx\n"
        "Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        f"WorkingDirectory={repo}\n"
        "ExecStart=/usr/local/libexec/home-warden/nginx-test-and-reload\n",
    )
    assert (
        bash(
            "hw_deploy_root_unit_env_ok "
            f'"{unit}" /etc/systemd/system/home-warden-reload.service "{home}" "{scratch}" '
            f'"{nginx_conf}" example-operator home-warden-nginx "" "{repo}"'
        ).returncode
        == 0
    )
    hooked = _write(
        tmp_path / "reload-bash-env.service",
        unit.read_text() + "Environment=BASH_ENV=/tmp/hook\n",
    )
    assert (
        bash(
            "hw_deploy_root_unit_env_ok "
            f'"{hooked}" /etc/systemd/system/home-warden-reload.service "{home}" "{scratch}" '
            f'"{nginx_conf}" example-operator home-warden-nginx "" "{repo}"'
        ).returncode
        != 0
    )
    env_file = _write(
        tmp_path / "reload-env-file.service",
        unit.read_text() + f"EnvironmentFile=-{home}/.config/hook.env\n",
    )
    assert (
        bash(
            "hw_deploy_root_unit_env_ok "
            f'"{env_file}" /etc/systemd/system/home-warden-reload.service "{home}" "{scratch}" '
            f'"{nginx_conf}" example-operator home-warden-nginx "" "{repo}"'
        ).returncode
        != 0
    )
    pdns = _write(
        tmp_path / "pdns-reload.service",
        "[Service]\n"
        f"Environment=HOME={home}\n"
        "Environment=OWNER=example-operator\n"
        f"Environment=SCRATCH_DIR={scratch}\n"
        f"Environment=PDNS_ZONES_YAML={home}/home/dns/zones.yml\n"
        "Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        f"WorkingDirectory={repo}\n"
        "ExecStart=/usr/local/libexec/home-warden/pdns-test-and-reload\n",
    )
    assert (
        bash(
            "hw_deploy_root_unit_env_ok "
            f'"{pdns}" /etc/systemd/system/home-warden-pdns-reload.service "{home}" "{scratch}" '
            f'"{nginx_conf}" example-operator home-warden-nginx "{home}/home/dns/zones.yml" "{repo}"'
        ).returncode
        == 0
    )
    local_bin = _write(
        tmp_path / "pdns-local-bin.service",
        pdns.read_text().replace(
            "Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
            f"Environment=PATH={home}/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
        ),
    )
    assert (
        bash(
            "hw_deploy_root_unit_env_ok "
            f'"{local_bin}" /etc/systemd/system/home-warden-pdns-reload.service "{home}" "{scratch}" '
            f'"{nginx_conf}" example-operator home-warden-nginx "{home}/home/dns/zones.yml" "{repo}"'
        ).returncode
        != 0
    )
    multi = _write(
        tmp_path / "pdns-multi-env.service",
        pdns.read_text() + 'Environment="SAFE=1" "LD_PRELOAD=/tmp/hook.so"\n',
    )
    assert (
        bash(
            "hw_deploy_root_unit_env_ok "
            f'"{multi}" /etc/systemd/system/home-warden-pdns-reload.service "{home}" "{scratch}" '
            f'"{nginx_conf}" example-operator home-warden-nginx "{home}/home/dns/zones.yml" "{repo}"'
        ).returncode
        != 0
    )


def test_socket_units_must_activate_the_matching_service() -> None:
    socket = "/etc/systemd/system/home-warden-nginx.socket"
    assert bash(f'hw_deploy_socket_service_ok "{socket}" ""').returncode == 0
    assert bash(f'hw_deploy_socket_service_ok "{socket}" home-warden-nginx.service').returncode == 0
    assert bash(f'hw_deploy_socket_service_ok "{socket}" ssh.service').returncode != 0


def test_start_development_refresh_runs_the_real_deploy_hook(tmp_path: Path) -> None:
    # Helpers stub scripts/deploy, and the other tests here stub setup-service.
    # This run is the pair: start-development --refresh must exec this checkout's
    # scripts/deploy, which must exec the real setup-service. An isolated HOME
    # has no host pin, so setup-service stops after resolving HEAD against the
    # readonly repo_dir and never touches the live host.
    start_development = _start_development()
    if start_development is None:
        pytest.skip("start-development that runs scripts/deploy is not available")

    consumer = Path(os.path.realpath(tmp_path)) / "consumer"
    home = Path(os.path.realpath(tmp_path)) / "home"
    stub_bin = Path(os.path.realpath(tmp_path)) / "bin"
    consumer.mkdir()
    home.mkdir()
    stub_bin.mkdir()
    (consumer / ".github").mkdir()
    (consumer / ".github" / "stacking-tool").write_text((ROOT / ".github" / "stacking-tool").read_text())
    shutil.copytree(ROOT / "scripts", consumer / "scripts")
    gh = stub_bin / "gh"
    gh.write_text("#!/usr/bin/env bash\ncase \" $* \" in\n  *' pr list '*) printf 'NOT_FOUND\\n' ;;\nesac\nexit 0\n")
    gh.chmod(0o755)

    git_id = [
        "-c",
        "user.name=Example",
        "-c",
        "user.email=ops@example.com",
        "-c",
        "commit.gpgsign=false",
    ]
    subprocess.run(["git", "-C", str(consumer), "init", "--quiet", "--initial-branch=main"], check=True)
    subprocess.run(
        ["git", "-C", str(consumer), "remote", "add", "origin", "https://github.com/example/consumer.git"],
        check=True,
    )
    subprocess.run(["git", "-C", str(consumer), "add", ".github", "scripts"], check=True)
    subprocess.run(
        ["git", "-C", str(consumer), *git_id, "commit", "--quiet", "-m", "deploy hook"],
        check=True,
    )
    origin = Path(str(consumer) + ".origin.git")
    subprocess.run(["git", "clone", "--quiet", "--bare", str(consumer), str(origin)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(consumer),
            "config",
            f"url.{origin}.insteadOf",
            "https://github.com/example/consumer.git",
        ],
        check=True,
    )
    deploy_mode = subprocess.run(
        ["git", "-C", str(consumer), "ls-tree", "HEAD", "scripts/deploy"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert deploy_mode.startswith("100755 blob ")

    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": f"{stub_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        "XDG_CONFIG_HOME": str(home / ".config"),
    }
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    result = subprocess.run(
        ["bash", str(start_development), "--refresh"],
        cwd=consumer,
        capture_output=True,
        text=True,
        timeout=90,
        env=env,
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Running scripts/deploy to apply any updates..." in output, output
    assert "Running setup-service to apply any updates..." not in output, output
    assert "readonly variable" not in output, output
    assert "ERROR: home-warden has no designated host yet." in output, output
    assert "ERROR: REFRESH_DEPLOY_FAILED" in output, output
    assert "entry=scripts/deploy exit=2" in output, output
    assert result.returncode == 1, output


def test_stdio_paths_accept_journal_destinations_only() -> None:
    assert bash("hw_deploy_stdio_path_ok journal").returncode == 0
    assert bash("hw_deploy_stdio_path_ok inherit").returncode == 0
    assert bash('hw_deploy_stdio_path_ok "append:/tmp/web.log"').returncode != 0
    assert bash('hw_deploy_stdio_path_ok "append:/etc/sudoers"').returncode != 0


def test_unit_deps_pin_generated_requires_wants_and_after(tmp_path: Path) -> None:
    healthcheck = _write(
        tmp_path / "healthcheck-deps.service",
        "[Unit]\nAfter=network-online.target home-warden-nginx.service\nWants=network-online.target\n"
        "[Service]\nUser=example-operator\nExecStart=/bin/true\n",
    )
    assert (
        bash(f'hw_deploy_unit_deps_ok "{healthcheck}" /etc/systemd/system/home-warden-healthcheck.service').returncode
        == 0
    )
    extra = _write(
        tmp_path / "healthcheck-extra-deps.service",
        healthcheck.read_text().replace(
            "Wants=network-online.target\n",
            "Wants=network-online.target\nRequires=sshd.service\n",
        ),
    )
    assert bash(f'hw_deploy_unit_deps_ok "{extra}" /etc/systemd/system/home-warden-healthcheck.service').returncode != 0
    nginx = _write(
        tmp_path / "nginx-deps.service",
        "[Unit]\nRequires=home-warden-nginx.socket\nAfter=network.target home-warden-nginx.socket\n",
    )
    assert bash(f'hw_deploy_unit_deps_ok "{nginx}" /etc/systemd/system/home-warden-nginx.service').returncode == 0
    earlier = _write(
        tmp_path / "nginx-earlier-requires.service",
        "[Unit]\nRequires=sshd.service\nRequires=home-warden-nginx.socket\n"
        "After=network.target home-warden-nginx.socket\n",
    )
    assert bash(f'hw_deploy_unit_deps_ok "{earlier}" /etc/systemd/system/home-warden-nginx.service').returncode != 0
    reload_deps = _write(
        tmp_path / "reload-deps.service",
        "[Unit]\nAfter=home-warden-nginx.service\n",
    )
    reload_deps_ok = bash(f'hw_deploy_unit_deps_ok "{reload_deps}" /etc/systemd/system/home-warden-reload.service')
    assert reload_deps_ok.returncode == 0
    reload_requires = _write(
        tmp_path / "reload-requires.service",
        "[Unit]\nRequires=home-warden-nginx.socket\nAfter=home-warden-nginx.service\n",
    )
    assert (
        bash(f'hw_deploy_unit_deps_ok "{reload_requires}" /etc/systemd/system/home-warden-reload.service').returncode
        != 0
    )


def test_sudoers_grants_exactly_the_no_argument_deploy_helper() -> None:
    rendered = rendered_sudoers()
    command_lines = [
        line.strip() for line in rendered.splitlines() if line.strip() and not line.strip().startswith("#")
    ]
    assert command_lines == [f'example-operator ALL=(root) NOPASSWD: {DEPLOY_HELPER} ""']
    helper = HELPER_SOURCE.read_text()
    assert helper.index("if [[ $# -ne 0 ]]; then") < helper.index("if ((EUID != 0)); then")
    assert "hw_deploy_logrotate_file_ok" in helper
    assert "hw_deploy_timer_path_unit_ok" in helper
    assert "hw_deploy_environment_value" in helper
    assert "hw_deploy_nginx_restart_needed" in helper
    assert "hw_deploy_nginx_activation_matches" in helper
    assert "hw_deploy_unit_keys_ok" in helper
    assert "hw_deploy_unit_sandbox_ok" in helper
    assert "hw_deploy_nginx_include_readable" in helper
    assert "home-warden-deploy.lock" in helper
    assert "home-warden-nginx-activation" in helper
    assert 'sha256sum "${snapshot_dir}/nginx.dump"' in helper
    assert "apply_grant_metadata" in helper
    assert "apply_grant_tree" in helper
    assert "os.O_NOFOLLOW" in helper
    assert "os.fchown" in helper
    assert 'freeze_nginx_path "${plan_scratch_dir}"' not in helper
    assert "@@STAGE_PATH_FILE@@" in helper
    assert "marker_value scratch_dir" in helper
    assert "plan scratch dir does not match the install marker" in helper
    assert "mapfile" not in helper
    assert "load_plan" in helper
    assert "plan owner is not the account whose home was installed" in helper
    assert "refusing symlink or unsafe" in helper
    assert "hw_deploy_cert_tree_ok" in helper
    assert "hw_deploy_copy_regular" in helper
    assert "umask 022" in helper
    assert "require_staged_identity" in helper
    assert "check_staged_list_line" in helper
    assert "Validate the whole snapshot before the first install or removal." in helper
    stage = STAGE_LIB.read_text()
    assert "UnsetEnvironment" in stage
    assert 'if [[ "${directive}" == "access_log" && "${path}" == "off" ]]; then' in stage
    assert "require_logrotate_file" in helper
    assert "hw_deploy_logrotate_file_ok" in helper
    assert "thaw_immutable_path" in helper
    assert "could not thaw frozen nginx path" in helper
    assert "grant_owner_write_paths" in helper
    assert 'if [[ "${plan_service_user}" == "${plan_owner}" ]]; then' in helper
    assert helper.index("grant_owner_write_paths") < helper.index("grant_service_access()")
    grant_owner = helper.split("grant_owner_write_paths() {", 1)[1].split("grant_service_access() {", 1)[0]
    assert "os.O_NOFOLLOW" in grant_owner
    assert "os.fchown" in grant_owner
    assert "os.fchmod" in grant_owner
    assert "os.chown(path" not in grant_owner
    assert "follow_symlinks=False" not in grant_owner
    assert "refusing nginx load_module" in helper
    assert "hw_deploy_nginx_module_ok" in helper
    assert "hw_deploy_nginx_reload_config_ok" in (ROOT / "scripts" / "nginx-test-and-reload").read_text()
    assert "hw_deploy_root_unit_env_ok" in helper
    assert "hw_deploy_socket_service_ok" in helper
    assert "hw_deploy_environment_single" in stage
    assert "hw_deploy_ip_literal_ok" in stage
    assert "ipaddress.ip_address" in stage
    assert "hw_deploy_routing_domains_ok" in stage
    assert "hw_deploy_sudoers_nopasswd_ok" in stage
    assert "hw_deploy_unit_assignments" in stage
    assert "hw_deploy_unit_path_tokens" in stage
    assert "fastcgi_cache_path" in stage
    assert "hw_deploy_nginx_glob_matches" in helper
    assert "compgen -G" not in helper
    assert "freeze_nginx_written_path" in helper
    assert helper.index("stage_frozen=1") < helper.index('chattr +i "${stage_dir}"')
    assert helper.index("thaw_nginx_scan\n  thaw_stage\n  thaw_frozen_ledger") > 0
    pdns_unit = (ROOT / "etc" / "systemd" / "home-warden-pdns-reload.service").read_text()
    assert "Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" in pdns_unit
    assert "Environment=PATH=" in pdns_unit
    assert all(".local/bin" not in line for line in pdns_unit.splitlines() if line.startswith("Environment=PATH="))
    pdns_reload = (ROOT / "scripts" / "pdns-test-and-reload").read_text()
    assert 'env "PATH=${owner_path}"' in pdns_reload
    assert "python3 -I -c" in pdns_reload
    assert "PWD}/scripts/dns-zones-yaml-check" in pdns_reload
    nginx_reload = (ROOT / "scripts" / "nginx-test-and-reload").read_text()
    assert "setpriv --reuid" in nginx_reload
    assert "--ambient-caps +net_bind_service" in nginx_reload
    assert "freeze_reload_scan" not in nginx_reload
    assert "chattr" not in nginx_reload
    assert 'validate_conf="$(snapshot_reload_config)"' not in nginx_reload
    assert 'validate_conf="${reload_snapshot}${home_nginx_conf}"' in nginx_reload
    assert 'handle.write(source.encode() + b"\\0")' in nginx_reload
    assert 'snapshot_path(source) + ".orig"' not in nginx_reload
    assert "orig_path(source)" in nginx_reload
    assert "copy_snapshot_bytes(snapshot_path(source), orig_path(source))" in nginx_reload
    assert "copy_regular(source, orig_path(source))" not in nginx_reload
    assert '["runuser", "--user", owner, "--", "python3", "-I", "-c", reader, src]' in nginx_reload
    assert "copy_regular_as_operator(source, snapshot_path(source))" in nginx_reload
    assert "test -r" not in nginx_reload
    assert "A quote or # starts a quoted token or a comment only at a token boundary." in nginx_reload
    assert "next_nginx_token" in nginx_reload
    assert "skip_ws_and_comments" not in nginx_reload
    assert "must_snapshot.add(live_conf)" in nginx_reload
    assert "snapshot_read_path" in nginx_reload
    assert "copy_snapshot_bytes(rewritten, dest)" in nginx_reload
    assert "leave_distro_live" in nginx_reload
    assert "glob_stays_live" in nginx_reload
    assert "snapshot_module" in nginx_reload
    assert "hw_deploy_root_controlled_ok" in nginx_reload
    assert "grep -Fxq" not in nginx_reload
    assert "os.symlink(source, dest)" in nginx_reload
    assert "os.path.realpath(dest) != source" in nginx_reload
    assert "os.chmod(path, 0o640)" not in nginx_reload
    assert "grant_operator_snapshot_access" in nginx_reload
    assert "system.posix_acl_access" in nginx_reload
    assert "os.chown(path, owner_uid, -1)" not in nginx_reload
    assert "snapshot alias is missing" in nginx_reload
    assert "refusing nginx include without a snapshot copy" in nginx_reload
    assert "HOME_WARDEN_NGINX_VALIDATE_ONLY:-" in nginx_reload
    preview_helper = (ROOT / "scripts" / "nginx-test-candidate").read_text()
    assert "HOME_WARDEN_NGINX_VALIDATE_ONLY=1" in preview_helper
    assert 'exec "${reload_script}"' in preview_helper
    assert "nginx -t -c" not in preview_helper
    assert "@@RELOAD_SCRIPT@@" in preview_helper
    assert "awk 'NR == 1 { print $1; exit }'" in helper
    assert 'snap_link="${reload_snapshot}${path}"' in nginx_reload
    assert nginx_reload.index("snapshot_reload_config") < nginx_reload.index(
        'if ! hw_deploy_nginx_reload_config_ok "${validate_conf}" "${scratch_dir}"; then'
    )
    assert nginx_reload.index(
        'if ! hw_deploy_nginx_reload_config_ok "${validate_conf}" "${scratch_dir}"; then'
    ) < nginx_reload.index("--ambient-caps +net_bind_service")
    reload_unit_text = (ROOT / "etc" / "systemd" / "home-warden-reload.service").read_text()
    assert "Requires=home-warden-nginx.socket" not in reload_unit_text
    assert "TimeoutStartSec=12min" in reload_unit_text
    assert 'exec {reload_lock_fd}<"${lock_file}"' in nginx_reload
    assert 'flock --exclusive --timeout "${timeout}"' in nginx_reload
    assert "nginx preview cannot run while a deploy is in progress" in nginx_reload
    assert 'handle.write(path.encode() + b"\\0" + target.encode() + b"\\0")' in nginx_reload
    assert "snapshot_alias_target" in nginx_reload
    assert 'runuser -u "${owner}" -- nginx "$@"' not in nginx_reload
    assert nginx_reload.index("hw_fix_nginx_pid_ownership") < nginx_reload.index("nginx -t -c")
    fingerprint = (ROOT / "scripts" / "lib" / "config-fingerprint").read_text()
    assert 'runuser -u "${HW_STATE_OWNER}" -- tee' in fingerprint
    assert 'chown "${HW_STATE_OWNER}"' not in fingerprint
    reload_unit = (ROOT / "etc" / "systemd" / "home-warden-reload.service").read_text()
    assert "ExecStart=/usr/local/libexec/home-warden/nginx-test-and-reload" in reload_unit
    assert "home-warden-deploy-frozen" in helper
    assert 'install -o root -g root -m 600 "${copy_tmp}" "${dest}"' in helper
    assert 'rm -f -- "${dest}"' in helper
    assert "freeze_nginx_glob" in helper
    assert "A missing literal directory can appear after the scan." in helper
    assert "freeze_nginx_glob_tree" not in helper
    assert "find -P" not in helper
    assert "os.walk(scratch_dir" not in helper
    assert helper.count("refusing nginx input the operator cannot read") >= 2
    assert "payload = read_as_operator(source)" in helper
    assert "operator_can_read" not in helper
    assert "hw_deploy_root_controlled_alias_ok" in helper
    assert "refusing nginx include that can change after the scan" in helper
    assert "refusing nginx load_module that can change after the scan" in helper
    assert "\"${path}\" != *'$'*" in helper
    assert '"${path}" != data:*' in helper
    assert "journalctl --unit=home-warden-nginx.service --lines 20" in helper
    assert "systemctl --no-pager --full status home-warden-nginx.socket" in helper
    assert "ledger_present=1" in helper
    assert helper.index("ledger_present=1") < helper.index("\nthaw_frozen_ledger\n")
    assert "if ((ledger_present)) || stage_is_immutable; then" in helper
    assert "plan service account does not match the install marker" in helper
    setup = SETUP_SERVICE.read_text()
    assert "nginx-conf-statements" in setup
    certbot_unit = (ROOT / "etc" / "systemd" / "home-warden-certbot.service").read_text()
    heal_unit = (ROOT / "etc" / "systemd" / "home-warden-catalog-heal.service").read_text()
    assert "OnSuccess=home-warden-reload.service" in certbot_unit
    assert "ExecStartPost=" not in certbot_unit
    assert "OnSuccess=home-warden-reload.service" in heal_unit
    assert "OnFailure=home-warden-reload.service" in heal_unit
    assert "ExecStopPost=" not in heal_unit
    assert "install_reload_scripts" in setup
    assert "require_installed_reload_scripts" in setup
    assert "deploy_helper_nopasswd" in setup
    assert 'sudo -n -l "${deploy_helper_dest}"' not in setup
    assert "service_user=${service_user}" in setup
    assert "pdns_zones_yaml=${pdns_zones_yaml}" in setup
    assert "could not clear a leftover immutable deploy stage" in setup
    assert "refusing a command in" in helper
    assert "run_nginx_dump" in helper
    assert 'chmod 644 "${dest}"' not in helper
    assert "chattr +i" in helper
    assert "nginx config changed after the staged drop-ins were rendered" in helper
    assert "home-warden-deploy-pending" in helper
    assert "is not a locked system account" in helper
    setup = SETUP_SERVICE.read_text()
    assert "is not a locked system account" in setup
    assert setup.index("run_on_deploy || on_deploy_rc=$?") < setup.index(
        '>"${scratch_dir}/on-deploy-activation-pending"'
    )
    assert setup.index('>"${scratch_dir}/on-deploy-activation-pending"') < setup.index("validate_nginx_config\n")
    assert "hw_deploy_on_deploy_activation_needed" in setup
    assert 'realpath --canonicalize-missing "${scratch_dir}"' in setup
    assert 'realpath --canonicalize-missing "${conf_dir}"' in setup
    assert 'realpath --canonicalize-missing "${resolved}"' in setup
    assert 'remove_generated_dropin "${resolved_dropin_dest}"' in setup
    assert 'remove_generated_dropin "${pdns_dropin_dest}"' in setup
    assert "nginx_dump_sha256=${nginx_dump_sha256}" in setup
    assert 'deploy_helper_dest="${installed_host_guard_dir}/setup-service-apply"' in setup
    assert 'repo_dir="$(cd "${script_dir}/.." && pwd -P)"' in setup
    assert 'owner_gid="$(id -g "${owner}")"' in setup
    assert 'for path in "${installed_host_guard}" "${installed_nginx_pid_lib}"; do' in setup
    assert 'path="$(dirname -- "${plan_home_nginx_conf}")/${path}"' in helper
    assert "s|@@DEPLOY_HELPER@@|${deploy_helper_dest}|g" in setup
    assert "home-warden-deploy.lock" in setup
    assert "acquire_deploy_lock" in setup
    assert "release_deploy_lock" in setup
    assert "flock --exclusive --timeout 60" in setup
    assert "install_deploy_lock" in setup
    nginx_pid = (ROOT / "scripts" / "lib" / "nginx-pid").read_text()
    assert "os.fchown" in nginx_pid
    assert "sudo python3 -I" in nginx_pid
    assert "stage_dir=${stage_dir}" in setup
    assert 'rm -f -- "${scratch_dir}/on-deploy-activation-pending"' in setup
    assert "hw_deploy_unit_deps_ok" in helper
    assert "protect_unit_environment_files" in helper
    assert helper.index('protect_unit_environment_files "${tmp}" "${rewritten}"') < helper.index(
        'install -o root -g root -m 644 "${tmp}" "${dest}"'
    )
    assert '"setpriv"' in helper
    assert "+net_bind_service" in helper
    assert 'runuser", "-u", owner' not in helper
    assert "printf '%s\\0' \"${path}\"" in helper
    assert "thaw_grant_conf" in helper
    assert "(mode & ~0o070) | 0o010" in helper
    assert "client_pki_store" in helper
    assert "nginx pid path is missing or outside scratch" in helper
    pid_repair = (
        'hw_fix_nginx_pid_ownership "${plan_scratch_dir}" "${plan_owner}" "${plan_service_group}" "${pid_file}"'
    )
    assert pid_repair in helper
    assert "freeze_nginx_default_write_paths" in helper
    assert "freeze_nginx_write_destination" in helper
    assert "record_nginx_write_path" in helper
    assert helper.index("refuse_nginx_default_temp_symlink\n  freeze_nginx_default_write_paths") < helper.index(
        'dump="$(run_nginx_dump)"'
    )
    assert helper.index("freeze_nginx_default_write_paths\n  # nginx -T opens the pid path") < helper.index(
        'dump="$(run_nginx_dump)"'
    )
    assert helper.index('dump="$(run_nginx_dump)"') < helper.index(f"thaw_nginx_scan\n  {pid_repair}")
    assert 'freeze_nginx_path "$(dirname -- "${path}")"' in helper
    assert "home-warden-deploy-transaction.lock" in setup
    assert "home-warden-deploy-frozen" in setup
    assert "recover_leftover_frozen_deploy" in setup
    assert setup.index("recover_leftover_frozen_deploy\n  prepare_scratch") > 0
    assert setup.index("install_deploy_lock\n    acquire_deploy_transaction_lock") < setup.index(
        "    install_privileged_slice\n"
    )
    assert 'if ((dry_run)) || [[ "${service_user}" == "${owner}" ]]; then' in setup
    assert "flock --exclusive --timeout 600" in setup
    assert "chmod 660" in setup
    assert "pending=1" in helper
    assert "if flag resolved_dropin_changed; then" in helper
    assert 'command="${command//\\"/}"' in stage
    assert "raise SystemExit(2)" in helper
    assert 'log "FAIL: dns-zones-yaml-check is missing" >&2' in pdns_reload
    assert "A literal leaf such as sites/*/site.conf" in helper
    assert 'os.open("/", os.O_RDONLY | os.O_DIRECTORY)' in helper


def _reload_snapshot_namespace() -> dict[str, Any]:
    text = (ROOT / "scripts" / "nginx-test-and-reload").read_text()
    start = text.index("\ndef under(")
    end = text.index("\nscanned = []\n")
    namespace: dict[str, Any] = {
        "glob": __import__("glob"),
        "fnmatch": __import__("fnmatch"),
        "os": os,
        "stat": __import__("stat"),
        "must_snapshot": set(),
        "scratch_dir": "/scratch",
    }
    exec(text[start:end], namespace)
    return namespace


def _snapshot_call(namespace: dict[str, Any], name: str, *args: object) -> Any:
    function = cast(Callable[..., Any], namespace[name])
    return function(*args)


def test_reload_tokenizer_keeps_a_mid_token_brace_and_scans_past_delimiters() -> None:
    namespace = _reload_snapshot_namespace()
    text = "include /home/example-operator/a}b;\nload_module modules/ngx_http_mod.so;\n"
    tokens = _snapshot_call(namespace, "include_tokens", text)
    assert tokens == ["/home/example-operator/a}b"]
    word, _start, end = _snapshot_call(namespace, "next_nginx_token", "};", 0)
    assert word == "}"
    assert end == 1
    comments = "# one\n" * 1000 + "include later.conf;\n"
    assert _snapshot_call(namespace, "include_tokens", comments) == ["later.conf"]
    braced = "# before\n}\ninclude after.conf;\n"
    assert _snapshot_call(namespace, "include_tokens", braced) == ["after.conf"]
    argument = "log_format include '$remote_addr';\n"
    assert _snapshot_call(namespace, "include_tokens", argument) == []


def test_reload_rewrite_leaves_include_used_as_an_argument() -> None:
    text = (ROOT / "scripts" / "nginx-test-and-reload").read_text()
    base = _reload_snapshot_namespace()
    start = text.index("\ndef quote_path(")
    end = text.index("\nfor source in sorted(copied):")

    def unexpected(_token: str) -> str:
        raise AssertionError("a directive argument was rewritten")

    namespace: dict[str, Any] = {
        "keep_path_directive": base["keep_path_directive"],
        "next_nginx_token": base["next_nginx_token"],
        "snapshot_include": unexpected,
        "snapshot_module": unexpected,
        "snapshot_read_path": lambda _token: None,
    }
    exec(text[start:end], namespace)
    rewrite = cast(Callable[[str], str], namespace["rewrite_includes"])
    original = "log_format include '$remote_addr';\n"
    assert rewrite(original) == original
    namespace["snapshot_include"] = lambda token: "/snap" + token
    rewritten = rewrite("include /etc/nginx/mime.types;\n")
    assert rewritten == 'include "/snap/etc/nginx/mime.types";\n'


def test_reload_module_scan_ignores_load_module_used_as_an_argument(tmp_path: Path) -> None:
    namespace = _reload_snapshot_namespace()
    snippet = tmp_path / "site.conf"
    snippet.write_text("log_format load_module 'relative.so';\n")
    assert _snapshot_call(namespace, "load_modules_pinned", str(snippet)) is True


def test_reload_distro_file_with_a_relative_read_path_is_not_left_live(tmp_path: Path) -> None:
    namespace = _reload_snapshot_namespace()
    snippet = tmp_path / "site.conf"
    snippet.write_text("ssl_certificate certs/site.pem;\n")
    assert _snapshot_call(namespace, "distro_file_paths_absolute", str(snippet)) is False
    snippet.write_text("ssl_certificate /etc/nginx/certs/site.pem;\ninclude extra.conf;\n")
    assert _snapshot_call(namespace, "distro_file_paths_absolute", str(snippet)) is False
    snippet.write_text("ssl_certificate /etc/nginx/certs/site.pem;\ninclude /etc/nginx/extra.conf;\n")
    assert _snapshot_call(namespace, "distro_file_paths_absolute", str(snippet)) is True
    snippet.write_text("log_format include 'relative.conf';\n")
    assert _snapshot_call(namespace, "distro_file_paths_absolute", str(snippet)) is True


def test_reload_glob_walk_refuses_an_empty_writable_directory(tmp_path: Path) -> None:
    namespace = _reload_snapshot_namespace()
    sites = tmp_path / "sites"
    empty = sites / "a"
    empty.mkdir(parents=True)
    namespace["root_controlled"] = lambda path: Path(path) != empty
    namespace["match_left_live"] = lambda _path: True
    namespace["leave_distro_live"] = lambda _path: True
    assert _snapshot_call(namespace, "glob_walk_live", str(sites), "*/*.conf") is False
    namespace["root_controlled"] = lambda _path: True
    assert _snapshot_call(namespace, "glob_walk_live", str(sites), "*/*.conf") is True


def test_literal_glob_leaf_freezes_the_containing_directory(tmp_path: Path) -> None:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("freeze_nginx_glob_at() {")
    end = helper.index("\n# refuse_nginx_module_load")
    sites = tmp_path / "sites" / "a"
    sites.mkdir(parents=True)
    frozen = tmp_path / "frozen"
    script = f"""
freeze_nginx_ancestors() {{ :; }}
freeze_nginx_path() {{ printf '%s\\n' "$1" >>"{frozen}"; }}
{helper[start:end]}
freeze_nginx_glob_at "{tmp_path / "sites"}" "*/site.conf"
"""
    result = subprocess.run(["bash", "-c", f"set -euo pipefail\n{script}"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert str(sites) in frozen.read_text().splitlines()


def test_glob_symlink_directory_freezes_an_empty_target(tmp_path: Path) -> None:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("freeze_nginx_glob_at() {")
    end = helper.index("\n# refuse_nginx_module_load")
    sites = tmp_path / "sites"
    target = tmp_path / "empty-target"
    sites.mkdir()
    target.mkdir()
    (sites / "a").symlink_to(target)
    frozen = tmp_path / "frozen"
    script = f"""
path_in_recorded_tree() {{ return 0; }}
hw_deploy_root_controlled_ok() {{ return 1; }}
freeze_nginx_ancestors() {{ :; }}
freeze_nginx_path() {{ printf '%s\\n' "$1" >>"{frozen}"; }}
{helper[start:end]}
freeze_nginx_glob_at "{sites}" "*/site.conf"
"""
    result = subprocess.run(["bash", "-c", f"set -euo pipefail\n{script}"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert str(target) in frozen.read_text().splitlines()


def test_glob_dirs_follow_an_empty_symlink_directory(tmp_path: Path) -> None:
    base = Path(os.path.realpath(tmp_path))
    sites = base / "sites"
    target = base / "empty-target"
    sites.mkdir()
    target.mkdir()
    (sites / "a").symlink_to(target)
    listed = bash(f"hw_deploy_nginx_glob_dirs '{sites}/*/site.conf'")
    assert listed.returncode == 0, listed.stderr
    paths = [part for part in listed.stdout.split("\0") if part]
    assert str(target) in paths


def test_snapshot_include_rewrites_a_live_alias_to_the_snapshot(tmp_path: Path) -> None:
    text = (ROOT / "scripts" / "nginx-test-and-reload").read_text()
    start = text.index("\ndef snapshot_include(")
    end = text.index("\ndef snapshot_module(")
    live = tmp_path / "alias.conf"
    snapshot = tmp_path / "snap" / "alias.conf"
    snapshot.parent.mkdir()
    target = tmp_path / "distro.conf"
    target.write_text("ok\n")
    live.symlink_to(target)
    snapshot.symlink_to(target)
    namespace: dict[str, Any] = {
        "leave_distro_live": lambda _path: True,
        "main_dir": str(tmp_path),
        "match_left_live": lambda _path: True,
        "must_snapshot": set(),
        "os": os,
        "snapshot_path": lambda path: str(snapshot) if path == str(live) else path,
        "copied": set(),
    }
    exec(text[start:end], namespace)
    rewrite = cast(Callable[[str], str | None], namespace["snapshot_include"])
    assert rewrite(str(live)) == str(snapshot)
    assert rewrite("alias.conf") == str(snapshot)
    namespace["match_left_live"] = lambda _path: False
    try:
        rewrite(str(tmp_path / "added-after-scan.conf"))
    except SystemExit as exc:
        assert "refusing nginx include without a snapshot copy" in str(exc)
    else:
        raise AssertionError("expected an include with no snapshot copy to be refused")


def test_snapshot_acl_grants_only_the_named_operator(tmp_path: Path) -> None:
    text = (ROOT / "scripts" / "nginx-test-and-reload").read_text()
    start = text.index("\ndef grant_operator_snapshot_access(")
    end = text.index("\ndef snapshot_path(")
    namespace: dict[str, Any] = {"os": os, "struct": __import__("struct")}
    exec(text[start:end], namespace)
    grant = cast(Callable[[str, int, bool], None], namespace["grant_operator_snapshot_access"])
    target = tmp_path / "site.conf"
    target.write_text("ok\n")
    target.chmod(0o600)
    if not hasattr(os, "setxattr"):
        return
    grant(str(target), os.getuid(), False)
    blob = os.getxattr(str(target), "system.posix_acl_access")
    assert blob
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode & 0o007 == 0


def test_nginx_write_file_refuses_a_symlinked_parent(tmp_path: Path) -> None:
    helper = HELPER_SOURCE.read_text()
    marker = 'python3 -I - "${parent}" "${path}" <<\'PY\'\n'
    start = helper.index(marker, helper.index("freeze_nginx_write_destination() {")) + len(marker)
    end = helper.index("\nPY\n", start)
    root = tmp_path.resolve()
    real_parent = root / "scratch" / "proxy_temp"
    real_parent.mkdir(parents=True)
    outside = root / "outside"
    outside.mkdir()
    linked = root / "scratch" / "alias"
    linked.symlink_to(real_parent)
    target = linked / "created"
    result = subprocess.run(
        ["python3", "-I", "-", str(linked), str(target)],
        input=helper[start:end],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert not (real_parent / "created").exists()
    assert not (outside / "created").exists()


def test_immutable_check_reads_only_the_first_lsattr_record(tmp_path: Path) -> None:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("path_is_immutable() {")
    end = helper.index("\nstage_is_immutable() {")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    target = tmp_path / "site.conf"
    target.write_text("ok\n")
    lsattr = bin_dir / "lsattr"
    script = f"""
set -euo pipefail
PATH="{bin_dir}:$PATH"
{helper[start:end]}
path_is_immutable "{target}"
"""
    # A newline in the recorded name makes lsattr print the rest of the name on
    # the next line. That remainder must not be read as the attribute field.
    lsattr.write_text(
        "#!/usr/bin/env bash\nprintf '%s\\n' '--------------e------- /recorded/site'\nprintf '%s\\n' 'withi.conf'\n"
    )
    lsattr.chmod(0o755)
    mutable = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert mutable.returncode != 0, mutable.stdout + mutable.stderr
    lsattr.write_text(
        "#!/usr/bin/env bash\nprintf '%s\\n' '----i---------e------- /recorded/site'\nprintf '%s\\n' 'with.conf'\n"
    )
    frozen = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert frozen.returncode == 0, frozen.stdout + frozen.stderr


def test_preview_helper_hands_the_marker_conf_to_the_reload_validator(tmp_path: Path) -> None:
    source = (ROOT / "scripts" / "nginx-test-candidate").read_text()
    assert "if ((EUID != 0)); then" in source
    scratch = tmp_path / "scratch"
    preview_dir = scratch / "web-ui-preview"
    preview_dir.mkdir(parents=True)
    preview_conf = preview_dir / "nginx.conf"
    preview_conf.write_text("events {}\n")
    marker = tmp_path / "preview-conf-path"
    marker.write_text(f"{preview_conf}\n")
    host_guard = tmp_path / "host-guard"
    host_guard.write_text(
        "hw_host_guard_enforce() { return 0; }\n"
        'hw_first_line() { IFS= read -r line <"$1" || true; printf \'%s\\n\' "${line}"; }\n'
    )
    record = tmp_path / "reload-env"
    reload_script = tmp_path / "nginx-test-and-reload"
    reload_script.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'printf \'%s\\n\' "${HOME_NGINX_CONF}" "${SCRATCH_DIR}" '
        f'"${{HOME_WARDEN_NGINX_VALIDATE_ONLY}}" >"{record}"\n'
    )
    reload_script.chmod(0o755)
    helper = tmp_path / "nginx-test-candidate"
    rendered = (
        source.replace("@@OWNER_HOME@@", str(tmp_path))
        .replace("@@HOST_GUARD_LIB@@", str(host_guard))
        .replace("@@PREVIEW_CONF_PATH_FILE@@", str(marker))
        .replace("@@RELOAD_SCRIPT@@", str(reload_script))
        .replace("if ((EUID != 0)); then", "if false; then")
    )
    helper.write_text(rendered)
    helper.chmod(0o755)
    result = subprocess.run(["bash", str(helper)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert record.read_text().splitlines() == [str(preview_conf), str(scratch), "1"]
    preview_conf.unlink()
    preview_conf.symlink_to(preview_dir / "other.conf")
    refused = subprocess.run(["bash", str(helper)], capture_output=True, text=True)
    assert refused.returncode == 2
    assert "conf not found" in refused.stderr


def test_thaw_fails_when_immutable_flags_cannot_be_read(tmp_path: Path) -> None:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("thaw_immutable_path() {")
    body_start = helper.index("import array\n", start)
    body_end = helper.index("\nPY\n", body_start)
    target = tmp_path / "frozen.conf"
    target.write_text("ok\n")
    script = (
        "import fcntl\n"
        "def _refuse(*_args, **_kwargs):\n"
        "    raise OSError('flags unreadable')\n"
        "fcntl.ioctl = _refuse\n" + helper[body_start:body_end]
    )
    result = subprocess.run(
        ["python3", "-I", "-c", script, str(target), "", ""],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2


def _confirm_running(
    tmp_path: Path,
    states: list[str],
    restarts: list[str],
    *,
    uid: str = "42 42",
    budget: str = "30",
    invocation: str = "inv-now",
    stamped_invocation: str = "",
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# report_nginx_not_staying_up")
    end = helper.index("\n# write_nginx_activation_stamp")
    sleep_log = tmp_path / "sleeps"
    phase_index = tmp_path / "phase-index"
    count_index = tmp_path / "count-index"
    stamp = tmp_path / "nginx-activation"
    phase_index.write_text("0\n")
    count_index.write_text("0\n")
    if stamped_invocation:
        stamp.write_text(f"commit=abc\ninvocation={stamped_invocation}\n")
    quoted_states = " ".join(shlex.quote(state) for state in states)
    quoted_restarts = " ".join(shlex.quote(restart) for restart in restarts)
    runner = tmp_path / "confirm-running"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "plan_service_user=svc\n"
        "plan_service_group=svc\n"
        "plan_scratch_dir=/tmp/scratch\n"
        f"nginx_activation_file={shlex.quote(str(stamp))}\n"
        f"export CONFIRM_RUNNING_BUDGET_SEC={shlex.quote(budget)}\n"
        f"phase_list=({quoted_states})\n"
        f"count_list=({quoted_restarts})\n"
        "_next_listed() {\n"
        '  local _list_name="$1"\n'
        '  local _index_file="$2"\n'
        "  local _i=0\n"
        "  local _n=0\n"
        "  local _pick=0\n"
        '  local -n _list="$_list_name"\n'
        '  _i="$(tr -d \'[:space:]\' < "$_index_file")"\n'
        '  _n="${#_list[@]}"\n'
        '  _pick="${_i}"\n'
        "  if ((_pick >= _n)); then\n"
        "    _pick=$((_n - 1))\n"
        "  fi\n"
        '  printf \'%s\\n\' "$((_i + 1))" >"$_index_file"\n'
        "  printf '%s\\n' \"${_list[_pick]}\"\n"
        "}\n"
        "sleep() {\n"
        f"  printf '%s\\n' \"$1\" >> {shlex.quote(str(sleep_log))}\n"
        "  SECONDS=$((SECONDS + 1))\n"
        "}\n"
        "id() { printf '%s\\n' 42; }\n"
        "getent() { printf '%s\\n' 'svc:x:42:'; }\n"
        f"ps() {{ printf '%s\\n' {shlex.quote(uid)}; }}\n"
        "hw_deploy_plan_get() {\n"
        '  local key="${2:-}"\n'
        '  local line=""\n'
        '  while IFS= read -r line || [[ -n "${line}" ]]; do\n'
        '    if [[ "${line}" == "${key}="* ]]; then\n'
        "      printf '%s\\n' \"${line#*=}\"\n"
        "      return 0\n"
        "    fi\n"
        '  done <"$1"\n'
        "  return 1\n"
        "}\n"
        "write_nginx_activation_stamp() { printf '%s\\n' stamped; }\n"
        "journalctl() { return 0; }\n"
        "systemctl() {\n"
        '  if [[ "$1" == "--no-pager" ]]; then\n'
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "is-active" ]]; then\n'
        f"    _next_listed phase_list {shlex.quote(str(phase_index))}\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "show" && "$2" == "--property=NRestarts" ]]; then\n'
        f"    _next_listed count_list {shlex.quote(str(count_index))}\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "show" && "$2" == "--property=MainPID" ]]; then\n'
        "    printf '%s\\n' 99\n"
        "    return 0\n"
        "  fi\n"
        '  if [[ "$1" == "show" && "$2" == "--property=InvocationID" ]]; then\n'
        f"    printf '%s\\n' {shlex.quote(invocation)}\n"
        "    return 0\n"
        "  fi\n"
        "  return 0\n"
        "}\n"
        f"{helper[start:end]}\n"
        "confirm_running\n"
    )
    runner.chmod(0o755)
    result = subprocess.run([str(runner)], capture_output=True, text=True, timeout=5)
    sleeps = sleep_log.read_text().splitlines() if sleep_log.is_file() else []
    return result, sleeps


def test_apply_units_does_not_reload_systemd_on_every_enable() -> None:
    helper = HELPER_SOURCE.read_text()
    start = helper.index("apply_units() {")
    end = helper.index("\nconfirm_running() {")
    block = helper[start:end]
    assert "systemctl daemon-reload" in block
    for line in block.splitlines():
        stripped = line.strip()
        if (
            stripped.startswith("systemctl enable")
            or stripped.startswith("systemctl disable")
            or stripped.startswith("systemctl mask")
        ):
            assert stripped.endswith("--no-reload") or " --no-reload " in stripped, stripped


def test_apply_units_restarts_the_web_ui_after_an_unfinished_apply() -> None:
    helper = HELPER_SOURCE.read_text()
    assert "web_ui_files_changed=1" in helper
    assert "((resume_pending_activation))" in helper
    assert 'cmp -s -- "${tmp}" "${dest}"' in helper
    assert 'cmp -s -- "${copy_tmp}" "${dest}"' in helper


def _protect_environment_harness(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Source the EnvironmentFile copier with root-only commands stubbed out."""
    helper = HELPER_SOURCE.read_text()
    start = helper.index("# record_web_ui_environment_files")
    end = helper.index("\ninstall_staged_files() {")
    protect_start = helper.index("# protect_unit_environment_files")
    protect_end = helper.index("\nfreeze_grant_paths() {")
    owner_home = tmp_path / "owner"
    config_dir = owner_home / ".config"
    protected = tmp_path / "protected"
    config_dir.mkdir(parents=True)
    protected.mkdir()
    runner = tmp_path / "protect-environment"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'source "{STAGE_LIB}"\n'
        f"owner_home={shlex.quote(str(owner_home))}\n"
        f"protected_environment_dir={shlex.quote(str(protected))}\n"
        "plan_owner=operator\n"
        "web_ui_files_changed=0\n"
        "web_ui_protected_environment_names=()\n"
        "install() {\n"
        "  local make_dir=0\n"
        "  while (($#)); do\n"
        '    case "$1" in\n'
        "      -d) make_dir=1; shift ;;\n"
        "      -o | -g | -m) shift 2 ;;\n"
        "      --) shift; break ;;\n"
        "      *) break ;;\n"
        "    esac\n"
        "  done\n"
        "  if ((make_dir)); then\n"
        '    mkdir -p -- "$@"\n'
        "    return 0\n"
        "  fi\n"
        '  cp -- "$1" "$2"\n'
        "}\n"
        "runuser() {\n"
        "  shift 2\n"
        '  if [[ "${1:-}" == "--" ]]; then\n'
        "    shift\n"
        "  fi\n"
        '  "$@"\n'
        "}\n"
        f"{helper[start:end]}\n"
        f"{helper[protect_start:protect_end]}\n"
        'record_web_ui_environment_files "$1"\n'
        'protect_unit_environment_files "$2" "$3"\n'
        'printf "changed=%s\\n" "${web_ui_files_changed}"\n'
    )
    runner.chmod(0o755)
    return runner, config_dir, protected


def test_a_shared_environment_file_refreshed_by_an_earlier_unit_marks_the_web_ui(tmp_path: Path) -> None:
    runner, config_dir, protected = _protect_environment_harness(tmp_path)
    certbot_env = config_dir / "home-warden-certbot.env"
    certbot_env.write_text("CERTBOT_CONFIG_DIR=/srv/certs\n")
    (protected / "home-warden-certbot.env").write_text("CERTBOT_CONFIG_DIR=/old/certs\n")
    web_unit = tmp_path / "home-warden.service"
    web_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    certbot_unit = tmp_path / "home-warden-certbot.service"
    certbot_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    rewritten = tmp_path / "rewritten"
    result = subprocess.run(
        [str(runner), str(web_unit), str(certbot_unit), str(rewritten)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "changed=1\n"
    assert (protected / "home-warden-certbot.env").read_text() == "CERTBOT_CONFIG_DIR=/srv/certs\n"


def test_an_unrelated_environment_file_does_not_mark_the_web_ui(tmp_path: Path) -> None:
    runner, config_dir, protected = _protect_environment_harness(tmp_path)
    certbot_env = config_dir / "home-warden-certbot.env"
    health_env = config_dir / "home-warden-healthcheck.env"
    certbot_env.write_text("CERTBOT_CONFIG_DIR=/srv/certs\n")
    health_env.write_text("HEALTHCHECK_URL=https://example.com\n")
    (protected / "home-warden-certbot.env").write_text("CERTBOT_CONFIG_DIR=/srv/certs\n")
    (protected / "home-warden-healthcheck.env").write_text("HEALTHCHECK_URL=https://old.example.com\n")
    web_unit = tmp_path / "home-warden.service"
    web_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    health_unit = tmp_path / "home-warden-healthcheck.service"
    health_unit.write_text(f"EnvironmentFile=-{health_env}\n")
    rewritten = tmp_path / "rewritten"
    result = subprocess.run(
        [str(runner), str(web_unit), str(health_unit), str(rewritten)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "changed=0\n"


def test_removing_a_shared_optional_environment_file_marks_the_web_ui(tmp_path: Path) -> None:
    runner, config_dir, protected = _protect_environment_harness(tmp_path)
    certbot_env = config_dir / "home-warden-certbot.env"
    (protected / "home-warden-certbot.env").write_text("CERTBOT_CONFIG_DIR=/old/certs\n")
    web_unit = tmp_path / "home-warden.service"
    web_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    certbot_unit = tmp_path / "home-warden-certbot.service"
    certbot_unit.write_text(f"EnvironmentFile=-{certbot_env}\n")
    rewritten = tmp_path / "rewritten"
    result = subprocess.run(
        [str(runner), str(web_unit), str(certbot_unit), str(rewritten)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "changed=1\n"
    assert not (protected / "home-warden-certbot.env").exists()


def test_confirm_running_accepts_an_already_active_nginx_without_sleeping(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, ["active"], ["0"], invocation="inv-now", stamped_invocation="inv-now")
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps == []


def test_confirm_running_waits_for_a_new_invocation_to_stay_up(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, ["active"], ["0"], invocation="inv-new")
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps == ["0.2"] * 10


def test_confirm_running_accepts_a_new_invocation_when_the_budget_equals_the_settle(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, ["active"], ["0"], invocation="inv-new", budget="10")
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps
    assert set(sleeps) == {"0.2"}


def test_confirm_running_polls_while_nginx_is_activating_and_then_accepts_it(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(
        tmp_path,
        ["activating", "active"],
        ["0"],
        invocation="inv-now",
        stamped_invocation="inv-now",
    )
    assert result.returncode == 0, result.stderr
    assert "home-warden-nginx.service is up" in result.stdout
    assert sleeps == ["0.2"]


def test_confirm_running_fails_at_once_when_nginx_is_inactive(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, ["inactive"], ["0"])
    assert result.returncode == 1
    assert "is not staying up" in result.stderr
    assert "state=inactive" in result.stderr
    assert sleeps == []


def test_confirm_running_fails_at_once_when_nginx_restarts(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, ["active"], ["0", "1"])
    assert result.returncode == 1
    assert "restarts 0->1" in result.stderr
    assert sleeps == []


def test_confirm_running_fails_at_once_when_the_master_uid_is_wrong(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, ["active"], ["0"], uid="7 7")
    assert result.returncode == 1
    assert "nginx master runs as 7:7, expected 42:42" in result.stderr
    assert sleeps == []


def test_confirm_running_stops_polling_when_the_budget_runs_out(tmp_path: Path) -> None:
    result, sleeps = _confirm_running(tmp_path, ["activating"], ["0"], budget="10")
    assert result.returncode == 1
    assert "state=activating" in result.stderr
    assert sleeps == ["0.2"] * 10


@pytest.mark.parametrize("budget", ["0", "1", "9", "91", "1.5", "abc"])
def test_confirm_running_rejects_a_budget_outside_10_to_90(tmp_path: Path, budget: str) -> None:
    result, sleeps = _confirm_running(tmp_path, ["active"], ["0"], budget=budget)
    assert result.returncode == 2
    assert "CONFIRM_RUNNING_BUDGET_SEC" in result.stderr
    assert sleeps == []


def test_pdns_missing_checker_diagnostic_goes_to_stderr(tmp_path: Path) -> None:
    script = (ROOT / "scripts" / "pdns-test-and-reload").read_text()
    start = script.index("zones_check_wrapper() {")
    end = script.index("\nrun_zones_check() {")
    runner = tmp_path / "run"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'script_dir="$1"\n'
        "log() { printf '%s\\n' \"$*\"; }\n"
        f"{script[start:end]}\n"
        "zones_check_wrapper\n"
    )
    runner.chmod(0o755)
    result = subprocess.run([str(runner), str(tmp_path)], capture_output=True, text=True, cwd=tmp_path)
    assert result.returncode != 0
    assert "dns-zones-yaml-check is missing" in result.stderr
    assert "dns-zones-yaml-check is missing" not in result.stdout


def _start_development() -> Path | None:
    roots: list[Path] = []
    configured = os.environ.get("REPOSITORY_HELPERS_DIR")
    if configured:
        roots.append(Path(configured))
    local = Path.home() / "work" / "ai" / "repository-helpers"
    if local not in roots:
        roots.append(local)
    for root in roots:
        script = root / "scripts" / "dev" / "start-development"
        if not script.is_file() or not os.access(script, os.X_OK):
            continue
        # CI's setup-tmp-layout pin can lag the helpers main that landed #1026.
        # An older start-development still refreshes, but it never execs scripts/deploy.
        if "sd_refresh_run_repo_deploy" in script.read_text():
            return script
    return None
