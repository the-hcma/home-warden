"""Offline checks for the unattended deploy slice (home-warden#395).

The sudoers fragment and the installed helper must name the same no-argument command.
The stage validators refuse destinations and names the helper must not install.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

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


def test_helper_pins_reload_commands_and_generated_dropins() -> None:
    helper = HELPER_SOURCE.read_text()
    assert "plan_repo_dir}/scripts/nginx-test-and-reload" in helper
    assert "plan_repo_dir}/scripts/pdns-test-and-reload" in helper
    assert "home-warden-catalog-heal.service" in helper
    assert "ExecStopPost" in helper
    assert "require_dropin_format" in helper
    assert "tiny-pki-key:${marker_client_pki_key_secret}" in helper
    assert "hw_deploy_nginx_each_statement" in helper
    assert "must stay under" in helper


def test_sudoers_grants_exactly_the_no_argument_deploy_helper() -> None:
    rendered = rendered_sudoers()
    command_lines = [
        line.strip() for line in rendered.splitlines() if line.strip() and not line.strip().startswith("#")
    ]
    assert command_lines == [f'example-operator ALL=(root) NOPASSWD: {DEPLOY_HELPER} ""']
    helper = HELPER_SOURCE.read_text()
    assert "if [[ $# -ne 0 ]]; then" in helper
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
    assert "require_logrotate_file" in helper
    assert "refusing nginx load_module" in helper
    assert "refusing a command in" in helper
    assert "mv -fT" in helper
    assert 'chmod 644 "${dest}"' not in helper
    assert "chattr +i" in helper
    assert "nginx config changed after the staged drop-ins were rendered" in helper
    assert "home-warden-deploy-pending" in helper
    assert "is not a locked system account" in helper
    setup = SETUP_SERVICE.read_text()
    assert "is not a locked system account" in setup
    assert setup.index("run_on_deploy || on_deploy_rc=$?") < setup.index("validate_nginx_config\n")
    assert 'realpath --canonicalize-missing "${scratch_dir}"' in setup
    assert 'realpath --canonicalize-missing "${conf_dir}"' in setup
    assert 'realpath --canonicalize-missing "${resolved}"' in setup
    assert 'remove_generated_dropin "${resolved_dropin_dest}"' in setup
    assert 'remove_generated_dropin "${pdns_dropin_dest}"' in setup
    assert "nginx_dump_sha256=${nginx_dump_sha256}" in setup
    assert 'deploy_helper_dest="${installed_host_guard_dir}/setup-service-apply"' in setup
    assert "s|@@DEPLOY_HELPER@@|${deploy_helper_dest}|g" in setup
    assert "stage_dir=${stage_dir}" in setup
