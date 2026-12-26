"""The web UI backend's systemd unit and the setup-service wiring that enables it only when `fqdn` is set (#280)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app.home_warden_config import BACKEND_LOOPBACK_HOST, BACKEND_LOOPBACK_PORT, load_config

# Settings the script and the Python loader must read alike: valid, padded, other quoting, nested, wrong type, broken.
CONFIGS = [
    'fqdn = "warden.example.com"\n',
    '# web UI\nfqdn = "warden.example.com"  # the name\n',
    'fqdn="warden.example.com"',
    "fqdn = 'warden.example.com'\n",
    'fqdn = "  warden.example.com  "\n',
    'fqdn = ""\n',
    'fqdn = "   "\n',
    "fqdn = 7\n",
    'fqdn = ["warden.example.com"]\n',
    '[web]\nfqdn = "warden.example.com"\n',
    'other = "x"\n',
    'fqdn = "unterminated\n',
    "",
]


LIB = Path(__file__).resolve().parents[2] / "scripts" / "lib" / "web-ui-config"


ON_DEPLOY = Path(__file__).resolve().parents[2] / "scripts" / "on-deploy"


REPO = Path(__file__).resolve().parents[2]


SETUP = Path(__file__).resolve().parents[2] / "scripts" / "setup-service"


UNIT = Path(__file__).resolve().parents[2] / "etc" / "systemd" / "home-warden.service"


def test_a_bundle_is_stale_when_an_input_cannot_be_inspected(tmp_path: Path) -> None:
    _web_tree(tmp_path)
    src = tmp_path / "web" / "src"
    src.chmod(0)
    try:
        if os.access(src, os.R_OK):
            pytest.skip("running as a user that can read a mode 0 directory")
        assert _stale(tmp_path)
    finally:
        src.chmod(0o755)


def test_a_bundle_is_stale_when_an_input_is_missing(tmp_path: Path) -> None:
    _web_tree(tmp_path)
    (tmp_path / "web" / "pnpm-lock.yaml").unlink()
    assert _stale(tmp_path)


def test_a_bundle_newer_than_every_input_is_current(tmp_path: Path) -> None:
    _web_tree(tmp_path)
    assert not _stale(tmp_path)


def test_the_check_runs_in_a_script_that_declares_repo_dir_readonly(tmp_path: Path) -> None:
    """setup-service and on-deploy both declare `readonly repo_dir` before they source the library. A `local repo_dir`
    inside the function then fails with `local: repo_dir: readonly variable` and the deploy hook dies."""
    _web_tree(tmp_path)
    function = _bash_function("hw_web_ui_bundle_stale")
    script = f'readonly repo_dir="{tmp_path}"\n{function}\nhw_web_ui_bundle_stale "${{repo_dir}}"\n'
    bash = shutil.which("bash")
    assert bash
    result = subprocess.run(
        [bash, "-c", script], capture_output=True, text=True, timeout=20, env=_isolated_git_env(tmp_path), check=False
    )
    assert "readonly variable" not in result.stderr, result.stderr
    assert result.returncode == 1, result.stderr  # a current bundle: not stale


@pytest.mark.parametrize("changed", ["web/src/app.ts", "web/build.mjs", "web/package.json", "web/pnpm-lock.yaml"])
def test_a_bundle_older_than_any_input_is_stale(tmp_path: Path, changed: str) -> None:
    _web_tree(tmp_path)
    os.utime(tmp_path / changed, (3_000_000, 3_000_000))
    assert _stale(tmp_path)


def test_a_bundle_stamped_with_the_checkout_head_is_current(tmp_path: Path) -> None:
    _stamped_git_tree(tmp_path)
    assert not _stale(tmp_path)


def test_a_backend_only_commit_makes_the_bundle_stale_so_the_stamp_is_refreshed(tmp_path: Path) -> None:
    _stamped_git_tree(tmp_path)
    _commit(tmp_path, "a commit that touches nothing under web/")
    assert _stale(tmp_path)


def test_a_bundle_with_no_commit_stamp_is_stale_in_a_git_checkout(tmp_path: Path) -> None:
    _stamped_git_tree(tmp_path)
    (tmp_path / "app" / "api" / "static" / "dist" / "commit-sha").unlink()
    assert _stale(tmp_path)


def test_a_bundle_stamped_with_another_commit_is_stale(tmp_path: Path) -> None:
    _stamped_git_tree(tmp_path)
    (tmp_path / "app" / "api" / "static" / "dist" / "commit-sha").write_text("deadbee\n")
    assert _stale(tmp_path)


def test_the_build_writes_the_stamp_the_check_compares_against() -> None:
    build = (REPO / "web" / "build.mjs").read_text()
    assert 'path.join(outdir, "commit-sha")' in build
    assert "writeFileSync" in build and "commitSha" in build
    assert "result.errors.length === 0" in build and "plugins: [commitStampPlugin]" in build
    assert "__COMMIT_SHA__: JSON.stringify(commitSha)" in build


def test_a_config_in_a_directory_that_cannot_be_searched_is_an_error_not_an_unset_fqdn(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    config = locked / "config.toml"
    config.write_text('fqdn = "warden.example.com"\n')
    locked.chmod(0)
    try:
        if os.access(locked, os.X_OK):
            pytest.skip("running as a user that can search a mode 0 directory")
        result = _run_fqdn(config, f"{_python3_dir(tmp_path)}{os.pathsep}/usr/bin:/bin")
    finally:
        locked.chmod(0o700)
    assert result.returncode != 0 and result.stdout == ""
    assert "cannot look at" in result.stderr


def test_a_config_that_exists_but_cannot_be_read_is_an_error_not_an_unset_fqdn(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('fqdn = "warden.example.com"\n')
    config.chmod(0)
    try:
        if os.access(config, os.R_OK):
            pytest.skip("running as a user that can read a mode 0 file")
        result = _run_fqdn(config, f"{_python3_dir(tmp_path)}{os.pathsep}/usr/bin:/bin")
    finally:
        config.chmod(0o600)
    assert result.returncode != 0
    assert "not a readable file" in result.stderr
    assert result.stdout == ""


def test_a_config_that_is_genuinely_absent_is_unset_not_an_error(tmp_path: Path) -> None:
    result = _run_fqdn(tmp_path / "nowhere" / "config.toml", f"{_python3_dir(tmp_path)}{os.pathsep}/usr/bin:/bin")
    assert result.returncode == 0 and result.stdout == ""


def test_a_directory_where_the_config_should_be_is_an_error(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.mkdir()
    result = _run_fqdn(config, f"{_python3_dir(tmp_path)}{os.pathsep}/usr/bin:/bin")
    assert result.returncode != 0 and result.stdout == ""


def test_a_dry_run_does_not_check_for_a_bundle_that_on_deploy_never_built() -> None:
    text = SETUP.read_text()
    after_hook = text[text.index("run_on_deploy || on_deploy_rc=$?") :]
    pattern = (
        r"if \(\(web_ui_enabled\)\) && \(\(dry_run\)\); then\n(?:.*\n){1,2}"
        r"\s+elif \(\(web_ui_enabled\)\) && hw_web_ui_bundle_stale"
    )
    assert re.search(pattern, after_hook)


def test_a_missing_interpreter_is_an_error_not_an_unset_fqdn(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('fqdn = "warden.example.com"\n')
    only_stat = tmp_path / "nobin"
    only_stat.mkdir()
    stat = shutil.which("stat")
    assert stat
    (only_stat / "stat").symlink_to(stat)  # the script looks at the file first; python3 is the one thing missing
    result = _run_fqdn(config, str(only_stat))
    assert result.returncode != 0
    assert result.stdout == ""
    assert "python3 not found" in result.stderr and "3.11" not in result.stderr


def test_a_missing_or_empty_bundle_is_stale(tmp_path: Path) -> None:
    assert _stale(tmp_path)
    bundle = _web_tree(tmp_path)
    bundle.write_text("")
    assert _stale(tmp_path)


def test_a_python_without_tomllib_names_that_cause(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('fqdn = "warden.example.com"\n')
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "tomllib.py").write_text('raise ImportError("no tomllib here")\n')
    script = f'{_bash_function("hw_web_ui_fqdn")}\nhw_web_ui_fqdn "{config}"\n'
    bash = shutil.which("bash")
    assert bash
    env = {"PATH": f"{_python3_dir(tmp_path)}{os.pathsep}/usr/bin:/bin", "HOME": str(tmp_path), "PYTHONPATH": str(shim)}
    result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=20, env=env, check=False)
    assert result.returncode != 0 and result.stdout == ""
    assert "3.11 or newer (tomllib)" in result.stderr


@pytest.mark.parametrize(
    ("deployed", "current", "built", "unchanged"),
    [
        ("abc", "abc", "0", True),
        ("abc", "abc", "1", False),
        ("abc", "def", "0", False),
        ("", "def", "0", False),
        ("", "", "0", False),
    ],
)
def test_a_rebuilt_bundle_is_a_change_even_at_an_unchanged_commit(
    deployed: str, current: str, built: str, unchanged: bool
) -> None:
    script = f'{_on_deploy_function("deploy_is_unchanged")}\ndeploy_is_unchanged "$1" "$2" "$3"\n'
    bash = shutil.which("bash")
    assert bash
    result = subprocess.run(
        [bash, "-c", script, "x", deployed, current, built], capture_output=True, text=True, timeout=20
    )
    assert (result.returncode == 0) is unchanged


def test_a_unit_that_is_disabled_but_still_running_is_stopped_when_the_web_ui_is_turned_off() -> None:
    helper = (SETUP.parent / "setup-service-apply").read_text()
    pattern = (
        r"elif systemctl is-enabled --quiet home-warden\.service 2>/dev/null \|\|\n"
        r"\s+systemctl is-active --quiet home-warden\.service 2>/dev/null"
    )
    assert re.search(pattern, helper)
    assert "systemctl disable --now home-warden.service --no-reload" in helper


def test_every_path_valued_environment_assignment_in_the_unit_is_quoted() -> None:
    lines = [line for line in UNIT.read_text().splitlines() if line.startswith("Environment=")]
    path_valued = [line for line in lines if "@@" in line or line.startswith("Environment=PATH")]
    assert path_valued
    for line in path_valued:
        assert re.fullmatch(r'Environment="[A-Z_]+=[^"]*"', line), line


def test_on_deploy_does_nothing_and_loads_no_library_when_the_bundle_is_current(tmp_path: Path) -> None:
    status, _, _, log = _build(tmp_path, fqdn=True, bundle="current", pnpm="builds", library=False)
    assert status == 1
    assert log.read_text() == ""


def test_on_deploy_does_nothing_and_loads_no_library_when_the_web_ui_is_off(tmp_path: Path) -> None:
    status, _, _, log = _build(tmp_path, fqdn=False, bundle="missing", pnpm="builds")
    assert status == 1
    assert log.read_text() == ""


def test_on_deploy_fails_clearly_when_repository_helpers_is_not_installed(tmp_path: Path) -> None:
    status, _, stderr, log = _build(tmp_path, fqdn=True, bundle="missing", pnpm="builds", library=False)
    assert status == 2 and "on-deploy-deps-bootstrap not found" in stderr
    assert "pnpm" not in log.read_text()


def test_on_deploy_fails_when_the_build_fails(tmp_path: Path) -> None:
    status, _, stderr, _ = _build(tmp_path, fqdn=True, bundle="missing", pnpm="fails")
    assert status == 2 and "the web UI build failed" in stderr


def test_on_deploy_fails_when_the_build_leaves_the_bundle_missing(tmp_path: Path) -> None:
    status, _, stderr, _ = _build(tmp_path, fqdn=True, bundle="missing", pnpm="idle")
    assert status == 2 and "still missing or old" in stderr


def test_on_deploy_installs_and_builds_a_missing_bundle_and_reports_a_change(tmp_path: Path) -> None:
    status, _, _, log = _build(tmp_path, fqdn=True, bundle="missing", pnpm="builds")
    assert status == 0
    assert log.read_text().splitlines() == ["load-library", "install web", "pnpm run build"]
    assert (tmp_path / "repo" / "app" / "api" / "static" / "dist" / "main.js").is_file()


@pytest.mark.parametrize(
    "path",
    ["/home/me/.config", "/home/me/my files/conf", "/srv/home-warden/conf/pki", "/home/a.b_c/d@e:f+g,h=i~j-k"],
)
def test_ordinary_paths_are_accepted_for_the_unit(path: str) -> None:
    assert _problem(path)[0] == 1


@pytest.mark.parametrize(
    "path", ["/home/a&b", "/home/a|b", "/home/a\\b", "/home/a%b", '/home/a"b', "/home/a$b", "/home/a\nb", ""]
)
def test_paths_that_sed_and_systemd_would_read_differently_are_refused(path: str) -> None:
    code, message = _problem(path)
    assert code == 0 and message


def test_setup_service_checks_for_uv_before_installing_the_web_unit() -> None:
    text = SETUP.read_text()
    assert re.search(r"if \(\(web_ui_enabled\)\); then\n(?:.*\n){1,40}?.*\.local/bin/uv", text)
    assert "ERROR: uv not found" in text


def test_setup_service_installs_and_starts_the_unit_only_when_the_web_ui_is_enabled() -> None:
    text = SETUP.read_text()
    assert "web_ui_enabled=0" in text
    assert re.search(r"if \(\(web_ui_enabled\)\); then\n\s+expand_unit .*home-warden\.service", text)
    helper = (SETUP.parent / "setup-service-apply").read_text()
    enable = (
        r"apply_web_ui_unit\(\) \{\n"
        r"(?:.*\n){1,12}?"
        r"\s+if flag web_ui_enabled; then\n"
        r"\s+systemctl enable home-warden\.service --no-reload\n"
        r"\s+# A retry after a failed apply can see the new unit already installed\.\n"
        r"\s+# Restart then too, or the previous process keeps the old unit and environment\.\n"
        r"\s+# A standalone on-deploy can record the new commit before this helper runs,\n"
        r"\s+# so the web stamp is what proves this process was started for that commit\.\n"
        r"\s+if \(\(web_ui_files_changed\)\) \|\| \(\(resume_pending_activation\)\) \|\| flag on_deploy_changed \|\|\n"
        r"\s+! systemctl is-active --quiet home-warden\.service; then\n"
        r"\s+web_restart_needed=1\n"
        r"\s+fi\n"
    )
    assert re.search(enable, helper)
    assert 'hw_deploy_nginx_activation_matches "${web_activation_file}"' in helper
    assert 'write_web_activation_stamp "${invocation_id}"' in helper
    assert "apply_web_ui_unit" in helper
    assert "systemctl disable --now home-warden.service --no-reload" in helper


def test_setup_service_reads_no_fqdn_from_a_missing_file(tmp_path: Path) -> None:
    assert _script_fqdn(tmp_path / "missing.toml") == ""


@pytest.mark.parametrize("text", CONFIGS)
def test_setup_service_reads_the_fqdn_exactly_as_the_backend_does(text: str, tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(text)
    assert _script_fqdn(config) == load_config(config).fqdn


def test_setup_service_refuses_to_install_the_unit_until_the_bundle_is_current_after_on_deploy() -> None:
    text = SETUP.read_text()
    after_hook = text[text.index("run_on_deploy || on_deploy_rc=$?") :]
    assert re.search(r'if \(\(web_ui_enabled\)\) && hw_web_ui_bundle_stale "\$\{repo_dir\}"; then\n', after_hook)
    assert "cd ${repo_dir}/web && pnpm install --frozen-lockfile && pnpm run build" in after_hook
    assert after_hook.index("hw_web_ui_bundle_stale") < after_hook.index("expand_unit")
    assert (
        "app/api/static/dist/main.js"
        not in text[: text.index("run_on_deploy || on_deploy_rc=$?")].split("check_prerequisites() {")[1]
    )


def test_setup_service_refuses_to_install_the_web_unit_with_an_unsafe_path_before_changing_anything() -> None:
    text = SETUP.read_text()
    block = text[text.index("local path_label path_value problem") :]
    block = block[: block.index("scripts/catalog-health-server")]
    for name in (
        "repo_dir",
        "HOME",
        "scratch_dir",
        "conf_dir",
        "home_warden_config_dir",
        "services_json",
        "pdns_zones_yaml",
        "client_pki_store",
    ):
        assert name in block
    assert "missing=1" in block


def test_setup_service_stops_instead_of_disabling_the_web_ui_when_it_cannot_read_the_config() -> None:
    text = SETUP.read_text()
    pattern = (
        r'if ! web_ui_fqdn_value="\$\(hw_web_ui_fqdn "\$\{home_warden_config_path\}"\)"; then\n\s+echo .*\n\s+exit 1'
    )
    assert re.search(pattern, text)


def test_the_executable_path_is_quoted_so_a_directory_with_a_space_still_starts() -> None:
    exec_lines = [line for line in UNIT.read_text().splitlines() if line.startswith("ExecStart=")]
    assert len(exec_lines) == 1
    assert re.fullmatch(r'ExecStart="[^"]*/scripts/catalog-health-server"', exec_lines[0])


def test_the_unit_and_setup_service_pass_the_resolved_paths_to_the_backend() -> None:
    unit = UNIT.read_text()
    for line in (
        'Environment="SERVICES_JSON_PATH=@@WEB_SERVICES_JSON_PATH@@"',
        'Environment="PDNS_ZONES_YAML=@@WEB_PDNS_ZONES_YAML@@"',
        'Environment="HOME_WARDEN_PKI_STORE=@@CLIENT_PKI_STORE@@"',
        'Environment="HOME_NGINX_CONF=@@HOME_NGINX_CONF@@"',
    ):
        assert line in unit
    setup = SETUP.read_text()
    assert "@@WEB_SERVICES_JSON_PATH@@|${services_json:-${default_services_json}}|g" in setup
    assert "@@WEB_PDNS_ZONES_YAML@@|${pdns_zones_yaml:-${default_pdns_zones_yaml}}|g" in setup


def test_the_unit_does_not_set_no_new_privileges_because_the_pam_login_needs_the_setgid_helper() -> None:
    directives = [line for line in UNIT.read_text().splitlines() if not line.lstrip().startswith("#")]
    assert not any(line.startswith("NoNewPrivileges") for line in directives)


def test_the_unit_names_no_group_so_the_owners_primary_group_is_used() -> None:
    directives = [line for line in UNIT.read_text().splitlines() if not line.lstrip().startswith("#")]
    assert "User=@@OWNER@@" in directives
    assert not any(line.startswith("Group=") for line in directives)


def test_the_unit_reads_the_same_config_directory_as_setup_service() -> None:
    assert 'Environment="XDG_CONFIG_HOME=@@XDG_CONFIG_HOME@@"' in UNIT.read_text()
    assert "@@XDG_CONFIG_HOME@@|${XDG_CONFIG_HOME:-${HOME}/.config}|g" in SETUP.read_text()


def test_the_unit_runs_the_loopback_backend_as_the_owner() -> None:
    text = UNIT.read_text()
    assert "User=@@OWNER@@" in text
    assert 'ExecStart="@@REPO_DIR@@/scripts/catalog-health-server"' in text
    assert f"HOME_WARDEN_LISTEN_HOST={BACKEND_LOOPBACK_HOST}" in text
    assert f"HOME_WARDEN_LISTEN_PORT={BACKEND_LOOPBACK_PORT}" in text
    assert "Restart=on-failure" in text
    assert "WantedBy=multi-user.target" in text


def test_unit_loads_the_certbot_env_file_so_the_inventory_agrees_with_cert_renewer() -> None:
    # CERTBOT_DOMAINS_FILE / CERTBOT_CONFIG_DIR overrides live in the file only cert-renewer's unit used to load.
    line = "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-certbot.env"
    certbot_unit = (REPO / "etc" / "systemd" / "home-warden-certbot.service").read_text().splitlines()

    assert line in certbot_unit
    assert line in UNIT.read_text().splitlines()


def test_unit_loads_the_rpz_feeds_env_file_so_freshness_matches_the_timer() -> None:
    # RPZ_ADS_PATH / RPZ_TIF_PATH live in a dedicated file both the web unit and infra-health load (#154).
    line = "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-rpz-feeds.env"
    infra_unit = (REPO / "etc" / "systemd" / "home-warden-infra-health.service").read_text().splitlines()

    assert line in infra_unit
    assert line in UNIT.read_text().splitlines()
    assert "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-infra-health.env" not in UNIT.read_text().splitlines()


def test_unit_loads_the_host_resources_env_file_so_the_limits_match_the_timer() -> None:
    # HOST_* limits of the host resource rows live in one file both units load (#443), so the page and the mail agree.
    line = "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-host-resources.env"
    infra_unit = (REPO / "etc" / "systemd" / "home-warden-infra-health.service").read_text().splitlines()

    assert line in infra_unit
    assert line in UNIT.read_text().splitlines()


def _bash_function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", LIB.read_text(), re.S | re.M)
    assert match, f"{name} not found in scripts/lib/web-ui-config"
    return match.group(0)


def _build(tmp_path: Path, *, fqdn: bool, bundle: str, pnpm: str, library: bool = True) -> tuple[int, str, str, Path]:
    """Run on-deploy's build_web_ui_bundle against a stub repository, stub pnpm and a stub shared library.

    bundle: "missing" or "current"; pnpm: "builds" (writes the bundle), "fails" or "idle" (succeeds, writes nothing).
    Returns (status, stdout, stderr, the call log)."""
    repo = tmp_path / "repo"
    (repo / "web" / "src").mkdir(parents=True)
    for rel in ("web/src/app.ts", "web/build.mjs", "web/package.json", "web/pnpm-lock.yaml"):
        (repo / rel).write_text("x\n")
        os.utime(repo / rel, (1_000_000, 1_000_000))
    bundle_path = repo / "app" / "api" / "static" / "dist" / "main.js"
    if bundle == "current":
        bundle_path.parent.mkdir(parents=True)
        bundle_path.write_text("bundle\n")
        os.utime(bundle_path, (2_000_000, 2_000_000))
    xdg = tmp_path / "xdg" / "home-warden"
    xdg.mkdir(parents=True)
    (xdg / "config.toml").write_text('fqdn = "warden.example.com"\n' if fqdn else 'fqdn = ""\n')
    log = tmp_path / "calls.log"
    log.write_text("")
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    pnpm_body = {
        "builds": f'mkdir -p "{bundle_path.parent}" && echo bundle > "{bundle_path}"',
        "fails": "exit 1",
        "idle": "exit 0",
    }[pnpm]
    (stubs / "pnpm").write_text(f'#!/bin/sh\necho "pnpm $*" >> "{log}"\n{pnpm_body}\n')
    (stubs / "pnpm").chmod(0o755)
    helpers = tmp_path / "rh"
    lib_dir = helpers / "scripts" / "lib"
    lib_dir.mkdir(parents=True)
    (lib_dir / "on-deploy-deps-bootstrap").write_text(
        f'on_deploy_deps_load_library() {{ echo "load-library" >> "{log}"; }}\n'
        f"on_deploy_deps_pnpm_modules_stale() {{ return 0; }}\n"
        f'on_deploy_deps_install_pnpm_frozen() {{ echo "install $2" >> "{log}"; }}\n'
    )
    home = tmp_path / "home"
    home.mkdir()
    script = "\n".join(
        [
            f'source "{LIB}"',
            _on_deploy_function("load_shared_deps"),
            _on_deploy_function("build_web_ui_bundle"),
            f'repo_dir="{repo}"',
            "build_web_ui_bundle",
            'echo "status=$?"',
        ]
    )
    env = {
        "PATH": f"{stubs}{os.pathsep}{_python3_dir(tmp_path)}{os.pathsep}/usr/bin:/bin",
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(tmp_path / "xdg"),
    }
    if library:
        env["REPOSITORY_HELPERS_DIR"] = str(helpers)
    bash = shutil.which("bash")
    assert bash
    result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=30, env=env, check=False)
    status = int(re.search(r"status=(\d+)", result.stdout).group(1))  # type: ignore[union-attr]
    return status, result.stdout, result.stderr, log


def _on_deploy_function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", ON_DEPLOY.read_text(), re.S | re.M)
    assert match, f"{name} not found in on-deploy"
    return match.group(0)


def _problem(path: str) -> tuple[int, str]:
    script = f'{_setup_function("unit_path_problem")}\nunit_path_problem "$1"\n'
    bash = shutil.which("bash")
    assert bash
    result = subprocess.run([bash, "-c", script, "x", path], capture_output=True, text=True, timeout=20, check=False)
    return result.returncode, result.stdout.strip()


def _python3_dir(tmp_path: Path) -> Path:
    """A directory whose `python3` is the interpreter running the tests (the uv-managed one), not the one on PATH."""
    bin_dir = tmp_path / "pybin"
    bin_dir.mkdir(exist_ok=True)
    link = bin_dir / "python3"
    if not link.exists():
        link.symlink_to(sys.executable)
    return bin_dir


def _run_fqdn(config: Path, path: str) -> subprocess.CompletedProcess[str]:
    script = f'{_bash_function("hw_web_ui_fqdn")}\nhw_web_ui_fqdn "{config}"\n'
    env = {"PATH": path, "HOME": str(config.parent)}
    bash = shutil.which("bash")  # resolved before PATH is narrowed to the test's own directories
    assert bash
    return subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=20, env=env, check=False)


def _script_fqdn(config: Path) -> str:
    result = _run_fqdn(config, f"{_python3_dir(config.parent)}{os.pathsep}/usr/bin:/bin")
    assert result.returncode == 0, result.stderr
    return result.stdout


def _setup_function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", SETUP.read_text(), re.S | re.M)
    assert match, f"{name} not found in setup-service"
    return match.group(0)


def _stale(repo: Path) -> bool:
    script = f'{_bash_function("hw_web_ui_bundle_stale")}\nhw_web_ui_bundle_stale "{repo}"\n'
    bash = shutil.which("bash")
    assert bash
    env = _isolated_git_env(repo)
    result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=20, env=env, check=False)
    assert "No such file" not in result.stderr, result.stderr
    return result.returncode == 0


def _isolated_git_env(repo: Path) -> dict[str, str]:
    """An environment with no inherited GIT_* variables (a hook sets GIT_DIR) and no user git configuration (a
    global core.abbrev changes the length of a short SHA), shared by the fixture and the staleness check."""
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(repo),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }


def _git(repo: Path, *args: str) -> str:
    git = shutil.which("git")
    assert git
    env = _isolated_git_env(repo)
    result = subprocess.run([git, "-C", str(repo), *args], capture_output=True, text=True, env=env, check=True)
    return result.stdout.strip()


def _commit(repo: Path, message: str) -> str:
    _git(repo, "commit", "--allow-empty", "--no-gpg-sign", "-m", message)
    return _git(repo, "rev-parse", "--short", "HEAD")


def _stamped_git_tree(repo: Path) -> str:
    """A checkout whose bundle is stamped with its HEAD; returns that short SHA."""
    _web_tree(repo)
    _git(repo, "init", "--quiet")
    head = _commit(repo, "first")
    (repo / "app" / "api" / "static" / "dist" / "commit-sha").write_text(f"{head}\n")
    return head


def _web_tree(repo: Path) -> Path:
    for rel in ("web/src/app.ts", "web/build.mjs", "web/package.json", "web/pnpm-lock.yaml"):
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n")
        os.utime(path, (1_000_000, 1_000_000))
    bundle = repo / "app" / "api" / "static" / "dist" / "main.js"
    bundle.parent.mkdir(parents=True, exist_ok=True)
    bundle.write_text("bundle\n")
    os.utime(bundle, (2_000_000, 2_000_000))
    return bundle


def _admin_users_set(tmp_path: Path, text: str | None) -> bool:
    config = tmp_path / "config.toml"
    if text is not None:
        config.write_text(text)
    script = f'{_bash_function("hw_web_ui_admin_users_set")}\nhw_web_ui_admin_users_set "{config}"\n'
    bash = shutil.which("bash")
    assert bash
    env = {"PATH": f"{_python3_dir(tmp_path)}{os.pathsep}/usr/bin:/bin", "HOME": str(tmp_path)}
    result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=20, env=env, check=False)
    return result.returncode == 0


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('admin_users = ["example-operator"]\n', True),
        ('fqdn = "warden.example.com"\nadmin_users = ["a", "b"]\n', True),
        ("admin_users = []\n", False),
        ('admin_users = "example-operator"\n', False),
        ('admin_users = ["example-operator", ""]\n', False),
        ('admin_users = ["example-operator", " other"]\n', False),
        ("admin_users = [1]\n", False),
        ("fqdn = 1\nadmin_users = [\n", False),
        ("", False),
        (None, False),
    ],
)
def test_setup_service_warns_unless_the_config_names_admin_users_as_the_backend_reads_them(
    tmp_path: Path, text: str | None, expected: bool
) -> None:
    assert _admin_users_set(tmp_path, text) is expected


def test_setup_service_runs_the_admin_users_check_when_the_web_ui_is_on() -> None:
    script = SETUP.read_text()
    assert "hw_web_ui_admin_users_set" in script and "names no admin_users" in script
