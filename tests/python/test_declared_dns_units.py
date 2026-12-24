"""The declared public DNS units and the setup-service wiring that enables them with dns/external.yml (#331)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SERVICE = (REPO / "etc" / "systemd" / "home-warden-declared-dns.service").read_text()
PATH = (REPO / "etc" / "systemd" / "home-warden-declared-dns.path").read_text()
TIMER = (REPO / "etc" / "systemd" / "home-warden-declared-dns.timer").read_text()
SETUP = (REPO / "scripts" / "setup-service").read_text()
HELPER = (REPO / "scripts" / "setup-service-apply").read_text()


def _placeholders(text: str) -> set[str]:
    return set(re.findall(r"@@([A-Z_]+)@@", text))


def test_every_placeholder_of_the_units_is_one_setup_service_expands() -> None:
    expanded = set(re.findall(r"s\|@@([A-Z_]+)@@\|", SETUP))
    # Comments may mention @@PLACEHOLDER@@ as the convention name; ignore that.
    used = (_placeholders(SERVICE) | _placeholders(PATH) | _placeholders(TIMER)) - {"PLACEHOLDER"}
    assert used <= expanded


def test_the_service_runs_declared_dns_sync_wrapper() -> None:
    exec_start = next(line for line in SERVICE.splitlines() if line.startswith("ExecStart="))
    assert exec_start == 'ExecStart="@@REPO_DIR@@/scripts/declared-dns-sync" "@@DECLARED_DNS_FILE@@"'
    assert "--apply-dns" not in exec_start
    assert "Type=oneshot" in SERVICE and not re.search(r"^\[Install\]$", SERVICE, re.M)
    wrapper = (REPO / "scripts" / "declared-dns-sync").read_text()
    assert "--require-committed" in wrapper
    assert "--no-optional-locks" in wrapper and "status --porcelain" in wrapper
    assert "index.lock" in wrapper
    assert "DECLARED_DNS_SETTLE_STABLE" in wrapper


def test_the_path_unit_comment_does_not_claim_systemd_debounces_bursts() -> None:
    assert "Debounce: systemd coalesces" not in PATH
    assert "TriggerLimitBurst" in PATH
    assert "any other change under dns/" in PATH


WRAPPER = REPO / "scripts" / "declared-dns-sync"


def _run_wrapper(
    tmp_path: Path, *args: str, env: dict[str, str] | None = None, timeout: float = 25
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(WRAPPER), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=tmp_path,
        env={**os.environ, **(env or {})},
        check=False,
    )


def _git(repo: Path, *args: str) -> None:
    # Isolate from the developer's global signing config (same shape as test_home_wardenette_pull).
    env = {
        **os.environ,
        "HOME": "/nonexistent",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def _init_declared_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "home"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    dns = repo / "dns"
    dns.mkdir()
    target = dns / "external.yml"
    target.write_text("zone: example.com\nrecords: {}\n")
    _git(repo, "add", "dns/external.yml")
    _git(repo, "commit", "-m", "init")
    return repo, target


def test_the_wrapper_usage_and_missing_file_exit_2(tmp_path: Path) -> None:
    assert _run_wrapper(tmp_path).returncode == 2
    assert "usage:" in _run_wrapper(tmp_path).stderr
    # Zero settle so a missing path fails immediately instead of waiting the window.
    missing = _run_wrapper(
        tmp_path,
        str(tmp_path / "nope.yml"),
        env={"DECLARED_DNS_SETTLE_SEC": "0"},
    )
    assert missing.returncode == 2 and "not a file" in missing.stderr


def test_the_wrapper_settles_until_clean_then_runs_the_sync_bin(tmp_path: Path) -> None:
    repo, target = _init_declared_repo(tmp_path)
    # Dirty first so settle has something to wait for.
    target.write_text("zone: example.com\nrecords: {}\n# dirty\n")

    stub = tmp_path / "stub-sync"
    seen = tmp_path / "seen"
    seen_content = tmp_path / "seen-content"
    # Copy the file's content at sync time so we can prove settle waited for clean.
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$*\" >{shlex.quote(str(seen))}\n"
        f"cp -- {shlex.quote(str(target))} {shlex.quote(str(seen_content))}\n"
        "exit 0\n"
    )
    stub.chmod(0o755)

    cleaner = tmp_path / "cleaner"
    cleaner.write_text(f"#!/usr/bin/env bash\nsleep 1\ngit -C {shlex.quote(str(repo))} checkout -- dns/external.yml\n")
    cleaner.chmod(0o755)
    cleaner_proc = subprocess.Popen([str(cleaner)], cwd=tmp_path)
    started = time.monotonic()
    try:
        result = _run_wrapper(
            tmp_path,
            str(target),
            env={
                "DECLARED_DNS_SYNC_BIN": str(stub),
                "DECLARED_DNS_SETTLE_SEC": "15",
                "DECLARED_DNS_SETTLE_STABLE": "1",
            },
            timeout=30,
        )
    finally:
        cleaner_proc.wait(timeout=10)

    elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert seen.read_text().strip() == f"--declared {target} --require-committed"
    # Stub ran after the cleaner restored the committed file, not on the dirty tree.
    assert "# dirty" not in seen_content.read_text()
    assert "zone: example.com" in seen_content.read_text()
    # Without settle the wrapper would finish in well under a second on a dirty→immediate run;
    # the cleaner sleeps 1s first, so a real wait must clear that floor.
    assert elapsed >= 1.0
    assert cleaner_proc.returncode == 0


def test_the_wrapper_waits_out_a_missing_file_during_settle(tmp_path: Path) -> None:
    """Path on dns/ can fire while git has deleted external.yml before rewrite."""
    repo, target = _init_declared_repo(tmp_path)
    target.unlink()

    stub = tmp_path / "stub-sync"
    seen = tmp_path / "seen"
    stub.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >{shlex.quote(str(seen))}\nexit 0\n")
    stub.chmod(0o755)

    restorer = tmp_path / "restorer"
    restorer.write_text(f"#!/usr/bin/env bash\nsleep 1\ngit -C {shlex.quote(str(repo))} checkout -- dns/external.yml\n")
    restorer.chmod(0o755)
    restorer_proc = subprocess.Popen([str(restorer)], cwd=tmp_path)
    try:
        result = _run_wrapper(
            tmp_path,
            str(target),
            env={
                "DECLARED_DNS_SYNC_BIN": str(stub),
                "DECLARED_DNS_SETTLE_SEC": "15",
                "DECLARED_DNS_SETTLE_STABLE": "1",
            },
            timeout=30,
        )
    finally:
        restorer_proc.wait(timeout=15)

    assert result.returncode == 0
    assert seen.read_text().strip() == f"--declared {target} --require-committed"
    assert restorer_proc.returncode == 0


def test_the_wrapper_waits_out_a_missing_parent_dir_during_settle(tmp_path: Path) -> None:
    """git may remove an empty dns/ while checking out a tree without the file."""
    repo, target = _init_declared_repo(tmp_path)
    target.unlink()
    (repo / "dns").rmdir()

    stub = tmp_path / "stub-sync"
    seen = tmp_path / "seen"
    stub.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >{shlex.quote(str(seen))}\nexit 0\n")
    stub.chmod(0o755)

    restorer = tmp_path / "restorer"
    restorer.write_text(
        "#!/usr/bin/env bash\n"
        f"sleep 1\nmkdir -p {shlex.quote(str(repo / 'dns'))}\n"
        f"git -C {shlex.quote(str(repo))} checkout -- dns/external.yml\n"
    )
    restorer.chmod(0o755)
    restorer_proc = subprocess.Popen([str(restorer)], cwd=tmp_path)
    try:
        result = _run_wrapper(
            tmp_path,
            str(target),
            env={
                "DECLARED_DNS_SYNC_BIN": str(stub),
                "DECLARED_DNS_SETTLE_SEC": "15",
                "DECLARED_DNS_SETTLE_STABLE": "1",
            },
            timeout=30,
        )
    finally:
        restorer_proc.wait(timeout=15)

    assert result.returncode == 0, result.stderr
    assert seen.read_text().strip() == f"--declared {target} --require-committed"
    assert restorer_proc.returncode == 0


def test_the_wrapper_survives_parent_dir_vanishing_between_stat_and_cd(tmp_path: Path) -> None:
    """A -d/cd race mid-checkout must reset settle, not abort with set -e exit 1."""
    repo, target = _init_declared_repo(tmp_path)
    dns = repo / "dns"

    stub = tmp_path / "stub-sync"
    seen = tmp_path / "seen"
    stub.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >{shlex.quote(str(seen))}\nexit 0\n")
    stub.chmod(0o755)

    # Flap dns/ so the settle loop's cd can fail after -d succeeded. The wrapper starts only once dns/ is gone, and
    # external.yml stays absent (dirty, so settle keeps resetting) until the flapper's last step restores it (#403).
    # It flaps for about three seconds so the wrapper polls while dns/ flaps.
    started = tmp_path / "flapper-started"
    flapper = tmp_path / "flapper"
    flapper.write_text(
        "#!/usr/bin/env bash\n"
        f"for _ in $(seq 1 30); do\n"
        f"  rm -rf -- {shlex.quote(str(dns))}; touch -- {shlex.quote(str(started))}; sleep 0.05\n"
        f"  mkdir -p -- {shlex.quote(str(dns))}; sleep 0.05\n"
        f"done\n"
        f"git -C {shlex.quote(str(repo))} checkout -- dns/external.yml\n"
    )
    flapper.chmod(0o755)
    flapper_proc = subprocess.Popen([str(flapper)], cwd=tmp_path)
    try:
        deadline = time.monotonic() + 10
        while not started.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert started.exists(), "the flapper never started"
        result = _run_wrapper(
            tmp_path,
            str(target),
            env={
                "DECLARED_DNS_SYNC_BIN": str(stub),
                "DECLARED_DNS_SETTLE_SEC": "15",
                "DECLARED_DNS_SETTLE_STABLE": "1",
            },
            timeout=30,
        )
    finally:
        flapper_proc.wait(timeout=15)
        dns.mkdir(exist_ok=True)
        subprocess.run(["git", "-C", str(repo), "checkout", "--", "dns/external.yml"], check=False, capture_output=True)

    assert result.returncode == 0, result.stderr
    assert seen.read_text().strip() == f"--declared {target} --require-committed"
    assert "if ! declared_dir=" in (REPO / "scripts" / "declared-dns-sync").read_text()


def test_the_wrapper_waits_while_index_lock_exists(tmp_path: Path) -> None:
    repo, target = _init_declared_repo(tmp_path)
    git_dir = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--git-dir"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    lock = Path(git_dir if git_dir.startswith("/") else str(repo / git_dir)) / "index.lock"
    lock.write_text("locked\n")

    stub = tmp_path / "stub-sync"
    seen = tmp_path / "seen"
    stub.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >{shlex.quote(str(seen))}\nexit 0\n")
    stub.chmod(0o755)

    unlocker = tmp_path / "unlocker"
    unlocker.write_text(f"#!/usr/bin/env bash\nsleep 1\nrm -f -- {shlex.quote(str(lock))}\n")
    unlocker.chmod(0o755)
    unlocker_proc = subprocess.Popen([str(unlocker)], cwd=tmp_path)
    started = time.monotonic()
    try:
        result = _run_wrapper(
            tmp_path,
            str(target),
            env={
                "DECLARED_DNS_SYNC_BIN": str(stub),
                "DECLARED_DNS_SETTLE_SEC": "15",
                "DECLARED_DNS_SETTLE_STABLE": "1",
            },
            timeout=30,
        )
    finally:
        unlocker_proc.wait(timeout=10)
        lock.unlink(missing_ok=True)

    assert result.returncode == 0, result.stderr
    assert seen.read_text().strip() == f"--declared {target} --require-committed"
    assert time.monotonic() - started >= 1.0
    assert unlocker_proc.returncode == 0


def test_the_wrapper_resets_the_clean_streak_when_the_file_goes_dirty_again(tmp_path: Path) -> None:
    """A mid-settle dirty after a clean poll must clear the streak (consecutive cleans, not total)."""
    _repo, target = _init_declared_repo(tmp_path)
    real_git = shutil.which("git")
    assert real_git is not None

    stub = tmp_path / "stub-sync"
    seen = tmp_path / "seen"
    stub.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >{shlex.quote(str(seen))}\nexit 0\n")
    stub.chmod(0o755)

    # Controlled status sequence (not wall-clock): clean → dirty → clean → clean.
    # With STABLE=2 and no reset on dirty, the third clean would finish early; with reset,
    # four polls are required. Log each observation and assert that sequence.
    poll_log = tmp_path / "status-polls"
    seq_file = tmp_path / "status-sequence"
    # One line per status poll: empty = clean porcelain, non-empty = dirty.
    seq_file.write_text("\n M dns/external.yml\n\n\n")
    counter = tmp_path / "status-counter"
    counter.write_text("0\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    git_stub = bin_dir / "git"
    git_stub.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"real={shlex.quote(real_git)}\n"
        f"seq_file={shlex.quote(str(seq_file))}\n"
        f"counter={shlex.quote(str(counter))}\n"
        f"poll_log={shlex.quote(str(poll_log))}\n"
        "is_status=0\n"
        'for arg in "$@"; do\n'
        '  if [[ "$arg" == status ]]; then is_status=1; fi\n'
        "done\n"
        "if ((is_status)); then\n"
        '  n=$(cat -- "$counter")\n'
        '  printf \'%s\\n\' "$((n + 1))" >"$counter"\n'
        '  line=$(sed -n "$((n + 1))p" -- "$seq_file" || true)\n'
        '  if [[ -z "$line" ]]; then\n'
        "    printf 'clean\\n' >>\"$poll_log\"\n"
        "  else\n"
        "    printf 'dirty\\n' >>\"$poll_log\"\n"
        "    printf '%s\\n' \"$line\"\n"
        "  fi\n"
        "  exit 0\n"
        "fi\n"
        'exec "$real" "$@"\n'
    )
    git_stub.chmod(0o755)

    result = _run_wrapper(
        tmp_path,
        str(target),
        env={
            "DECLARED_DNS_SYNC_BIN": str(stub),
            "DECLARED_DNS_SETTLE_SEC": "20",
            "DECLARED_DNS_SETTLE_STABLE": "2",
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        },
        timeout=35,
    )

    assert result.returncode == 0, result.stderr
    assert seen.read_text().strip() == f"--declared {target} --require-committed"
    assert poll_log.read_text().splitlines()[:4] == ["clean", "dirty", "clean", "clean"]


def test_the_wrapper_still_runs_after_the_settle_deadline(tmp_path: Path) -> None:
    _repo, target = _init_declared_repo(tmp_path)
    target.write_text("zone: example.com\nrecords: {}\n# stays dirty\n")

    stub = tmp_path / "stub-sync"
    seen = tmp_path / "seen"
    stub.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >{shlex.quote(str(seen))}\nexit 7\n")
    stub.chmod(0o755)

    result = _run_wrapper(
        tmp_path,
        str(target),
        env={
            "DECLARED_DNS_SYNC_BIN": str(stub),
            "DECLARED_DNS_SETTLE_SEC": "2",
            "DECLARED_DNS_SETTLE_STABLE": "3",
        },
        timeout=15,
    )
    assert result.returncode == 7
    assert seen.read_text().strip() == f"--declared {target} --require-committed"


def test_the_service_loads_certbot_credentials_then_its_own_env() -> None:
    env_files = [line for line in SERVICE.splitlines() if line.startswith("EnvironmentFile=")]
    assert env_files == [
        "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-certbot.env",
        "EnvironmentFile=-@@HOME_DIR@@/.config/home-warden-declared-dns.env",
    ]


def test_the_path_watches_the_file_and_its_directory() -> None:
    assert "PathModified=@@DECLARED_DNS_FILE@@" in PATH
    assert "PathModified=@@DECLARED_DNS_FILE_DIR@@" in PATH
    assert "Unit=home-warden-declared-dns.service" in PATH
    assert "WantedBy=paths.target" in PATH


def test_the_timer_matches_catalog_heal_cadence() -> None:
    assert "OnCalendar=*-*-* *:0/15:00" in TIMER
    assert "Persistent=true" in TIMER
    assert "Unit=home-warden-declared-dns.service" in TIMER
    assert "WantedBy=timers.target" in TIMER


def test_setup_service_installs_path_and_timer_when_external_yml_exists() -> None:
    assert "resolve_declared_dns_file()" in SETUP
    assert "declared_dns_enabled=1" in SETUP
    assert "DECLARED_DNS_ACTIVATE" in SETUP
    assert "systemctl enable --now home-warden-declared-dns.path" in HELPER
    assert "systemctl enable --now home-warden-declared-dns.timer" in HELPER
    assert "DECLARED_DNS_ACTIVATE=0: declared-dns units installed but left inactive" in SETUP
    assert "DECLARED_DNS_ACTIVATE=0: leftover declared-dns writers will be stopped if they are installed" in SETUP
    assert "timeout --signal=TERM" in (REPO / "scripts" / "declared-dns-sync").read_text()
    for name in ("service", "path", "timer"):
        assert f'expand_unit "${{unit_template_dir}}/home-warden-declared-dns.{name}"' in SETUP


def test_the_env_example_names_mail_and_path_override() -> None:
    example = (REPO / "etc" / "home-warden-declared-dns.env.example").read_text()
    assert "DNS_SYNC_MAIL_TO" in example
    assert "DECLARED_DNS_FILE" in example
    assert "setup-service" in example


def _bash(script: str) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash
    return subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=20, check=False)


def _setup_function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", SETUP, re.S | re.M)
    assert match, f"{name} not found in setup-service"
    return match.group(0)


@pytest.mark.parametrize(
    ("files", "declared_env", "wired"),
    [
        (["dns/external.yml"], "", True),
        (["dns/zones.yml"], "", False),
        ([], "", False),
        ([], "/override/external.yml", True),
    ],
)
def test_the_wiring_is_opt_in_on_external_yml_or_override(
    tmp_path: Path, files: list[str], declared_env: str, wired: bool
) -> None:
    for name in files:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x\n")
    override = declared_env or ""
    script = (
        f'home_repo_dir="{tmp_path}"\n'
        f'declared_dns_file="{override}"\n'
        f"{_setup_function('resolve_declared_dns_file')}\n"
        "resolve_declared_dns_file\n"
    )
    assert (_bash(script).returncode == 0) is wired


def test_an_unused_declared_file_never_reaches_the_sed_that_renders_every_unit() -> None:
    assert "s|@@DECLARED_DNS_FILE@@|${declared_unit_dns_file}|g" in SETUP
    assert 'declared_unit_dns_file="${declared_dns_file}"' in SETUP
    assert re.search(r'^declared_unit_dns_file=""$', SETUP, re.M)


def test_catalog_heal_timer_still_never_passes_apply_dns() -> None:
    heal = (REPO / "etc" / "systemd" / "home-warden-catalog-heal.service").read_text()
    exec_start = next(line for line in heal.splitlines() if line.startswith("ExecStart="))
    assert "--apply-cert" in exec_start and "--apply-dns" not in exec_start
