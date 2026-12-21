"""CI wrappers that run uv, pnpm or pytest re-exec through with-tmp-layout (repository-helpers#832).

The helper is never copied here: each wrapper finds it through REPOSITORY_HELPERS_DIR (exported by the
setup-tmp-layout action in CI) or the local clone, fails in GitHub Actions when it is missing, and runs
unchanged on a host that has no clone. A fake helper stands in for the real one.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CI_DIR = REPO / ".github" / "ci"
WORKFLOWS = REPO / ".github" / "workflows"
ACTION = "the-hcma/repository-helpers/actions/setup-tmp-layout@02aa1c5764834cbdcf0d175d24eced999dab62cd"

# wrapper -> tools whose temp layout it must request, outermost first
WRAPPERS = {
    "catalog-render-validate": ["uv"],
    "dns-catalog-validate": ["uv"],
    "nginx-security-lint": ["uv"],
    "pdns-reload-gate-test": ["uv"],
    "pytest": ["uv", "pytest"],
    "python-static": ["uv"],
    "web-build": ["pnpm"],
}


@pytest.mark.parametrize("wrapper", sorted(WRAPPERS))
def test_ci_without_the_layout_helper_fails_with_a_pointer_to_the_action(tmp_path: Path, wrapper: str) -> None:
    empty = tmp_path / "none"
    empty.mkdir()
    result = subprocess.run(
        ["bash", str(CI_DIR / wrapper)],
        cwd=REPO,
        env=_env(tmp_path, empty, GITHUB_ACTIONS="true"),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 1
    assert "setup-tmp-layout" in result.stderr


def test_dns_catalog_validate_uses_a_relative_control_socket(tmp_path: Path) -> None:
    """A merge-queue work_dir exceeds sun_path; the control socket must stay relative."""
    long_tmp = tmp_path / "home-warden" / ("gh-readonly-queue/main/pr-408-" + "a" * 40)
    long_tmp.mkdir(parents=True)
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "bash").write_text("#!/bin/sh\nexit 0\n")
    (stubs / "uv").write_text(
        "#!/bin/sh\n"
        "dir=\n"
        "prev=\n"
        'for a in "$@"; do\n'
        '  if [ "$prev" = --outdir ]; then dir=$a; fi\n'
        "  prev=$a\n"
        "done\n"
        "printf 'launch=geoip\\n' > \"$dir/pdns.conf\"\n"
        "printf 'domains: []\\n' > \"$dir/zones.yml\"\n"
        "exit 0\n"
    )
    (stubs / "python3").write_text("#!/bin/sh\nprintf '9\\n'\n")
    (stubs / "dig").write_text("#!/bin/sh\nprintf 'ns1.example.com\\n'\n")
    (stubs / "pdns_server").write_text(
        '#!/bin/sh\nprintf \'pdns_server pwd=%s %s\\n\' "$(pwd)" "$*" >> "$TMPDIR/privileged-calls"\nexit 0\n'
    )
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    env = _env(
        tmp_path,
        _fake_helpers(tmp_path),
        CI_TMP_LAYOUT="1",
        PATH=f"{stubs}:{os.environ['PATH']}",
        TMPDIR=str(long_tmp),
    )
    result = subprocess.run(
        [shutil.which("bash") or "/bin/bash", str(CI_DIR / "dns-catalog-validate")],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    calls = (long_tmp / "privileged-calls").read_text().splitlines()
    pdns = next(line for line in calls if line.startswith("pdns_server "))
    pwd = pdns.split(" ", 2)[1].removeprefix("pwd=")
    socket_path = f"{pwd}/pdns.controlsocket"
    assert len(socket_path.encode()) > 107, socket_path
    assert "--socket-dir=." in pdns, pdns
    assert "--socket-dir=/" not in pdns, pdns
    assert result.returncode in {0, 1}, result.stderr


@pytest.mark.parametrize("wrapper", sorted(WRAPPERS))
def test_the_wrapper_runs_itself_again_through_each_tool_layout_with_the_guard_set(
    tmp_path: Path, wrapper: str
) -> None:
    helpers = _fake_helpers(tmp_path)
    result = subprocess.run(
        ["bash", str(CI_DIR / wrapper)],
        cwd=REPO,
        env=_env(tmp_path, helpers),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    calls = (tmp_path / "layout-calls").read_text().split()
    assert calls == [f"tool={tool}" for tool in WRAPPERS[wrapper]] + ["guard=1"]


@pytest.mark.parametrize("wrapper", sorted(WRAPPERS))
def test_a_wrapper_already_inside_the_layout_does_not_enter_it_again(tmp_path: Path, wrapper: str) -> None:
    _run_inside_the_layout(tmp_path, wrapper)
    assert not (tmp_path / "layout-calls").exists()


def test_the_catalog_render_validate_wrapper_reaches_the_stubbed_sudo_not_the_real_one(tmp_path: Path) -> None:
    result = _run_inside_the_layout(tmp_path, "catalog-render-validate")
    assert result.returncode == 0, result.stderr
    calls = [line for line in (tmp_path / "privileged-calls").read_text().splitlines() if line.startswith("sudo ")]
    assert len(calls) == 1
    assert re.fullmatch(rf"sudo nginx -t -c {re.escape(str(tmp_path))}/tmp\.\w+/nginx\.conf", calls[0]), calls


@pytest.mark.parametrize("wrapper", sorted(WRAPPERS))
def test_the_wrapper_reexec_line_names_its_tool_layouts(wrapper: str) -> None:
    text = (CI_DIR / wrapper).read_text()
    match = re.search(r'exec "\$layout_bin" (.+) -- bash "\$0"', text)
    assert match is not None
    tools = [word for word in match.group(1).replace('"$layout_bin"', "").replace("--", "").split()]
    assert tools == WRAPPERS[wrapper]


def test_every_workflow_job_that_runs_a_wrapper_or_uv_sets_up_the_layout_first() -> None:
    triggers = re.compile(r"\b(?:uv (?:run|sync)|pnpm |bash \.github/ci/(?:" + "|".join(WRAPPERS) + r"))\b")
    checked = 0
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        jobs = re.split(r"^  (?=[a-z][\w-]*:\n)", workflow.read_text(), flags=re.MULTILINE)
        for job in jobs[1:]:
            lines = job.splitlines()
            first = next((i for i, line in enumerate(lines) if triggers.search(line) and "# " not in line[:12]), None)
            if first is None:
                continue
            checked += 1
            setup = next((i for i, line in enumerate(lines) if ACTION in line), None)
            assert setup is not None and setup < first, (
                f"{workflow.name}: {lines[0]} runs a layout tool without {ACTION}"
            )
    assert checked >= 8


def _env(tmp_path: Path, helpers: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in {"CI_TMP_LAYOUT", "GITHUB_ACTIONS"}}
    env.update({"HOME": str(tmp_path), "REPOSITORY_HELPERS_DIR": str(helpers), "TMPDIR": str(tmp_path)})
    env.update(extra)
    return env


def _fake_helpers(tmp_path: Path) -> Path:
    helpers = tmp_path / "helpers"
    (helpers / "scripts" / "dev").mkdir(parents=True)
    fake = helpers / "scripts" / "dev" / "with-tmp-layout"
    # Like the real helper: take `<tool> -- <command...>`, refuse a missing separator, and run the command. The
    # innermost command is the wrapper re-entering itself; record the recursion guard it would see instead of
    # running the real work.
    fake.write_text(
        "#!/usr/bin/env bash\n"
        'printf \'%s\\n\' "tool=$1" >> "$TMPDIR/layout-calls"\n'
        '[[ "$2" == -- ]] || { echo "missing -- separator" >&2; exit 64; }\n'
        "shift 2\n"
        'if [[ "$1" == bash ]]; then\n'
        '  printf \'%s\\n\' "guard=${CI_TMP_LAYOUT:-}" >> "$TMPDIR/layout-calls"\n'
        "  exit 0\n"
        "fi\n"
        'exec "$@"\n'
    )
    fake.chmod(0o755)
    return helpers


def _run_inside_the_layout(tmp_path: Path, wrapper: str) -> subprocess.CompletedProcess[str]:
    """Run a wrapper with the recursion guard set, so its whole body runs, against stubs for every tool it calls.

    Privileged and server tools are stubs too: catalog-render-validate runs `sudo nginx -t`, which would otherwise reach
    the real sudo (and nginx as root) from a unit test (#300), and dns-catalog-validate starts `pdns_server`. Those
    stubs record their calls in `privileged-calls`.
    """
    helpers = _fake_helpers(tmp_path)
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for tool in ("bash", "pnpm", "uv"):
        (stubs / tool).write_text("#!/bin/sh\nexit 0\n")
        (stubs / tool).chmod(0o755)
    for tool in ("dig", "nginx", "pdns_server", "python3", "sudo"):
        (stubs / tool).write_text(f'#!/bin/sh\necho "{tool} $*" >> "$TMPDIR/privileged-calls"\nexit 0\n')
        (stubs / tool).chmod(0o755)
    env = _env(tmp_path, helpers, CI_TMP_LAYOUT="1", PATH=f"{stubs}:{os.environ['PATH']}")
    return subprocess.run(
        [shutil.which("bash") or "/bin/bash", str(CI_DIR / wrapper)],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
