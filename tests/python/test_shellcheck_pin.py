"""scripts/ci-shellcheck runs the pinned shellcheck and nothing else (#371).

CI installed shellcheck from the runner's apt archive while developers had a newer one, so a warning that only the
newer release knows (SC2337, new in 0.12.0) passed CI and failed locally. The wrapper now installs the pinned release
(checked against a recorded SHA-256) when the one on PATH is another version, and refuses to run when it cannot.
"""

import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CI_SHELLCHECK = REPO / "scripts" / "ci-shellcheck"
PIN_LIB = REPO / "scripts" / "lib" / "shellcheck-pin"


def test_the_pin_has_a_digest_for_every_supported_platform() -> None:
    text = PIN_LIB.read_text()
    version = re.search(r"^shellcheck_pin_version='([0-9.]+)'", text, re.M)
    digests = dict(re.findall(r"\[(\w+\.\w+)\]='([0-9a-f]{64})'", text))

    assert version is not None
    assert sorted(digests) == ["darwin.aarch64", "darwin.x86_64", "linux.aarch64", "linux.x86_64"]


def test_ci_does_not_install_shellcheck_from_apt() -> None:
    workflow = (REPO / ".github" / "workflows" / "ci.yml").read_text()

    assert "apt-install nginx shellcheck" not in workflow
    assert "scripts/ci-shellcheck" in workflow


def test_the_local_wrapper_runs_the_same_checker_as_ci() -> None:
    assert "scripts/ci-shellcheck" in (REPO / ".github" / "ci" / "shellcheck").read_text()


def test_a_shellcheck_of_another_version_is_replaced_or_refused(tmp_path: Path) -> None:
    run = _run(tmp_path, installed_version="0.9.0", download=b"not a shellcheck tarball")

    assert run.returncode != 0
    assert "checksum mismatch" in run.stderr
    assert not (tmp_path / "shellcheck-calls").exists()  # the unpinned shellcheck never linted anything


def test_the_pinned_version_runs_with_the_info_level_and_says_which_one_ran(tmp_path: Path) -> None:
    run = _run(tmp_path, installed_version=_pinned_version())

    assert run.returncode == 0, run.stderr
    assert f"shellcheck {_pinned_version()} (pinned)" in run.stdout
    calls = (tmp_path / "shellcheck-calls").read_text().splitlines()
    assert any(call.startswith("-S info ") for call in calls)


def test_a_shellcheck_that_reports_no_version_is_replaced_and_a_failed_download_is_an_error(tmp_path: Path) -> None:
    run = _run(tmp_path, installed_version=None, download=None)

    assert run.returncode != 0
    assert "shellcheck download failed" in run.stderr


def test_a_tarball_with_the_recorded_digest_is_installed_and_becomes_the_shellcheck_that_runs(tmp_path: Path) -> None:
    tarball = _fake_release(tmp_path)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()

    run = _source_and_ensure(tmp_path, tarball, digest, old_version="0.9.0")

    assert run.returncode == 0, run.stderr
    assert run.stdout.splitlines()[0] == f"shellcheck {_pinned_version()} (pinned)"
    assert (tmp_path / "install" / "shellcheck").exists()
    assert run.stdout.splitlines()[1] == str(tmp_path / "install" / "shellcheck")  # the install is first on PATH


def test_a_copy_installed_by_an_earlier_run_is_reused_without_a_download(tmp_path: Path) -> None:
    tarball = _fake_release(tmp_path)
    installed = tmp_path / "install"
    installed.mkdir()
    (installed / "shellcheck").write_text(_shellcheck_stub(_pinned_version(), tmp_path))
    (installed / "shellcheck").chmod(0o755)

    run = _source_and_ensure(tmp_path, tarball, "0" * 64, old_version="0.9.0", download_works=False)

    assert run.returncode == 0, run.stderr
    assert f"shellcheck {_pinned_version()} (pinned)" in run.stdout


def test_an_unpackable_tarball_names_the_cause(tmp_path: Path) -> None:
    junk = tmp_path / "junk.tar.xz"
    junk.write_bytes(b"not a tarball")
    digest = hashlib.sha256(junk.read_bytes()).hexdigest()

    run = _source_and_ensure(tmp_path, junk, digest, old_version="0.9.0")

    assert run.returncode != 0
    assert "could not unpack" in run.stderr


# These two exercise the /usr/local/bin branch with a stub sudo; a real shellcheck already there would be reused instead.
_no_usr_local_shellcheck = pytest.mark.skipif(
    Path("/usr/local/bin/shellcheck").exists(), reason="/usr/local/bin/shellcheck exists on this host"
)


@_no_usr_local_shellcheck
def test_in_ci_the_pinned_shellcheck_is_installed_into_usr_local_bin_with_sudo(tmp_path: Path) -> None:
    tarball = _fake_release(tmp_path)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()

    run = _source_and_ensure(tmp_path, tarball, digest, old_version="0.9.0", in_ci=True)

    # The stub sudo records its arguments and does not install anything, so the run then reports the stale PATH.
    assert (tmp_path / "sudo-args").read_text().split()[:4] == ["-n", "install", "-m", "0755"]
    assert (tmp_path / "sudo-args").read_text().split()[-1] == "/usr/local/bin/shellcheck"
    assert "is pinned but PATH resolves 0.9.0" in run.stderr


@_no_usr_local_shellcheck
def test_in_ci_a_sudo_that_fails_is_named(tmp_path: Path) -> None:
    tarball = _fake_release(tmp_path)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()

    run = _source_and_ensure(tmp_path, tarball, digest, old_version="0.9.0", in_ci=True, sudo_works=False)

    assert run.returncode != 0
    assert "SHELLCHECK_PIN_SUDO_UNAVAILABLE" in run.stderr


def _fake_release(tmp_path: Path) -> Path:
    """A tarball laid out like a shellcheck release whose binary reports the pinned version."""
    root = tmp_path / "release" / f"shellcheck-v{_pinned_version()}"
    root.mkdir(parents=True)
    (root / "shellcheck").write_text(_shellcheck_stub(_pinned_version(), tmp_path))
    (root / "shellcheck").chmod(0o755)
    tarball = tmp_path / "release.tar.xz"
    subprocess.run(["tar", "-cJf", str(tarball), "-C", str(tmp_path / "release"), root.name], check=True)
    return tarball


def _shellcheck_stub(version: str, tmp_path: Path) -> str:
    return (
        "#!/usr/bin/env bash\n"
        'if [[ "${1:-}" == "--version" ]]; then\n'
        f'  printf "ShellCheck\\nversion: {version}\\n"\n'
        "  exit 0\n"
        "fi\n"
        f'echo "$*" >>"{tmp_path}/shellcheck-calls"\n'
    )


def _source_and_ensure(
    tmp_path: Path,
    tarball: Path,
    digest: str,
    *,
    old_version: str,
    download_works: bool = True,
    in_ci: bool = False,
    sudo_works: bool = True,
) -> subprocess.CompletedProcess:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "shellcheck").write_text(_shellcheck_stub(old_version, tmp_path))
    (stubs / "curl").write_text(
        "#!/usr/bin/env bash\n"
        'while [[ $# -gt 0 ]]; do [[ "$1" == "-o" ]] && out="$2"; shift; done\n'
        + (f'cp "{tarball}" "$out"\n' if download_works else "exit 22\n")
    )
    (stubs / "sudo").write_text(
        f'#!/usr/bin/env bash\necho "$*" >"{tmp_path}/sudo-args"\n' + ("exit 0\n" if sudo_works else "exit 1\n")
    )
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    script = (
        f"source {PIN_LIB}\n"
        f'shellcheck_pin_expected_sha256() {{ echo "{digest}"; }}\n'
        "shellcheck_pin_ensure\n"
        "command -v shellcheck\n"
    )
    env = {
        **{k: v for k, v in os.environ.items() if k not in ("CI", "SHELLCHECK_PIN_BIN_DIR")},
        "HOME": str(tmp_path / "home"),
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        **({"CI": "true"} if in_ci else {"SHELLCHECK_PIN_BIN_DIR": str(tmp_path / "install")}),
    }
    return subprocess.run(["bash", "-c", script], capture_output=True, env=env, text=True, timeout=60)


def _pinned_version() -> str:
    match = re.search(r"^shellcheck_pin_version='([0-9.]+)'", PIN_LIB.read_text(), re.M)
    assert match is not None
    return match.group(1)


def _run(tmp_path: Path, *, installed_version: str | None, download: bytes | None = b"") -> subprocess.CompletedProcess:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    if installed_version is None:
        # A shellcheck that cannot report a version counts as none, and also hides any real one further along PATH.
        (stubs / "shellcheck").write_text("#!/usr/bin/env bash\nexit 1\n")
    else:
        (stubs / "shellcheck").write_text(
            "#!/usr/bin/env bash\n"
            'if [[ "${1:-}" == "--version" ]]; then\n'
            f'  printf "ShellCheck\\nversion: {installed_version}\\n"\n'
            "  exit 0\n"
            "fi\n"
            f'echo "$*" >>"{tmp_path}/shellcheck-calls"\n'
        )
    curl_body = "exit 22\n" if download is None else f"printf '%s' '{download.decode()}' >\"$out\"\n"
    (stubs / "curl").write_text(
        '#!/usr/bin/env bash\nwhile [[ $# -gt 0 ]]; do [[ "$1" == "-o" ]] && out="$2"; shift; done\n' + curl_body
    )
    (stubs / "sudo").write_text("#!/usr/bin/env bash\nexit 1\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    env = {
        **{k: v for k, v in os.environ.items() if k != "CI"},
        "HOME": str(tmp_path / "home"),
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "SHELLCHECK_PIN_BIN_DIR": str(tmp_path / "install"),
    }
    return subprocess.run([str(CI_SHELLCHECK)], capture_output=True, cwd=REPO, env=env, text=True, timeout=120)
