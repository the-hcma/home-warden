"""cloudflare_token_verify: every external call (systemctl, systemd-run, Cloudflare) is stubbed (#317)."""

from __future__ import annotations

import os
import pwd
import shutil
import subprocess
from pathlib import Path

import pytest

from app import cloudflare_token_unit as ctu
from app import cloudflare_token_verify as ctv
from app import cloudflare_token_verify_cli as cli

FAKE_TOKEN = "fake-token-not-a-secret-0123456789abcdef"  # obvious fake, never a real credential


def _unit_text(work: Path, extra: str = "", exec_start: str = "") -> str:
    return f"""# /etc/systemd/system/home-warden-certbot.service
[Service]
User=owner
Group=owner
WorkingDirectory={work}
Environment=PATH=/usr/bin:/bin
Environment="SCRATCH_DIR=/var/scratch" CONF_DIR=/var/conf
EnvironmentFile=-{work}/unit.env
ExecStart={exec_start or work / "scripts/cert-renewer"}
{extra}
"""


class FakeRunner:
    def __init__(self, unit_text: str, *, challenge_for: list[str], exit_code: int = 0) -> None:
        self.unit_text = unit_text
        self.challenge_for = challenge_for
        self.exit_code = exit_code
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        if argv[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(argv, 0, "no\n", "")
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, self.unit_text, "")
        scratch = (
            next(a for a in argv if a.startswith("SCRATCH_DIR=")).split("=", 1)[1] if "/usr/bin/env" in argv else ""
        )
        if scratch:
            log_dir = Path(scratch) / "logs" / "certbot"
            log_dir.mkdir(parents=True)
            body = "".join(
                f"Performing the following challenges:\ndns-01 challenge for {d}\n" for d in self.challenge_for
            )
            (log_dir / "letsencrypt.log").write_text(body)
        return subprocess.CompletedProcess(argv, self.exit_code, "", "")


def _cf_get(zones: dict[str, str], *, status: str = "active") -> ctv.CfGet:
    def get(url: str, headers: dict[str, str]) -> dict:
        assert headers["Authorization"] == f"Bearer {FAKE_TOKEN}"
        if url.endswith("/user/tokens/verify"):
            return {"result": {"status": status}}
        if "/dns_records" in url:
            return {"result": []}
        return {"result": [{"name": n, "id": i} for n, i in zones.items()], "result_info": {"total_pages": 1}}

    return get


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "cloudflare.ini").write_text(f"dns_cloudflare_api_token = {FAKE_TOKEN}\n")
    (tmp_path / "conf" / "certbot-domains").write_text("# comment\nwww.example.com\n*.lab.example.org\n")
    monkeypatch.setattr(ctv, "_ids", lambda spec: (os.getuid(), os.getgid()))
    monkeypatch.setattr(ctv.os, "chown", lambda *a, **k: None)
    return tmp_path


def _status(results: list[ctv.Result], check: str, subject: str) -> str:
    return next(r.status for r in results if r.check == check and r.subject == subject)


def test_parse_unit_reads_environment_and_resets() -> None:
    text = '[Service]\nEnvironment=A=1 B=2\nEnvironment=\nEnvironment="C=x y"\nEnvironmentFile=-/e\nUser=u\n'
    spec = ctu.parse_unit("u.service", text)
    assert spec.environment == {"C": "x y"}
    assert spec.env_files == ["-/e"]
    assert spec.user == "u"


def test_env_file_wins_and_is_not_shell_evaluated() -> None:
    spec = ctu.UnitSpec("u", environment={"A": "unit", "B": "unit"})
    values = ctu.parse_env_file("# c\nA='from file'\nB=$HOME;x\n")
    assert ctu.effective_environment(spec, values) == {"A": "from file", "B": "$HOME;x"}


def test_challenge_logged_needs_the_exact_name(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("dns-01 challenge for sub.example.com\n")
    assert ctv.challenge_logged(tmp_path, "sub.example.com")
    assert not ctv.challenge_logged(tmp_path, "example.com")
    assert ctv.challenge_logged(tmp_path, "*.sub.example.com")
    assert not ctv.challenge_logged(tmp_path / "missing", "sub.example.com")


def test_all_proven(work: Path) -> None:
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    results = ctv.verify_unit(
        "home-warden-certbot.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
    )
    assert all(r.status == ctv.STATUS_OK for r in results), [r.format() for r in results]
    assert _status(results, "dns-01", "www.example.com") == ctv.STATUS_OK
    assert _status(results, "dns-read", "example.org") == ctv.STATUS_OK
    run_call = runner.calls[-1]
    assert "--uid=%d" % os.getuid() in run_call
    assert f"--working-directory={work}" in run_call
    assert "--setenv=CONF_DIR=/var/conf" in run_call
    assert "CERT_RENEWER_RELINK_CONF=0" in run_call
    assert run_call[-3:-1] == ["--dry-run", "--only"]
    assert not any(FAKE_TOKEN in part for call in runner.calls for part in call)
    assert all(FAKE_TOKEN not in r.format() for r in results)


def test_clean_exit_without_challenge_line_is_not_proven(work: Path) -> None:
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com"])
    results = ctv.verify_unit(
        "home-warden-certbot.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"})
    )
    assert _status(results, "dns-01", "*.lab.example.org") == ctv.STATUS_NOT_PROVEN
    assert _status(results, "dns-01", "www.example.com") == ctv.STATUS_OK


def test_dry_run_failure_fails(work: Path) -> None:
    runner = FakeRunner(_unit_text(work), challenge_for=[], exit_code=1)
    results = ctv.verify_unit(
        "home-warden-certbot.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"})
    )
    assert _status(results, "dns-01", "www.example.com") == ctv.STATUS_FAIL


def test_global_key_file_fails_without_running_anything(work: Path) -> None:
    (work / "conf" / "cloudflare.ini").write_text(
        "dns_cloudflare_email = a@example.com\ndns_cloudflare_api_key = abc123\n"
    )
    runner = FakeRunner(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({}))
    assert [r.status for r in results] == [ctv.STATUS_FAIL]
    assert all(call[0] == "systemctl" for call in runner.calls)  # reading the unit only, nothing started


def test_env_file_can_point_at_another_credentials_file(work: Path) -> None:
    other = work / "other.ini"
    other.write_text(f"dns_cloudflare_api_token = {FAKE_TOKEN}\n")
    (work / "unit.env").write_text(f"CLOUDFLARE_CREDENTIALS={other}\n")
    (work / "conf" / "cloudflare.ini").write_text(
        "dns_cloudflare_email = a@example.com\ndns_cloudflare_api_key = abc\n"
    )
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert _status(results, "credentials", str(other)) == ctv.STATUS_OK


def test_inactive_token_and_uncovered_domain(work: Path) -> None:
    runner = FakeRunner(_unit_text(work), challenge_for=[])
    inactive = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z"}, status="disabled"))
    assert _status(inactive, "token", "u.service") == ctv.STATUS_FAIL

    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    partial = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z"}))
    assert _status(partial, "zone", "*.lab.example.org") == ctv.STATUS_FAIL


def test_heal_unit_adds_catalog_names_and_dns_sync(work: Path, tmp_path: Path) -> None:
    catalog = tmp_path / "services.json"
    catalog.write_text('{"services": [{"name": "a", "kind": "proxy", "server_name": "app.example.com"}]}')
    unit = _unit_text(work, exec_start=str(work / "scripts/catalog-heal") + " --apply-cert")
    runner = FakeRunner(unit, challenge_for=["www.example.com", "lab.example.org", "app.example.com"])
    results = ctv.verify_unit(
        "heal.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(catalog_path=catalog, dns_target="203.0.113.10"),
    )
    assert _status(results, "dns-01", "app.example.com") == ctv.STATUS_OK
    assert _status(results, "dns-sync", "target") == ctv.STATUS_OK
    assert runner.calls[-1][-3:] == ["--dry-run", "--target", "203.0.113.10"]


def test_result_line_is_single_line() -> None:
    line = ctv.Result("u", "c", "s", "ok", "a\nb").format()
    assert "\n" not in line and line.endswith("detail=a b")


def test_secret_named_variables_never_reach_the_command_line(work: Path) -> None:
    (work / "unit.env").write_text("CLOUDFLARE_API_TOKEN=fake-secret\nCERT_PASSWORD=fake-secret2\nHOME_SECRET=x\n")
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert not any("fake-secret" in part or "HOME_SECRET" in part for part in runner.calls[-1])


def test_env_file_wildcards_and_continuations(work: Path) -> None:
    other = work / "other.ini"
    other.write_text(f"dns_cloudflare_api_token = {FAKE_TOKEN}\n")
    (work / "conf" / "cloudflare.ini").write_text("dns_cloudflare_email = a@example.com\ndns_cloudflare_api_key = k\n")
    (work / "a.env").write_text(f"CLOUDFLARE_CREDENTIALS={work}/oth\\\ner.ini\n")
    unit = _unit_text(work).replace(f"EnvironmentFile=-{work}/unit.env", f"EnvironmentFile=-{work}/*.env")
    runner = FakeRunner(unit, challenge_for=["www.example.com", "lab.example.org"])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert _status(results, "credentials", str(other)) == ctv.STATUS_OK


def test_heal_unit_reads_default_and_relative_catalog(work: Path, tmp_path: Path) -> None:
    default = tmp_path / "home" / ".config" / "home-warden" / "services.json"
    default.parent.mkdir(parents=True)
    default.write_text('{"services": [{"name": "a", "kind": "proxy", "server_name": "app.example.com"}]}')
    heal = str(work / "scripts/catalog-heal")
    unit = _unit_text(work, exec_start=heal).replace("Environment=PATH=", f"Environment=HOME={tmp_path / 'home'} PATH=")
    names = ["www.example.com", "lab.example.org", "app.example.com"]
    results = ctv.verify_unit(
        "h.service",
        runner=FakeRunner(unit, challenge_for=names),
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
    )
    assert _status(results, "dns-01", "app.example.com") == ctv.STATUS_OK

    (work / "conf" / "services.json").write_text(default.read_text())
    relative = _unit_text(work, exec_start=heal).replace(
        "Environment=PATH=", "Environment=SERVICES_JSON_PATH=conf/services.json PATH="
    )
    results = ctv.verify_unit(
        "h.service",
        runner=FakeRunner(relative, challenge_for=names),
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
    )
    assert _status(results, "dns-01", "app.example.com") == ctv.STATUS_OK


def test_each_domain_gets_its_own_run_and_scratch(work: Path) -> None:
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    runs = [c for c in runner.calls if "/usr/bin/env" in c]
    assert [c[-1] for c in runs] == ["www.example.com", "*.lab.example.org"]
    assert len({next(a for a in c if a.startswith("SCRATCH_DIR=")) for c in runs}) == 2
    assert "--no-ask-password" in runs[0]


def test_required_env_pattern_matching_nothing_fails(work: Path) -> None:
    unit = _unit_text(work).replace(f"EnvironmentFile=-{work}/unit.env", f"EnvironmentFile={work}/none-*.env")
    results = ctv.verify_unit("u.service", runner=FakeRunner(unit, challenge_for=[]), cf_get=_cf_get({}))
    assert [r.check for r in results] == ["env-file"] and results[0].status == ctv.STATUS_FAIL


def test_continued_unit_lines_and_env_file_escapes(work: Path) -> None:
    spec = ctu.parse_unit("u", "[Service]\nEnvironment=A=1 \\\n  B=2\n")
    assert spec.environment == {"A": "1", "B": "2"}
    assert ctu.parse_env_file("P=/etc/home\\ warden/x.ini\nQ='a\\b'\n") == {"P": "/etc/home warden/x.ini", "Q": "a\\b"}


def test_home_defaults_to_the_accounts_home(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class Entry:
        pw_dir = "/home/owner"

    monkeypatch.setattr(ctu.pwd, "getpwnam", lambda name: Entry())
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert "--setenv=HOME=/home/owner" in runner.calls[-1]


def _cli_results(statuses: list[str]) -> list[ctv.Result]:
    return [ctv.Result("u", "c", f"s{i}", status) for i, status in enumerate(statuses)]


@pytest.mark.parametrize(
    ("statuses", "code"),
    [(["ok", "ok"], 0), ([], 1), (["ok", "not-proven"], 1), (["ok", "fail"], 1)],
)
def test_cli_exits_zero_only_when_every_line_is_ok(
    statuses: list[str], code: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cli, "verify_units", lambda units, **kwargs: _cli_results(statuses))
    assert cli.main(["--unit", "u.service"]) == code
    assert capsys.readouterr().out.count("RESULT unit=u") == len(statuses)


def test_cli_refuses_to_run_without_root(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    called: list[object] = []
    monkeypatch.setattr(cli, "verify_units", lambda *a, **k: called.append(1) or [])
    assert cli.main(["--unit", "u.service"]) == 2
    assert not called and "run as root" in capsys.readouterr().err


def test_spaces_around_equals_are_allowed() -> None:
    spec = ctu.parse_unit("u", "[Service]\nUser = owner\nWorkingDirectory = /srv/x\nEnvironment = A=1\n")
    assert (spec.user, spec.working_directory, spec.environment) == ("owner", "/srv/x", {"A": "1"})


def test_dns_sync_declared_mode_and_unknown_account(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    results = ctv.verify_unit(
        "u.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(dns_declared="/srv/dns/external.yml"),
    )
    assert _status(results, "dns-sync", "declared") == ctv.STATUS_OK
    assert runner.calls[-1][-4:] == ["--dry-run", "--declared", "/srv/dns/external.yml", "--require-committed"]

    def unknown(spec: ctu.UnitSpec) -> tuple[int, int]:
        raise KeyError("owner")

    monkeypatch.setattr(ctv, "_ids", unknown)
    runner = FakeRunner(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit(
        "u.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(dns_target="203.0.113.10"),
    )
    assert _status(results, "dns-01", "u.service") == ctv.STATUS_FAIL
    assert _status(results, "dns-sync", "u.service") == ctv.STATUS_FAIL


def test_env_file_that_is_not_utf8_is_reported_or_skipped(work: Path) -> None:
    (work / "unit.env").write_bytes(b"\xff\xfe\x00bad")
    optional = FakeRunner(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    results = ctv.verify_unit("u.service", runner=optional, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert all(r.check != "env-file" for r in results)  # optional (-): skipped, as systemd would

    required = _unit_text(work).replace(f"EnvironmentFile=-{work}/unit.env", f"EnvironmentFile={work}/unit.env")
    results = ctv.verify_unit("u.service", runner=FakeRunner(required, challenge_for=[]), cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("env-file", ctv.STATUS_FAIL)]


def test_numeric_user_and_group_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()
    assert ctv._ids(ctu.UnitSpec("u", user="12345", group="23456")) == (12345, 23456)  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(KeyError, match="needs Group="):
        ctv._ids(ctu.UnitSpec("u", user="4294967000"))  # pyright: ignore[reportPrivateUsage]
    uid = os.getuid()
    assert ctv._ids(ctu.UnitSpec("u", user=str(uid)))[0] == uid  # pyright: ignore[reportPrivateUsage]


def test_domains_file_that_is_not_utf8_is_a_failed_check(work: Path) -> None:
    (work / "conf" / "certbot-domains").write_bytes(b"www.example.com\n\xff")
    runner = FakeRunner(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    assert any(r.check == "domains" and r.status == ctv.STATUS_FAIL for r in results)


def test_heal_unit_includes_the_web_ui_fqdn_from_the_units_config(work: Path, tmp_path: Path) -> None:
    config = tmp_path / "home" / ".config" / "home-warden"
    config.mkdir(parents=True)
    (config / "services.json").write_text('{"services": []}')
    (config / "config.toml").write_text('fqdn = "warden.example.com"\n')
    unit = _unit_text(work, exec_start=str(work / "scripts/catalog-heal")).replace(
        "Environment=PATH=", f"Environment=HOME={tmp_path / 'home'} PATH="
    )
    names = ["www.example.com", "lab.example.org", "warden.example.com"]
    results = ctv.verify_unit(
        "h.service",
        runner=FakeRunner(unit, challenge_for=names),
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
    )
    assert _status(results, "dns-01", "warden.example.com") == ctv.STATUS_OK


def test_certbot_run_is_bounded_sandboxed_and_stopped_on_timeout(work: Path) -> None:
    class Timeout(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            proc = super().__call__(argv, timeout)
            return subprocess.CompletedProcess(argv, 124, "", "") if "/usr/bin/env" in argv else proc

    runner = Timeout(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    run = next(c for c in runner.calls if "/usr/bin/env" in c)
    unit_name = next(a for a in run if a.startswith("--unit=")).split("=", 1)[1]
    assert "--property=RuntimeMaxSec=1800" in run
    assert "--property=ProtectSystem=full" in run
    assert any(a.startswith('--property=ReadWritePaths="-/var/conf" "-') for a in run)
    assert ["systemctl", "stop", f"{unit_name}.service"] in runner.calls
    assert _status(results, "dns-01", "www.example.com") == ctv.STATUS_FAIL


def test_stale_daemon_reload_and_specifiers_fail_before_anything_runs(work: Path) -> None:
    class Stale(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["systemctl", "show"]:
                return subprocess.CompletedProcess(argv, 0, "yes\n", "")
            return super().__call__(argv, timeout)

    stale = Stale(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=stale, cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]
    assert "daemon-reload" in results[0].detail

    spec = FakeRunner(_unit_text(work, extra="Environment=X=%h/conf"), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=spec, cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]
    assert "specifiers" in results[0].detail


def test_unit_that_cannot_be_stopped_keeps_its_scratch(work: Path) -> None:
    class Stuck(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            proc = super().__call__(argv, timeout)
            if "/usr/bin/env" in argv:
                return subprocess.CompletedProcess(argv, 124, "", "")
            if argv[:2] == ["systemctl", "stop"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return proc

    runner = Stuck(_unit_text(work), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}))
    failed = next(r for r in results if r.check == "dns-01" and r.subject == "www.example.com")
    assert "could not be stopped" in failed.detail
    kept = Path(failed.detail.rsplit("kept ", 1)[1])
    assert kept.is_dir()
    shutil.rmtree(kept)


def test_dns_sync_run_is_bounded_and_stopped_on_timeout(work: Path) -> None:
    class Timeout(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            proc = super().__call__(argv, timeout)
            return subprocess.CompletedProcess(argv, 124, "", "") if any(a.endswith("dns-sync") for a in argv) else proc

    runner = Timeout(_unit_text(work), challenge_for=["www.example.com", "lab.example.org"])
    ctv.verify_unit(
        "u.service",
        runner=runner,
        cf_get=_cf_get({"example.com": "z1", "example.org": "z2"}),
        options=ctv.VerifyOptions(dns_target="203.0.113.10"),
    )
    run = next(c for c in runner.calls if any(a.endswith("dns-sync") for a in c))
    name = next(a for a in run if a.startswith("--unit=")).split("=", 1)[1]
    assert "--property=RuntimeMaxSec=300" in run
    assert ["systemctl", "stop", f"{name}.service"] in runner.calls


def test_numeric_home_and_double_quoted_escapes() -> None:
    assert ctu.parse_env_file("A=\"/srv/\\$x\\ny\"\nB='lit\\eral'\n") == {"A": "/srv/$x\\ny", "B": "lit\\eral"}
    spec = ctu.UnitSpec("u", user=str(os.getuid()))
    env = ctu.load_environment(spec, lambda *a: None)
    assert env is not None and env.get("HOME") == pwd.getpwuid(os.getuid()).pw_dir


def test_cli_refuses_both_dns_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import cloudflare_token_verify_cli as cli

    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["--unit", "u.service", "--dns-target", "203.0.113.10", "--dns-declared", "/x.yml"]) == 2


def test_specifier_in_a_comment_is_fine_and_unknown_reload_state_fails(work: Path) -> None:
    commented = FakeRunner(_unit_text(work, extra="# %h resolves to the home directory"), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=commented, cf_get=_cf_get({}))
    assert all("specifiers" not in r.detail for r in results)

    class Unknown(FakeRunner):
        def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["systemctl", "show"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return super().__call__(argv, timeout)

    results = ctv.verify_unit("u.service", runner=Unknown(_unit_text(work), challenge_for=[]), cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]
    assert "could not be established" in results[0].detail

    for spelling in ("UnsetEnvironment=CLOUDFLARE_CREDENTIALS", "UnsetEnvironment = CLOUDFLARE_CREDENTIALS"):
        unset = FakeRunner(_unit_text(work, extra=spelling), challenge_for=[])
        results = ctv.verify_unit("u.service", runner=unset, cf_get=_cf_get({}))
        assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]


def test_working_directory_tilde_fails(work: Path) -> None:
    runner = FakeRunner(_unit_text(work).replace(f"WorkingDirectory={work}", "WorkingDirectory=~"), challenge_for=[])
    results = ctv.verify_unit("u.service", runner=runner, cf_get=_cf_get({}))
    assert [(r.check, r.status) for r in results] == [("unit", ctv.STATUS_FAIL)]


def test_explicitly_empty_home_is_kept() -> None:
    spec = ctu.UnitSpec("u", user=str(os.getuid()), environment={"HOME": ""})
    env = ctu.load_environment(spec, lambda *a: None)
    assert env is not None and env["HOME"] == ""


def test_huge_numeric_ids_and_trailing_comments(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()
    with pytest.raises(KeyError, match="beyond"):
        ctv._ids(ctu.UnitSpec("u", user="99999999999", group="1"))  # pyright: ignore[reportPrivateUsage]
    (work / "conf" / "certbot-domains").write_text("  # note\nwww.example.com # trailing\n")
    lines: list[str] = []
    ctv._domains_file_names({}, work, (os.getuid(), os.getgid()), lambda *a: lines.append(a[0]))  # pyright: ignore[reportPrivateUsage]
    assert not lines
    assert ctv._domains_file_names({}, work, (os.getuid(), os.getgid()), lambda *a: None) == [  # pyright: ignore[reportPrivateUsage]
        "www.example.com # trailing"
    ]
