"""Tests for app.cutover_preflight and its CLI (#187). Every subprocess and connect is stubbed."""

from __future__ import annotations

import datetime
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.cutover_preflight import Context, _upstream_hostport, parse_conf, run_preflight
from app.cutover_preflight_cli import main

NOW = datetime.datetime(2026, 9, 30, tzinfo=datetime.timezone.utc)

CONF = """
# comment with proxy_pass http://ignored:1;
server {
  listen 443 ssl;
  listen [::]:443 ssl;
  server_name app.example.com www.example.com _;
  ssl_certificate {cert};
  ssl_certificate_key {key};
  location / { proxy_pass http://127.0.0.1:8001; }
  location /v { proxy_pass http://$upstream; }
  location /s { proxy_pass http://unix:/run/x.sock; }
}
"""


def _cert(path: Path, days: int) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _proc(rc: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], rc, out, err)


@pytest.fixture
def ctx(tmp_path: Path) -> Context:
    cert, key = tmp_path / "fullchain.pem", tmp_path / "privkey.pem"
    _cert(cert, 90)
    key.write_text("k")
    key.chmod(0o640)
    conf = tmp_path / "nginx.conf"
    conf.write_text("x")
    dump = CONF.replace("{cert}", str(cert)).replace("{key}", str(key))
    domains = tmp_path / "certbot-domains"
    domains.write_text("app.example.com\nwww.example.com\n")
    cf, secret = tmp_path / "cloudflare.ini", tmp_path / "session-secret"
    cf.write_text("dns_cloudflare_api_token = tok\n")
    secret.write_text("x")
    for f in (cf, secret):
        f.chmod(0o600)
    pki = tmp_path / "pki"
    (pki / "ca").mkdir(parents=True)
    (pki / "ca").chmod(0o700)

    def run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        if "-T" in cmd:
            return _proc(out=dump)
        if cmd[0] == "nginx":
            return _proc(err="nginx version: nginx/1.28.3")
        if cmd[0] == "systemctl":
            return _proc(out="systemd 259 (259-1)")
        if cmd[0] == "git":
            return _proc(rc=128, err="fatal: not a git repository")
        if cmd[0] == "ss":
            return _proc(out="LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n")
        return _proc()

    return Context(
        nginx_conf=conf,
        repo_dir=tmp_path,
        scratch_dir=tmp_path / "scratch",
        certbot_domains=domains,
        cloudflare_credentials=cf,
        session_secret=secret,
        pki_store=pki,
        run=run,
        connect=lambda host, port, timeout: True,
        which=lambda name: f"/usr/bin/{name}",
        is_executable=lambda path: True,
        now=lambda: NOW,
        use_sudo=False,
    )


def _by_name(results, name: str):
    return [r for r in results if r.name == name or r.name.startswith(name)]


def test_parse_conf_ignores_comments_and_wildcards() -> None:
    parsed = parse_conf(CONF.replace("{cert}", "/c").replace("{key}", "/k"))
    assert parsed["server_names"] == {"app.example.com", "www.example.com"}
    assert "http://ignored:1" not in parsed["proxy_pass"]
    assert "[::]:443 ssl" in parsed["listens"]


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://127.0.0.1:8001", ("127.0.0.1", 8001)),
        ("https://backend.example.internal/x", ("backend.example.internal", 443)),
        ("http://[::1]:9000/", ("::1", 9000)),
        ("http://$upstream", None),
        ("http://unix:/run/x.sock", None),
        ("backend", None),
        ("db.example.internal:5432", ("db.example.internal", 5432)),  # stream {} proxy_pass
        ("http://[::1]:$port", None),
        ("http://[::1]:abc", None),
    ],
)
def test_upstream_hostport(url: str, expected) -> None:
    assert _upstream_hostport(url) == expected


def test_healthy_host_has_no_failures(ctx: Context) -> None:
    results = run_preflight(ctx)
    assert [r for r in results if r.status == "fail"] == []
    assert _by_name(results, "upstream:127.0.0.1:8001")[0].status == "ok"
    assert _by_name(results, "ipv6")[0].status == "ok"
    assert _by_name(results, "domains")[0].status == "ok"


def test_unreachable_upstream_fails(ctx: Context) -> None:
    ctx.connect = lambda host, port, timeout: False
    assert _by_name(run_preflight(ctx), "upstream:127.0.0.1:8001")[0].status == "fail"


def test_expiring_cert_and_world_readable_key_fail(ctx: Context, tmp_path: Path) -> None:
    _cert(tmp_path / "fullchain.pem", 10)
    (tmp_path / "privkey.pem").chmod(0o644)
    results = run_preflight(ctx)
    assert _by_name(results, "cert:")[0].status == "fail"
    assert _by_name(results, "key:")[0].status == "fail"


def test_missing_tool_and_old_systemd_fail(ctx: Context) -> None:
    ctx.which = lambda name: None if name == "gpg" else f"/usr/bin/{name}"
    base_run = ctx.run
    ctx.run = lambda cmd, t: _proc(out="systemd 255") if cmd[0] == "systemctl" else base_run(cmd, t)
    results = run_preflight(ctx)
    assert _by_name(results, "tool:gpg")[0].status == "fail"
    # scripts/bootstrap only warns here: setup-service can still pin the host by hostname
    assert _by_name(results, "systemd-version")[0].status == "warn"


def test_listener_on_443_is_only_a_warning(ctx: Context) -> None:
    base_run = ctx.run
    ctx.run = lambda cmd, t: _proc(out="LISTEN 0 511 0.0.0.0:443 0.0.0.0:*\n") if cmd[0] == "ss" else base_run(cmd, t)
    assert _by_name(run_preflight(ctx), "port:443")[0].status == "warn"


def test_domain_coverage_reports_gaps(ctx: Context) -> None:
    ctx.certbot_domains.write_text("app.example.com\nold.example.com\n")
    ctx.catalog = {"services": [{"name": "a", "server_name": "app.example.com"}, {"server_name": "new.example.com"}]}
    results = run_preflight(ctx)
    assert _by_name(results, "domain:www.example.com")[0].status == "warn"
    assert _by_name(results, "domain:old.example.com")[0].status == "warn"
    assert _by_name(results, "catalog:www.example.com")[0].status == "warn"
    assert _by_name(results, "catalog:new.example.com")[0].status == "fail"


def test_secret_modes_and_missing_files(ctx: Context) -> None:
    ctx.cloudflare_credentials.chmod(0o644)
    ctx.session_secret.unlink()
    (ctx.pki_store / "ca").chmod(0o755)
    by = {r.name: r for r in run_preflight(ctx)}
    assert by["cloudflare.ini"].status == "fail"
    assert by["session-secret"].status == "warn"  # the web UI is opt-in; the secret is created on demand
    assert by["pki-store"].status == "fail"


def test_a_scoped_token_in_cloudflare_ini_is_ok(ctx: Context) -> None:
    result = _by_name(run_preflight(ctx), "cloudflare-credentials")[0]
    assert result.status == "ok" and "API token is configured" in result.detail and "not checked" in result.detail


def test_the_global_api_key_in_cloudflare_ini_is_a_warning_that_names_the_fix(ctx: Context) -> None:
    ctx.cloudflare_credentials.write_text("dns_cloudflare_email = ops@example.com\ndns_cloudflare_api_key = k\n")
    result = _by_name(run_preflight(ctx), "cloudflare-credentials")[0]
    assert result.status == "warn"
    assert "global API key" in result.detail and "dns_cloudflare_api_token" in result.detail
    assert "ops@example.com" not in result.detail


def test_a_token_next_to_the_email_or_key_fails_because_certbot_refuses_the_mix(ctx: Context) -> None:
    for extra in ("dns_cloudflare_email = a@example.com\n", "dns_cloudflare_api_key = k\n"):
        ctx.cloudflare_credentials.write_text("dns_cloudflare_api_token = tok\n" + extra)
        result = _by_name(run_preflight(ctx), "cloudflare-credentials")[0]
        assert result.status == "fail" and "refuses that mix" in result.detail


def test_the_example_placeholder_and_a_repeated_key_fail_the_credentials_check(ctx: Context) -> None:
    example = Path(__file__).resolve().parents[2] / "conf" / "cloudflare.ini.example"
    ctx.cloudflare_credentials.write_text(example.read_text())
    result = _by_name(run_preflight(ctx), "cloudflare-credentials")[0]
    assert result.status == "fail" and "placeholder" in result.detail
    ctx.cloudflare_credentials.write_text("dns_cloudflare_api_token = a\ndns_cloudflare_api_token = b\n")
    assert _by_name(run_preflight(ctx), "cloudflare-credentials")[0].status == "fail"


def test_a_wrapped_multiline_token_fails_the_credentials_check_without_echoing_it(ctx: Context) -> None:
    ctx.cloudflare_credentials.write_text('dns_cloudflare_api_token = """secret-one\nsecret-two"""\n')
    result = _by_name(run_preflight(ctx), "cloudflare-credentials")[0]
    assert result.status == "fail" and "dns_cloudflare_api_token" in result.detail
    assert "secret-" not in result.detail


def test_a_value_reference_that_crashes_the_parser_is_a_failed_check_not_an_aborted_preflight(ctx: Context) -> None:
    ctx.cloudflare_credentials.write_text("secret_list = a, b\ndns_cloudflare_api_token = %(secret_list)s\n")
    result = _by_name(run_preflight(ctx), "cloudflare-credentials")[0]
    assert result.status == "fail" and "secret_" not in result.detail


def test_a_blank_token_fails_the_credentials_check(ctx: Context) -> None:
    ctx.cloudflare_credentials.write_text('dns_cloudflare_api_token = " "\n')
    result = _by_name(run_preflight(ctx), "cloudflare-credentials")[0]
    assert result.status == "fail" and "blank dns_cloudflare_api_token" in result.detail


def test_a_missing_credentials_file_still_reports_the_credentials_check(ctx: Context) -> None:
    ctx.cloudflare_credentials.unlink()
    by = {r.name: r for r in run_preflight(ctx)}
    assert by["cloudflare.ini"].status == "fail"
    assert by["cloudflare-credentials"].status == "fail" and "missing" in by["cloudflare-credentials"].detail


def test_the_certbot_dry_run_is_skipped_when_the_credentials_check_fails_and_says_why(ctx: Context) -> None:
    started: list[list[str]] = []
    original = ctx.run

    def run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        started.append(cmd)
        return original(cmd, timeout)

    ctx.run = run
    ctx.certbot_dry_run = True
    ctx.cloudflare_credentials.write_text('dns_cloudflare_api_token = "secret-tok" trailing\n')
    by = {r.name: r for r in run_preflight(ctx)}
    assert by["cloudflare-credentials"].status == "fail"
    assert by["certbot-dry-run"].status == "warn" and "skipped" in by["certbot-dry-run"].detail
    assert not [cmd for cmd in started if cmd and cmd[0].endswith("cert-renewer")]


def _with_git(ctx: Context, answers: dict[str, subprocess.CompletedProcess[str] | Exception]) -> list[list[str]]:
    """Make the preflight's own commands answer as given, keep the rest, and record what was started. The credentials
    file sits where cert-renewer's link-runtime-conf would replace it (the checkout's own conf/cloudflare.ini)."""
    started: list[list[str]] = []
    original = ctx.run
    conf = ctx.repo_dir / "conf"
    conf.mkdir(exist_ok=True)
    (conf / "cloudflare.ini").write_text("dns_cloudflare_api_token = tok\n")
    (conf / "cloudflare.ini").chmod(0o600)
    ctx.cloudflare_credentials = conf / "cloudflare.ini"
    ctx.certbot_dry_run = True

    def run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        started.append(cmd)
        if cmd[0] == "git":
            answer = answers["worktree" if "worktree" in cmd else "inside"]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return original(cmd, timeout)

    ctx.run = run
    return started


def _ran_cert_renewer(started: list[list[str]]) -> bool:
    return any(cmd and cmd[0].endswith("cert-renewer") for cmd in started)


def test_the_certbot_dry_run_is_skipped_in_a_linked_worktree_whose_primary_has_the_file(
    ctx: Context, tmp_path: Path
) -> None:
    primary = tmp_path / "primary"
    (primary / "conf").mkdir(parents=True)
    (primary / "conf" / "cloudflare.ini").write_text("x")
    started = _with_git(
        ctx,
        {"inside": _proc(out="true\n"), "worktree": _proc(out=f"worktree {primary}\nHEAD abc\n\nworktree /other\n")},
    )
    result = _by_name(run_preflight(ctx), "certbot-dry-run")[0]
    assert result.status == "warn" and "linked worktree" in result.detail
    assert not _ran_cert_renewer(started)


def test_a_primary_clone_with_a_separate_git_dir_still_gets_its_dry_run(ctx: Context) -> None:
    # Its .git is a file, but git names this very checkout as the primary one.
    started = _with_git(
        ctx, {"inside": _proc(out="true\n"), "worktree": _proc(out=f"worktree {ctx.repo_dir}\nHEAD abc\n")}
    )
    run_preflight(ctx)
    assert _ran_cert_renewer(started)


def test_a_linked_worktree_whose_primary_has_no_credentials_file_still_gets_its_dry_run(
    ctx: Context, tmp_path: Path
) -> None:
    primary = tmp_path / "primary"
    primary.mkdir()
    started = _with_git(ctx, {"inside": _proc(out="true\n"), "worktree": _proc(out=f"worktree {primary}\nHEAD abc\n")})
    run_preflight(ctx)
    assert _ran_cert_renewer(started)


def test_a_credentials_file_elsewhere_is_not_touched_by_the_relink_so_the_dry_run_runs(
    ctx: Context, tmp_path: Path
) -> None:
    primary = tmp_path / "primary"
    (primary / "conf").mkdir(parents=True)
    (primary / "conf" / "cloudflare.ini").write_text("x")
    started = _with_git(ctx, {"inside": _proc(out="true\n"), "worktree": _proc(out=f"worktree {primary}\nHEAD abc\n")})
    elsewhere = tmp_path / "elsewhere.ini"
    elsewhere.write_text("dns_cloudflare_api_token = tok\n")
    elsewhere.chmod(0o600)
    ctx.cloudflare_credentials = elsewhere
    run_preflight(ctx)
    assert _ran_cert_renewer(started)


def test_git_missing_or_not_a_worktree_means_no_relink_and_the_dry_run_runs(ctx: Context) -> None:
    started = _with_git(ctx, {"inside": FileNotFoundError("git"), "worktree": _proc()})
    run_preflight(ctx)
    assert _ran_cert_renewer(started)
    started = _with_git(ctx, {"inside": _proc(rc=128, err="fatal: not a git repository"), "worktree": _proc()})
    run_preflight(ctx)
    assert _ran_cert_renewer(started)


def test_the_dry_run_is_skipped_with_a_reason_when_git_does_not_name_the_primary_checkout(ctx: Context) -> None:
    started = _with_git(ctx, {"inside": _proc(out="true\n"), "worktree": _proc(out="")})
    result = _by_name(run_preflight(ctx), "certbot-dry-run")[0]
    assert result.status == "warn" and "did not say which checkout is the primary" in result.detail
    assert not _ran_cert_renewer(started)


def test_the_certbot_dry_run_still_runs_when_the_credentials_check_passes(ctx: Context) -> None:
    started: list[list[str]] = []
    original = ctx.run

    def run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        started.append(cmd)
        return original(cmd, timeout)

    ctx.run = run
    ctx.certbot_dry_run = True
    run_preflight(ctx)
    assert [cmd for cmd in started if cmd and cmd[0].endswith("cert-renewer")]


def test_cloudflare_ini_that_is_not_a_regular_file_fails_the_credentials_check(ctx: Context) -> None:
    ctx.cloudflare_credentials.unlink()
    ctx.cloudflare_credentials.mkdir(mode=0o700)
    assert _by_name(run_preflight(ctx), "cloudflare-credentials")[0].status == "fail"


def test_unusable_cloudflare_credentials_fail_the_preflight(ctx: Context) -> None:
    ctx.cloudflare_credentials.write_text("dns_cloudflare_api_tokenn = tok\n")
    assert _by_name(run_preflight(ctx), "cloudflare-credentials")[0].status == "fail"


def test_no_pki_store_is_a_warning(ctx: Context) -> None:
    (ctx.pki_store / "ca").rmdir()
    assert _by_name(run_preflight(ctx), "pki-store")[0].status == "warn"


def test_nginx_t_failure_stops_conf_dependent_checks(ctx: Context) -> None:
    ctx.run = lambda cmd, t: _proc(rc=1, err="nginx: [emerg] bad\n") if "-T" in cmd else _proc()
    results = run_preflight(ctx)
    assert _by_name(results, "nginx -t")[0].status == "fail"
    assert not _by_name(results, "upstream")


def test_certbot_dry_run_failure_and_skip(ctx: Context) -> None:
    base_run = ctx.run
    ran: list[list[str]] = []

    def run(cmd, t):
        ran.append(cmd)
        return _proc(rc=1) if cmd[-1] == "--dry-run" else base_run(cmd, t)

    ctx.run = run
    assert _by_name(run_preflight(ctx), "certbot-dry-run")[0].status == "warn"  # opt-in: not run by default
    assert not any(c[-1] == "--dry-run" for c in ran)
    ctx.certbot_dry_run = True
    assert _by_name(run_preflight(ctx), "certbot-dry-run")[0].status == "fail"


def test_cli_exit_code(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setenv("HOME_NGINX_CONF", str(tmp_path / "missing.conf"))
    monkeypatch.setenv("SERVICES_JSON_PATH", str(tmp_path / "none.json"))
    monkeypatch.setattr(sys, "argv", ["cutover-preflight", "--no-sudo"])
    assert main() == 1
    assert "FAIL nginx-conf" in capsys.readouterr().out


def test_default_runner_turns_missing_binary_and_timeout_into_results() -> None:
    from app.cutover_preflight import default_runner

    missing = default_runner(["definitely-not-a-binary-xyz"], 1)
    assert missing.returncode == 127 and "not found" in missing.stderr
    slow = default_runner([sys.executable, "-c", "import time; time.sleep(5)"], 0.2)
    assert slow.returncode == 124 and "timed out" in slow.stderr


def test_missing_nginx_is_a_report_not_a_traceback(ctx: Context) -> None:
    from app.cutover_preflight import default_runner

    ctx.run = lambda cmd, t: default_runner(["definitely-not-a-binary-xyz"], 1)
    results = run_preflight(ctx)
    assert _by_name(results, "nginx -t")[0].status == "fail"


def test_hash_inside_a_directive_does_not_hide_it() -> None:
    conf = (
        "server { server_name a.example.com; return 301 https://$host$request_uri#x; proxy_pass http://127.0.0.1:1; }"
    )
    assert "http://127.0.0.1:1" in parse_conf(conf)["proxy_pass"]
    commented = "# proxy_pass http://no:1;\nserver { proxy_pass http://yes:2; # trailing proxy_pass http://no:3;\n}"
    assert parse_conf(commented)["proxy_pass"] == {"http://yes:2"}


def test_named_upstream_groups_are_expanded() -> None:
    conf = (
        "upstream backend { server 10.0.0.5:8080; server 10.0.0.6:8080 weight=2; }\n"
        "server { proxy_pass http://backend; }"
    )
    assert parse_conf(conf)["proxy_pass"] == {"tcp://10.0.0.5:8080", "tcp://10.0.0.6:8080"}
    assert _upstream_hostport("tcp://10.0.0.5:8080") == ("10.0.0.5", 8080)


def test_nginx_t_uses_the_service_prefix(ctx: Context) -> None:
    seen: list[list[str]] = []
    base_run = ctx.run
    ctx.run = lambda cmd, t: (seen.append(cmd), base_run(cmd, t))[1]
    run_preflight(ctx)
    t_cmd = next(c for c in seen if "-T" in c)
    assert t_cmd[t_cmd.index("-p") + 1] == f"{ctx.scratch_dir}/"


def test_certbot_is_checked_where_cert_renewer_runs_it(ctx: Context) -> None:
    # /snap/bin/certbot is on PATH, but cert-renewer wants ${CERTBOT:-/usr/bin/certbot}.
    ctx.which = lambda name: f"/snap/bin/{name}" if name == "certbot" else f"/usr/bin/{name}"
    ctx.is_executable = lambda path: path != "/usr/bin/certbot"
    result = _by_name(run_preflight(ctx), "tool:certbot")[0]
    assert result.status == "fail" and "/usr/bin/certbot" in result.detail
    ctx.certbot = "/snap/bin/certbot"
    ctx.is_executable = lambda path: path == "/snap/bin/certbot"
    assert _by_name(run_preflight(ctx), "tool:certbot")[0].status == "ok"


def test_indented_comment_in_certbot_domains_is_not_a_domain(ctx: Context) -> None:
    ctx.certbot_domains.write_text("app.example.com\nwww.example.com\n  # old.example.com\n")
    assert _by_name(run_preflight(ctx), "domains")[0].status == "ok"
