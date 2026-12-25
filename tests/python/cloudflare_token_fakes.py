"""Stubs shared by the cloudflare-token-verify tests: systemctl, systemd-run and Cloudflare are all faked (#317)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from app import cloudflare_token_verify as ctv
from app.cloudflare_token_run import Account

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
    monkeypatch.setattr(ctv, "_ids", lambda spec: Account(os.getuid(), os.getgid(), ()))
    monkeypatch.setattr(ctv.os, "chown", lambda *a, **k: None)
    return tmp_path


def _status(results: list[ctv.Result], check: str, subject: str) -> str:
    return next(r.status for r in results if r.check == check and r.subject == subject)
