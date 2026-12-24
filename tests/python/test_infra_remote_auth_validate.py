"""The offline shape check (`probes-valid`) of an http probe's `auth` setting (#423): nothing is read or resolved."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import infra_remote


def _check(tmp_path: Path, entry: str) -> list:
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    path.write_text(f"probes:\n  - {entry}\n")
    return infra_remote.check_probes(tmp_path)


def test_the_offline_validator_accepts_the_shape(tmp_path: Path) -> None:
    entry = '{id: http:phone, kind: http, url: "http://192.168.1.9/status", auth: {basic_file: /etc/home-warden/phone}}'
    assert [r.status for r in _check(tmp_path, entry)] == ["ok"]


@pytest.mark.parametrize(
    "auth",
    [
        "{basic_file: relative/login}",
        "{basic_file: /etc/../login}",
        "{basic_file: //etc/phone}",
        "{basic_file: /etc//phone}",
        "{basic_file: /etc/phone/}",
        '{basic_file: ""}',
        "{basic_file: /etc/home-warden/phone, password: hunter2}",
        '{basic: "admin:hunter2"}',
        '"admin:hunter2"',
        "{}",
    ],
)
def test_the_offline_validator_rejects_a_secret_or_a_bad_path(tmp_path: Path, auth: str) -> None:
    entry = f'{{id: http:phone, kind: http, url: "https://phone.example.com", auth: {auth}}}'
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "hunter2" not in result.detail


def test_the_offline_validator_rejects_a_login_to_a_public_address_over_http(tmp_path: Path) -> None:
    entry = '{id: http:phone, kind: http, url: "http://8.8.8.8/status", auth: {basic_file: /etc/phone}}'
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "private address" in result.detail


def test_the_offline_validator_still_rejects_a_login_in_the_url(tmp_path: Path) -> None:
    entry = (
        '{id: http:phone, kind: http, url: "https://admin:hunter2@phone.example.com", auth: {basic_file: /etc/phone}}'
    )
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "hunter2" not in result.detail


@pytest.mark.parametrize("status", [401, 403])
def test_the_offline_validator_refuses_an_expected_401_or_403_with_a_login(tmp_path: Path, status: int) -> None:
    url = '"https://phone.example.com"'
    entry = f"{{id: http:phone, kind: http, url: {url}, expect_status: {status}, auth: {{basic_file: /etc/phone}}}}"
    [result] = _check(tmp_path, entry)
    assert result.status == "fail"
    assert "cannot be 401 or 403" in result.detail
