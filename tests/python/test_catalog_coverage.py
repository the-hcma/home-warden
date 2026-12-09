"""Coverage: names the served nginx config fronts that the catalog does not list (#335)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from app.catalog_checks import CheckResult, run_all
from app.catalog_coverage import CONFIG_COVERAGE_SERVICE, check_coverage
from app.catalog_health_cli import main
from app.catalog_health_settings import served_nginx_conf


def _write_conf(directory: Path, body: str, name: str = "nginx.conf") -> Path:
    path = directory / name
    path.write_text(body)
    return path


def test_no_config_is_a_skip() -> None:
    results = check_coverage({"services": []}, None)
    assert results == [CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "skip", "no served nginx config to compare")]


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        check_coverage({"services": []}, tmp_path / "missing.conf")


def test_unparseable_config_is_an_error(tmp_path: Path) -> None:
    conf = _write_conf(tmp_path, "http { server { server_name app.example.com } }\n")
    with pytest.raises(ValueError, match="cannot parse"):
        check_coverage({"services": []}, conf)


def test_omitted_names_and_stream_ports_fail_and_catalogued_ones_do_not(tmp_path: Path) -> None:
    included = tmp_path / "included.conf"
    included.write_text("server { listen 443 ssl; server_name included.example.com; }\n")
    conf = _write_conf(
        tmp_path,
        f"""
        events {{}}
        http {{
            server {{
                listen 80;
                server_name _;
            }}
            server {{
                listen 443 ssl;
                listen [::]:443 ssl;
                server_name App.example.com other.example.com localhost my_host.example.com nginx
                    192.0.2.10
                    "" ~^regex\\.example\\.com$ *.example.com .example.com;
            }}
            # server {{ server_name commented.example.com; }}
            include {included};
        }}
        stream {{
            server {{
                listen 8883;
                proxy_pass 127.0.0.1:18883;
            }}
            server {{
                listen [::1]:9999;
                proxy_pass 127.0.0.1:19999;
            }}
            server {{
                listen unix:/tmp/example.sock;
                proxy_pass 127.0.0.1:1;
            }}
        }}
        """,
    )
    catalog = {
        "services": [
            {"name": "app", "server_name": "app.example.com"},
            {"name": "included", "server_name": "included.example.com"},
        ],
        "streams": [{"name": "mqtt", "listen_port": 8883}],
    }

    results = check_coverage(catalog, conf)

    assert [(result.service, result.status) for result in results] == [
        ("localhost", "fail"),
        ("my_host.example.com", "fail"),
        ("nginx", "fail"),
        ("other.example.com", "fail"),
        ("stream:9999", "fail"),
    ]
    assert "not in the catalog" in results[0].detail
    assert "commented.example.com" not in {result.service for result in results}


def test_a_catalog_trailing_root_dot_matches_nginx(tmp_path: Path) -> None:
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            server { listen 443 ssl; server_name app.example.com.; }
        }
        """,
    )
    catalog = {"services": [{"name": "app", "server_name": "app.example.com."}]}
    assert check_coverage(catalog, conf) == [
        CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")
    ]


def test_a_listen_range_counts_each_port(tmp_path: Path) -> None:
    conf = _write_conf(
        tmp_path,
        """
        events {}
        stream {
            server { listen 8883-8884; proxy_pass 127.0.0.1:1; }
            server { listen 127.0.0.1:9000-9001; proxy_pass 127.0.0.1:1; }
            server { listen [::]:7000-7001; proxy_pass 127.0.0.1:1; }
            server { listen unix:/tmp/example.sock; proxy_pass 127.0.0.1:1; }
        }
        """,
    )
    catalog = {"services": [], "streams": [{"name": "mqtt", "listen_port": 8883}, {"name": "one", "listen_port": 9000}]}

    results = check_coverage(catalog, conf)

    assert [result.service for result in results] == [
        "stream:7000",
        "stream:7001",
        "stream:8884",
        "stream:9001",
    ]


def test_a_nested_relative_include_counts_the_main_config_name(tmp_path: Path) -> None:
    (tmp_path / "conf.d" / "sites").mkdir(parents=True)
    (tmp_path / "sites").mkdir()
    (tmp_path / "conf.d" / "nested.conf").write_text("include sites/*.conf;\n")
    (tmp_path / "sites" / "extra.conf").write_text("server { listen 443 ssl; server_name extra.example.com; }\n")
    (tmp_path / "conf.d" / "sites" / "decoy.conf").write_text(
        "server { listen 443 ssl; server_name decoy.example.com; }\n"
    )
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            include conf.d/nested.conf;
        }
        """,
    )
    results = check_coverage({"services": []}, conf)
    assert [result.service for result in results] == ["extra.example.com"]


def test_a_numeric_single_label_is_a_hostname(tmp_path: Path) -> None:
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            server { listen 443 ssl; server_name 12345 192.0.2.10; }
        }
        """,
    )
    results = check_coverage({"services": []}, conf)
    assert [result.service for result in results] == ["12345"]


def test_a_stream_server_name_and_set_still_report_the_port(tmp_path: Path) -> None:
    conf = _write_conf(
        tmp_path,
        """
        events {}
        stream {
            server {
                listen 8883;
                server_name mqtt.example.com;
                set $name mqtt;
                proxy_pass 127.0.0.1:18883;
            }
        }
        """,
    )
    results = check_coverage({"services": [], "streams": []}, conf)
    assert [result.service for result in results] == ["stream:8883"]


def test_a_trailing_root_dot_is_the_same_hostname(tmp_path: Path) -> None:
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            server { listen 443 ssl; server_name app.example.com. other.example.com. not.a..name.; }
        }
        """,
    )
    catalog = {"services": [{"name": "app", "server_name": "app.example.com"}]}
    results = check_coverage(catalog, conf)
    assert [result.service for result in results] == ["other.example.com"]


def test_a_wildcard_include_counts_the_included_name(tmp_path: Path) -> None:
    included_dir = tmp_path / "conf.d"
    included_dir.mkdir()
    (included_dir / "extra.conf").write_text("server { listen 443 ssl; server_name extra.example.com; }\n")
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            include conf.d/*.conf;
        }
        """,
    )
    results = check_coverage({"services": []}, conf)
    assert [result.service for result in results] == ["extra.example.com"]


def test_a_wildcard_include_that_matches_nothing_is_ok(tmp_path: Path) -> None:
    (tmp_path / "conf.d").mkdir()
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            include conf.d/*.conf;
        }
        """,
    )
    assert check_coverage({"services": []}, conf) == [
        CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")
    ]


def test_an_include_cycle_is_an_error(tmp_path: Path) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text(f"events {{}}\nhttp {{ include {conf}; }}\n")
    with pytest.raises(ValueError, match="include cycle"):
        check_coverage({"services": []}, conf)


def test_the_same_file_included_twice_is_not_a_cycle(tmp_path: Path) -> None:
    included = tmp_path / "once.conf"
    included.write_text("server { listen 443 ssl; server_name once.example.com; }\n")
    conf = _write_conf(
        tmp_path,
        f"""
        events {{}}
        http {{
            include {included};
            include {included};
        }}
        """,
    )
    results = check_coverage({"services": []}, conf)
    assert [result.service for result in results] == ["once.example.com"]


def test_an_unreadable_config_is_an_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read a directory mode 000")
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    conf = blocked / "nginx.conf"
    conf.write_text("events {}\n")
    blocked.chmod(0)
    try:
        monkeypatch.setenv("HOME_NGINX_CONF", str(conf))
        with pytest.raises(ValueError, match="cannot read"):
            served_nginx_conf()
        with pytest.raises(ValueError, match="cannot read"):
            check_coverage({"services": []}, conf)
    finally:
        blocked.chmod(0o755)


def test_an_unreadable_directory_next_to_an_included_file_is_not_an_error(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read a directory mode 000")
    beside = tmp_path / "conf.d" / "sites"
    beside.mkdir(parents=True)
    (tmp_path / "sites").mkdir()
    (tmp_path / "conf.d" / "nested.conf").write_text("include sites/*.conf;\n")
    (beside / "decoy.conf").write_text("server { listen 443 ssl; server_name decoy.example.com; }\n")
    beside.chmod(0)
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            include conf.d/nested.conf;
        }
        """,
    )
    try:
        assert check_coverage({"services": []}, conf) == [
            CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")
        ]
    finally:
        beside.chmod(0o755)


def test_an_unreadable_nested_wildcard_include_is_an_error(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read a directory mode 000")
    included = tmp_path / "sites"
    included.mkdir()
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "nested.conf").write_text("include sites/*.conf;\n")
    (included / "extra.conf").write_text("server { listen 443 ssl; server_name extra.example.com; }\n")
    included.chmod(0)
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            include conf.d/nested.conf;
        }
        """,
    )
    try:
        with pytest.raises(ValueError, match="cannot list include"):
            check_coverage({"services": []}, conf)
    finally:
        included.chmod(0o755)


def test_an_unreadable_wildcard_include_is_an_error(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read a directory mode 000")
    included_dir = tmp_path / "conf.d"
    included_dir.mkdir()
    (included_dir / "extra.conf").write_text("server { listen 443 ssl; server_name extra.example.com; }\n")
    included_dir.chmod(0)
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            include conf.d/*.conf;
        }
        """,
    )
    try:
        with pytest.raises(ValueError, match="cannot list include"):
            check_coverage({"services": []}, conf)
    finally:
        included_dir.chmod(0o755)


def test_a_complete_catalog_is_ok(tmp_path: Path) -> None:
    conf = _write_conf(
        tmp_path,
        """
        events {}
        http {
            server { listen 443 ssl; server_name app.example.com; }
        }
        stream {
            server { listen 127.0.0.1:8883; proxy_pass 127.0.0.1:18883; }
        }
        """,
    )
    catalog = {
        "services": [{"name": "app", "server_name": "app.example.com"}],
        "streams": [{"name": "mqtt", "listen_port": 8883}],
    }
    assert check_coverage(catalog, conf) == [
        CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")
    ]


def test_run_all_omits_coverage_unless_asked(tmp_path: Path) -> None:
    catalog = {"services": [{"name": "svc", "kind": "static"}]}
    bare = run_all(
        catalog,
        certs_live_dir=tmp_path,
        alert_days=10,
        cf_headers=None,
        local_dns_port=853,
        timeout=1,
        max_retries=0,
        skip_cert=True,
        skip_client_cert=True,
        skip_dns=True,
        skip_local_dns=True,
        skip_upstream=True,
    )
    assert bare == [CheckResult("svc", "runtime", "skip", "no unit declared")]
    covered = run_all(
        catalog,
        certs_live_dir=tmp_path,
        alert_days=10,
        cf_headers=None,
        local_dns_port=853,
        timeout=1,
        max_retries=0,
        skip_cert=True,
        skip_client_cert=True,
        skip_dns=True,
        skip_local_dns=True,
        skip_upstream=True,
        nginx_conf=None,
    )
    assert covered == [
        CheckResult("svc", "runtime", "skip", "no unit declared"),
        CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "skip", "no served nginx config to compare"),
    ]


def test_served_nginx_conf_resolution(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("app.catalog_health_settings.Path.home", lambda: tmp_path)
    monkeypatch.delenv("HOME_NGINX_CONF", raising=False)
    assert served_nginx_conf() is None

    monkeypatch.setenv("HOME_NGINX_CONF", "")
    assert served_nginx_conf() is None

    former = tmp_path / "home" / "nginx" / "server"
    former.mkdir(parents=True)
    (former / "nginx.conf").write_text("events {}\n")
    assert served_nginx_conf() == former / "nginx.conf"

    current = tmp_path / "home" / "nginx" / "conf"
    current.mkdir(parents=True)
    (current / "nginx.conf").write_text("events {}\n")
    assert served_nginx_conf() == current / "nginx.conf"

    pointed = tmp_path / "pointed.conf"
    pointed.write_text("events {}\n")
    monkeypatch.setenv("HOME_NGINX_CONF", str(pointed))
    assert served_nginx_conf() == pointed

    monkeypatch.setenv("HOME_NGINX_CONF", str(tmp_path / "missing.conf"))
    with pytest.raises(FileNotFoundError):
        served_nginx_conf()


def test_cli_parse_error_exits_2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    catalog_path = tmp_path / "services.json"
    catalog_path.write_text(json.dumps({"services": []}))
    conf = _write_conf(tmp_path, "http { server { server_name app.example.com } }\n")
    monkeypatch.setattr(
        sys,
        "argv",
        ["catalog-health-check", "--services-json", str(catalog_path), "--skip-dns", "--skip-upstream"],
    )
    monkeypatch.setattr("app.catalog_health_cli.enforce_host_guard", lambda caller: True)
    monkeypatch.setattr("app.catalog_health_cli.served_nginx_conf", lambda: conf)
    assert main() == 2
    assert "cannot parse" in capsys.readouterr().err


def test_the_heal_and_web_units_compare_the_nginx_config_setup_service_resolved() -> None:
    root = Path(__file__).resolve().parents[2] / "etc" / "systemd"
    line = 'Environment="HOME_NGINX_CONF=@@HOME_NGINX_CONF@@"'
    for name in ("home-warden-catalog-heal.service", "home-warden.service"):
        assert line in (root / name).read_text()
