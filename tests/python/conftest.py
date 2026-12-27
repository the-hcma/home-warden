"""Shared pytest settings."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_config_home(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    # The served catalog (app.catalog_checks.load_served_catalog) merges in the web UI vhost when config.toml sets
    # `fqdn`: point XDG_CONFIG_HOME at a private directory so no test reads the operator's real config. The web UI lets
    # in only the accounts named in `admin_users`, so the accounts the tests log in as are named there; a test that
    # needs another list passes `admin_users=` to create_app or writes its own config.toml.
    config_home = tmp_path_factory.mktemp("xdg-config")
    (config_home / "home-warden").mkdir()
    (config_home / "home-warden" / "config.toml").write_text('admin_users = ["alice", "tester"]\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))


@pytest.fixture(autouse=True)
def _no_answer_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    # The authoritative-answer check after a DNS write retries with a delay (DNS_SYNC_ANSWER_DELAY_S): no test sleeps.
    # The attempt count is pinned too, to a value other than the built-in default (5) so that a test can tell the pin is
    # in place, and an operator's environment cannot change what the tests expect; a test that needs another value
    # sets it in its own body.
    monkeypatch.setenv("DNS_SYNC_ANSWER_DELAY_S", "0")
    monkeypatch.setenv("DNS_SYNC_ANSWER_TRIES", "7")
    # An invalid DYNAMIC_DNS_RESEND_SEC in the operator's environment would abort CLI tests before they run.
    monkeypatch.delenv("DYNAMIC_DNS_RESEND_SEC", raising=False)


@pytest.fixture(autouse=True)
def _isolated_wardenette_reports(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    # Host reports (#383) live under the scratch directory: no test reads or writes the operator's real ones.
    monkeypatch.setenv("WARDENETTE_REPORTS_DIR", str(tmp_path_factory.mktemp("wardenette-reports")))
    monkeypatch.delenv("WARDENETTE_GRACE_SEC", raising=False)


@pytest.fixture(autouse=True)
def _no_host_resource_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    # The host resource rows (#443) describe the machine the tests run on, which differs from one machine to the next
    # (a laptop has no /proc, a CI runner has a full disk now and then): the tests that count rows or check an exit code
    # would depend on the host. Tests of the probe itself import it from app.infra_host_resources, which is not patched,
    # and a test that needs the rows in a report patches the name again.
    monkeypatch.setattr("app.infra_health.probe_host_resources_with", lambda *_args, **_kwargs: [])
    monkeypatch.setattr("app.api.catalog_health_routes.probe_host_resources", lambda **_kwargs: [])


@pytest.fixture(autouse=True)
def _no_host_rpz_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    # The rpz-provision probe (thehcma/home-warden#376) turns itself on when RPZ_FETCH_USER is set and then reads the
    # host's accounts and runs rec_control, and the fetchers read their retry and state settings from the same kind of
    # variables: an operator's environment must not change what unrelated tests do or expect, or let one write the
    # operator's real state file.
    names = [
        "RPZ_DIR",
        "RPZ_DIR_MODE",
        "RPZ_FETCH_GROUP",
        "RPZ_FETCH_USER",
        "RPZ_PROVISION_COMPARE",
        "RPZ_PROVISION_EXCEPTIONS",
        "RPZ_PROVISION_HOME",
        "RPZ_REC_CONTROL",
        "RPZ_RECURSOR_CONF",
        "RPZ_RECURSOR_ROOT",
        "RPZ_RECURSOR_USER",
        "RPZ_SCRIPTS",
        "RPZ_SOCKET_DIR",
    ]
    for prefix in ("RPZ_ADS", "RPZ_TIF"):
        names += [
            f"{prefix}_ALERT_TO",
            f"{prefix}_MAIL_CMD",
            f"{prefix}_RELOAD_CMD",
            f"{prefix}_RELOAD_RETRIES",
            f"{prefix}_RELOAD_RETRY_DELAY_SEC",
            f"{prefix}_STATE_FILE",
        ]
    for name in names:
        monkeypatch.delenv(name, raising=False)
