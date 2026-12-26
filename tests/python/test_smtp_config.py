"""Tests for app.smtp_config."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.home_warden_config import HomeWardenConfig, load_config
from app.smtp_config import (
    SmtpConfig,
    SmtpConfigStorageError,
    SmtpConfigUpdate,
    delete_smtp_config,
    load_smtp_config,
    load_smtp_config_strict,
    save_smtp_config,
    smtp_send_ready,
)


def _update(**overrides) -> SmtpConfigUpdate:
    defaults = {
        "from_address": "alerts@example.com",
        "host": "smtp.example.com",
        "mail_domain": "example.com",
        "password": "s3cret",
        "port": 587,
        "username": "alerts",
    }
    defaults.update(overrides)
    return SmtpConfigUpdate(**defaults)


def test_load_smtp_config_returns_none_when_unset(tmp_path: Path) -> None:
    assert load_smtp_config(tmp_path / "config.toml") is None


def test_save_and_load_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    saved = save_smtp_config(_update(), path)

    assert saved == SmtpConfig(
        from_address="alerts@example.com",
        host="smtp.example.com",
        mail_domain="example.com",
        password="s3cret",
        port=587,
        username="alerts",
    )
    assert load_smtp_config(path) == saved


def test_save_and_load_round_trips_the_display_name(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    saved = save_smtp_config(_update(from_display_name="House Warden"), path)
    assert saved.from_display_name == "House Warden"
    loaded = load_smtp_config(path)
    assert loaded is not None
    assert loaded.from_display_name == "House Warden"
    assert loaded.from_address == "alerts@example.com"


def test_save_smtp_config_is_chmod_600(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(_update(), path)
    assert (path.stat().st_mode & 0o777) == 0o600


def test_save_smtp_config_preserves_other_top_level_keys(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('fqdn = "warden.example.com"\n')

    save_smtp_config(_update(), path)

    assert 'fqdn = "warden.example.com"' in path.read_text()
    assert load_smtp_config(path) is not None
    # Regression: a naive rewrite that only round-trips through this
    # module's own reader (not home_warden_config's) could silently
    # corrupt the fqdn value another loader depends on.
    assert load_config(path) == HomeWardenConfig(fqdn="warden.example.com")


def test_save_smtp_config_none_display_name_keeps_the_stored_name(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(_update(from_display_name="House Warden"), path)

    resaved = save_smtp_config(_update(from_display_name=None, from_address="other@example.com"), path)

    assert resaved.from_display_name == "House Warden"
    assert resaved.from_address == "other@example.com"


def test_save_smtp_config_none_password_keeps_existing_for_the_same_relay(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(_update(password="original"), path)

    resaved = save_smtp_config(_update(password=None, from_address="other@example.com"), path)

    assert resaved.password == "original"
    assert resaved.from_address == "other@example.com"


@pytest.mark.parametrize(
    "different",
    [{"host": "smtp2.example.com"}, {"port": 465}, {"username": "someone-else"}, {"host": " smtp2.example.com "}],
)
def test_save_smtp_config_none_password_is_cleared_when_the_relay_changes(tmp_path: Path, different: dict) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(_update(password="original"), path)

    resaved = save_smtp_config(_update(password=None, **different), path)

    assert resaved.password == ""  # a secret issued for one relay is never carried over to another


def test_a_save_that_races_an_edit_to_another_relay_does_not_carry_that_relays_password(
    tmp_path: Path, monkeypatch
) -> None:
    import app.smtp_config as smtp_config

    path = tmp_path / "config.toml"
    save_smtp_config(_update(host="relay-a.example.com", password="password-a"), path)
    real_write_temp = smtp_config._write_temp
    edits = []

    def switch_to_relay_b_after_the_read(target: Path, text: str) -> str:
        if not edits:  # an edit lands between this save's read (relay A) and its replace
            edits.append(True)
            # Written directly: save_smtp_config would wait for the lock this save is holding.
            target.write_text(
                '[smtp]\nfrom_address = "alerts@example.com"\nhost = "relay-b.example.com"\n'
                'mail_domain = "example.com"\npassword = "password-b"\nport = 587\nusername = "alerts"\n'
            )
        return real_write_temp(target, text)

    monkeypatch.setattr(smtp_config, "_write_temp", switch_to_relay_b_after_the_read)

    saved = save_smtp_config(_update(host="relay-a.example.com", password=None), path)

    assert saved.host == "relay-a.example.com"
    assert saved.password == ""  # not relay B's password, which the retry now finds on disk
    stored = load_smtp_config(path)
    assert stored is not None and stored.host == "relay-a.example.com" and stored.password == ""


def test_save_smtp_config_empty_string_password_clears_it(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(_update(password="original"), path)

    resaved = save_smtp_config(_update(password=""), path)

    assert resaved.password == ""


def test_delete_smtp_config_removes_table_but_keeps_fqdn(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('fqdn = "warden.example.com"\n')
    save_smtp_config(_update(), path)

    delete_smtp_config(path)

    assert load_smtp_config(path) is None
    assert 'fqdn = "warden.example.com"' in path.read_text()


def test_delete_smtp_config_on_missing_file_is_a_noop(tmp_path: Path) -> None:
    delete_smtp_config(tmp_path / "config.toml")  # must not raise


def test_toml_string_values_are_escaped(tmp_path: Path) -> None:
    # A password containing a quote and a backslash must round-trip exactly,
    # not corrupt the rendered TOML file into something tomllib can't parse.
    path = tmp_path / "config.toml"
    tricky = 'p@ss"w\\ord'
    save_smtp_config(_update(password=tricky), path)

    reloaded = load_smtp_config(path)
    assert reloaded is not None
    assert reloaded.password == tricky


def test_toml_string_values_escape_arbitrary_control_characters(tmp_path: Path) -> None:
    # Regression: only \n \t \r were escaped -- any other control
    # character (vertical tab, ESC, ...) wrote an invalid TOML file that
    # tomllib itself couldn't parse back, silently "losing" the settings
    # (and fqdn alongside them) on the very next read.
    path = tmp_path / "config.toml"
    tricky = "line1\x0bline2\x1bend"  # vertical tab + ESC
    save_smtp_config(_update(password=tricky), path)

    reloaded = load_smtp_config(path)
    assert reloaded is not None
    assert reloaded.password == tricky


def test_write_toml_dict_is_never_briefly_world_readable(tmp_path: Path) -> None:
    # Regression: write_text() then chmod() leaves a real window (and, on
    # a crash between the two calls, a permanent state) where this file --
    # now holding a relay password -- sits at the process umask's default
    # mode rather than operator-only. Same pattern app/home_warden_auth.py
    # already avoids for the session secret.
    path = tmp_path / "config.toml"
    original_umask = os.umask(0o022)  # a typical default, deliberately loose
    try:
        save_smtp_config(_update(), path)
    finally:
        os.umask(original_umask)

    assert (path.stat().st_mode & 0o777) == 0o600


def test_smtp_send_ready_requires_host_domain_and_from_address() -> None:
    assert smtp_send_ready(None) is False
    assert smtp_send_ready(SmtpConfig()) is False
    assert smtp_send_ready(SmtpConfig(from_address="a@b.com", host="smtp.example.com", mail_domain="b.com")) is True

    def ready(username: str, password: str) -> bool:
        config = SmtpConfig(
            from_address="a@b.com", host="smtp.example.com", mail_domain="b.com", username=username, password=password
        )
        return smtp_send_ready(config)

    assert ready("", "secret") is False  # a password with no username is still a login attempt
    assert ready("alerts", "") is False
    assert ready("alerts", "secret") is True
    assert ready("", "") is True


def test_load_smtp_config_gracefully_degrades_on_malformed_file(tmp_path: Path) -> None:
    # Reads stay lenient (matches home_warden_config.load_config's own
    # precedent for this file) -- only writes must refuse.
    path = tmp_path / "config.toml"
    path.write_text("fqdn = warden.example.com\n")  # unquoted string -- invalid TOML

    assert load_smtp_config(path) is None


def test_load_smtp_config_strict_raises_on_a_file_it_cannot_read(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("fqdn = warden.example.com\n")  # unquoted string -- invalid TOML

    with pytest.raises(SmtpConfigStorageError, match="unknown"):
        load_smtp_config_strict(path)


def test_load_smtp_config_strict_treats_a_missing_file_and_a_missing_table_as_nothing_saved(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    assert load_smtp_config_strict(path) is None

    path.write_text('fqdn = "warden.example.com"\n')
    assert load_smtp_config_strict(path) is None


def test_load_smtp_config_strict_refuses_a_directory_at_the_config_path(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.mkdir()
    with pytest.raises(SmtpConfigStorageError, match="could not be read"):
        load_smtp_config_strict(path)


def test_a_key_with_spaces_survives_a_save(tmp_path: Path) -> None:
    from app.smtp_config import _parse_for_write

    path = tmp_path / "config.toml"
    path.write_text('"relay note" = "local relay"\n')
    save_smtp_config(_update(), path)
    data = _parse_for_write(path, path.read_bytes())
    assert data.get("relay note") == "local relay"
    assert '"relay note" = "local relay"' in path.read_text()


def test_load_smtp_config_strict_agrees_with_the_lenient_loader_on_a_good_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(_update(), path)

    assert load_smtp_config_strict(path) == load_smtp_config(path) is not None


def test_save_smtp_config_refuses_to_overwrite_malformed_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    original = "fqdn = warden.example.com\n"  # unquoted string -- invalid TOML
    path.write_text(original)

    with pytest.raises(SmtpConfigStorageError):
        save_smtp_config(_update(), path)

    # Must not have been overwritten -- a partial/guessed rewrite here
    # would permanently drop the fqdn key this module doesn't own.
    assert path.read_text() == original


def test_save_smtp_config_refuses_to_write_unsupported_value_type(tmp_path: Path) -> None:
    # Regression: a config.toml that parses cleanly but holds a type this
    # writer can't re-serialize (a date, a nested table, ...) used to
    # raise a bare TypeError out of save_smtp_config -- an untranslated
    # 500 at the route layer instead of the same 409-refuse-to-overwrite
    # contract every other unwritable-file case gets.
    path = tmp_path / "config.toml"
    original = "since = 2026-01-01\n"  # a TOML date -- valid TOML, unsupported by this writer
    path.write_text(original)

    with pytest.raises(SmtpConfigStorageError):
        save_smtp_config(_update(), path)

    assert path.read_text() == original


def test_delete_smtp_config_refuses_to_overwrite_malformed_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    original = "fqdn = warden.example.com\n"
    path.write_text(original)

    with pytest.raises(SmtpConfigStorageError):
        delete_smtp_config(path)

    assert path.read_text() == original


def test_smtp_send_ready_requires_password_when_username_set() -> None:
    incomplete = SmtpConfig(
        from_address="a@b.com",
        host="smtp.example.com",
        mail_domain="b.com",
        username="alerts",
    )
    assert smtp_send_ready(incomplete) is False

    complete = SmtpConfig(
        from_address="a@b.com",
        host="smtp.example.com",
        mail_domain="b.com",
        password="s3cret",
        username="alerts",
    )
    assert smtp_send_ready(complete) is True


def test_saving_smtp_settings_keeps_admin_users(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('fqdn = "warden.example.com"\nadmin_users = ["example-operator", "second"]\n')

    save_smtp_config(_update(), path)

    assert load_config(path) == HomeWardenConfig(admin_users=("example-operator", "second"), fqdn="warden.example.com")


def test_deleting_smtp_settings_keeps_admin_users(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('fqdn = "warden.example.com"\nadmin_users = ["example-operator"]\n')
    save_smtp_config(_update(), path)

    delete_smtp_config(path)

    assert load_config(path) == HomeWardenConfig(admin_users=("example-operator",), fqdn="warden.example.com")
    assert load_smtp_config(path) is None


def test_an_admin_user_name_with_a_quote_survives_a_save(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('admin_users = ["odd\\"name"]\n')

    save_smtp_config(_update(), path)

    assert load_config(path).admin_users == ('odd"name',)


def test_an_edit_made_while_saving_is_not_undone(tmp_path: Path, monkeypatch) -> None:
    import app.smtp_config as smtp_config

    path = tmp_path / "config.toml"
    path.write_text('fqdn = "warden.example.com"\nadmin_users = ["example-operator", "removed-later"]\n')
    real_write_temp = smtp_config._write_temp
    edits = []

    def write_temp_after_an_operator_edit(target: Path, text: str) -> str:
        if not edits:  # the operator removes an account after this save has read the file, before it replaces it
            edits.append(True)
            target.write_text('fqdn = "warden.example.com"\nadmin_users = ["example-operator"]\n')
        return real_write_temp(target, text)

    monkeypatch.setattr(smtp_config, "_write_temp", write_temp_after_an_operator_edit)

    save_smtp_config(_update(), path)

    assert load_config(path).admin_users == ("example-operator",)  # the removal survived
    assert load_smtp_config(path) is not None  # and the save was still applied, on top of the new contents


def test_a_config_that_keeps_changing_is_left_untouched_and_reported(tmp_path: Path, monkeypatch) -> None:
    import app.smtp_config as smtp_config

    path = tmp_path / "config.toml"
    original = 'admin_users = ["example-operator"]\n'
    path.write_text(original)
    real_write_temp = smtp_config._write_temp
    counter = iter(range(100))

    def always_changing(target: Path, text: str) -> str:
        target.write_text(f'admin_users = ["example-operator"]\n# edit {next(counter)}\n')
        return real_write_temp(target, text)

    monkeypatch.setattr(smtp_config, "_write_temp", always_changing)

    with pytest.raises(SmtpConfigStorageError, match="kept changing"):
        save_smtp_config(_update(), path)

    assert load_smtp_config(path) is None  # nothing was written over the operator's edits
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]  # and no temporary file is left behind


def test_a_failed_write_leaves_the_existing_config_intact(tmp_path: Path, monkeypatch) -> None:
    import app.smtp_config as smtp_config

    path = tmp_path / "config.toml"
    original = 'fqdn = "warden.example.com"\nadmin_users = ["example-operator"]\n'
    path.write_text(original)

    def failing_replace(*args, **kwargs) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(smtp_config.os, "replace", failing_replace)

    with pytest.raises(SmtpConfigStorageError, match="disk full"):
        save_smtp_config(_update(), path)

    assert path.read_text() == original
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_saving_to_a_missing_file_creates_it_private_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    path = tmp_path / "home-warden" / "config.toml"

    save_smtp_config(_update(), path)

    assert (path.stat().st_mode & 0o777) == 0o600
    assert load_smtp_config(path) is not None
    assert sorted(p.name for p in path.parent.iterdir()) == ["config.toml", "config.toml.lock"]


def test_a_symlinked_config_is_updated_where_it_points_and_stays_a_symlink(tmp_path: Path) -> None:
    managed = tmp_path / "managed"
    managed.mkdir()
    target = managed / "config.toml"
    target.write_text('fqdn = "warden.example.com"\nadmin_users = ["example-operator"]\n')
    link_dir = tmp_path / "home-warden"
    link_dir.mkdir()
    link = link_dir / "config.toml"
    link.symlink_to(target)

    save_smtp_config(_update(), link)

    assert link.is_symlink() and link.resolve() == target.resolve()  # the link was not replaced
    assert load_smtp_config(target) is not None  # the change landed in the file it points to
    target.write_text('fqdn = "warden.example.com"\nadmin_users = []\n')  # a later edit of the managed file...
    assert load_config(link).admin_users == ()  # ...still reaches the path this process reads
    assert not [p for p in link_dir.iterdir() if p.name.endswith(".tmp")]


def test_a_dangling_symlinked_config_is_created_at_its_target(tmp_path: Path) -> None:
    managed = tmp_path / "managed"
    managed.mkdir()
    link = tmp_path / "config.toml"
    link.symlink_to(managed / "config.toml")  # the target does not exist yet

    save_smtp_config(_update(), link)

    assert link.is_symlink()
    assert (managed / "config.toml").is_file() and load_smtp_config(link) is not None


def test_a_save_gives_up_with_an_error_when_the_lock_is_never_released(tmp_path: Path, monkeypatch) -> None:
    import fcntl

    import app.smtp_config as smtp_config

    path = tmp_path / "config.toml"
    holder = os.open(f"{path}.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    monkeypatch.setattr(smtp_config, "_LOCK_WAIT_SECONDS", 0.2)
    try:
        with pytest.raises(SmtpConfigStorageError, match="being updated by another process"):
            save_smtp_config(_update(), path)
    finally:
        os.close(holder)

    assert not path.exists()  # nothing was written
    save_smtp_config(_update(), path)  # and once the lock is free the save goes through
    assert load_smtp_config(path) is not None
