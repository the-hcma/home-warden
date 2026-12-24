"""Offline tests for the unprivileged RPZ fetcher setup check and provisioner (thehcma/home-warden#376).

Every host lookup and command is injected through `System`, and the files are real ones under `tmp_path`, so the
tests run as an unprivileged user and never touch the host's accounts.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app import rpz_provision
from app.infra_rpz_provision import probe_rpz_provision
from app.rpz_provision import (
    CHECK_COMPARE,
    CHECK_FETCHER_USER,
    CHECK_RPZ_DIR,
    CHECK_SCRIPTS,
    CHECK_SOCKET,
    CHECK_ZONE_FILES,
    STATUS_EXCEPTION,
    STATUS_FAIL,
    STATUS_FIX,
    STATUS_OK,
    STATUS_SKIP,
    Check,
    Config,
    System,
    build_arg_parser,
    check,
    config_from_env,
    main,
    provision,
    render_report,
    summarize,
)

UID = os.getuid()
pytestmark = pytest.mark.skipif(
    os.getuid() == 0, reason="these tests model an unprivileged fetcher with the runner's own uid, which root cannot be"
)
GID = os.getgid()
FETCHER_GID = GID
RECURSOR_UID = UID + 4242  # a different account, so zone files owned by the test user are not owner-readable for it


class Host:
    """A fake host: accounts, group membership and a record of the commands that were run."""

    def __init__(
        self,
        *,
        euid: int = UID,
        root_uid: int = UID,
        strict: tuple[Path, ...] = (),
        modes: dict[Path, int] | None = None,
        owners: dict[Path, int] | None = None,
        link_owners: dict[Path, int] | None = None,
    ) -> None:
        self.link_owners = {path.absolute(): uid for path, uid in (link_owners or {}).items()}
        self.owners = {path.resolve(): uid for path, uid in (owners or {}).items()}
        self.strict = {path.resolve() for path in strict}
        self.modes = {path.resolve(): mode for path, mode in (modes or {}).items()}
        self.users: dict[str, Any] = {
            "rpz-fetch": SimpleNamespace(pw_name="rpz-fetch", pw_uid=UID, pw_gid=FETCHER_GID),
            "pdns": SimpleNamespace(pw_name="pdns", pw_uid=RECURSOR_UID, pw_gid=RECURSOR_UID),
        }
        self.groups: dict[str, Any] = {"rpz-fetch": SimpleNamespace(gr_name="rpz-fetch", gr_gid=FETCHER_GID, gr_mem=[])}
        self.euid = euid
        self.root_uid = root_uid
        self.runs: list[list[str]] = []
        self.run_kwargs: list[dict[str, Any]] = []
        self.rec_control: Any = subprocess.CompletedProcess([], 0, "", "")

    def system(self) -> System:
        return System(
            euid=self.euid,
            getgrnam=self._getgrnam,
            getgrouplist=lambda name, gid: [gid],
            getpwnam=self._getpwnam,
            run=self._run,
            stat=self._stat,
            lstat=self._lstat,
            root_uid=self.root_uid,
        )

    def _getgrnam(self, name: str) -> Any:
        return self.groups[name]

    def _getpwnam(self, name: str) -> Any:
        return self.users[name]

    def _lstat(self, path: Path) -> os.stat_result:
        """`_stat` without following a link: a symlink keeps its real owner unless `link_owners` names one."""
        real = os.lstat(path)
        if stat.S_ISLNK(real.st_mode):
            uid = self.link_owners.get(Path(path).absolute(), real.st_uid)
        else:
            resolved = Path(path).resolve()
            uid = self.owners.get(resolved, real.st_uid if resolved in self.strict else 0)
        return os.stat_result(
            (real.st_mode, real.st_ino, real.st_dev, real.st_nlink, uid, real.st_gid, real.st_size, 0, 0, 0)
        )

    def _run(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.runs.append(list(argv))
        self.run_kwargs.append(kwargs)
        if argv[0] == "groupadd":
            self.groups[argv[-1]] = SimpleNamespace(gr_name=argv[-1], gr_gid=FETCHER_GID, gr_mem=[])
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "useradd":
            self.users[argv[-1]] = SimpleNamespace(pw_name=argv[-1], pw_uid=UID, pw_gid=FETCHER_GID)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "usermod":
            self.groups[argv[-2]].gr_mem.append(argv[-1])
            return subprocess.CompletedProcess(argv, 0, "", "")
        if isinstance(self.rec_control, BaseException):
            raise self.rec_control
        return self.rec_control

    def _stat(self, path: Path) -> os.stat_result:
        """The real stat, except that directories are made searchable (the test tree sits under a 0700 pytest dir)
        unless listed in `strict`, and a directory in `modes` gets that mode."""
        real = os.stat(path)
        resolved = Path(path).resolve()
        if resolved in self.modes:
            mode = stat.S_IFDIR | self.modes[resolved]
        elif resolved in self.strict:
            return real
        else:
            # Searchable, and never writable by group or other, whatever the directories above the test tree allow.
            mode = (real.st_mode | 0o111) & ~0o022
        # A directory the test does not own is shown as root's, so the fake fetcher (the runner's uid) never owns a
        # directory above the RPZ directory.
        uid = self.owners.get(resolved, real.st_uid if resolved in self.strict else 0)
        return os.stat_result((mode, real.st_ino, real.st_dev, real.st_nlink, uid, real.st_gid, real.st_size, 0, 0, 0))


@pytest.mark.parametrize("value", ["", "   "])
def test_a_blank_rpz_directory_is_refused_before_anything_can_change(value: str) -> None:
    with pytest.raises(ValueError, match="must not be blank"):
        config_from_env(build_arg_parser().parse_args([]), {"RPZ_DIR": value})
    with pytest.raises(ValueError, match="must not be blank"):
        config_from_env(build_arg_parser().parse_args(["--rpz-dir", value]), {})


def test_a_blocked_directory_is_only_fixable_when_the_configured_mode_lets_the_recursor_in(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_zone(config)
    config.rpz_dir.chmod(0o700)
    host = Host(strict=(config.rpz_dir,))
    fixable = _by_name(check(config, host.system()))[CHECK_ZONE_FILES]
    assert fixable.status == STATUS_FIX
    closed = replace(config, dir_mode=0o750)
    stuck = _by_name(check(closed, host.system()))[CHECK_ZONE_FILES]
    assert stuck.status == STATUS_FAIL and "RPZ_DIR_MODE 0750 would not let it in either" in stuck.detail


def test_a_checkout_without_comparison_pairs_is_a_failure_not_a_skip(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    only_home = _by_name(check(_config(tmp_path, home_dir=home), Host().system()))[CHECK_COMPARE]
    assert only_home.status == STATUS_FAIL and "no INSTALLED=REPO_RELATIVE pairs" in only_home.detail
    only_pairs = _by_name(check(_config(tmp_path, compare=((tmp_path / "u", "units/u"),)), Host().system()))[
        CHECK_COMPARE
    ]
    assert only_pairs.status == STATUS_FAIL and "no checkout path" in only_pairs.detail


def test_a_configured_feed_outside_the_rpz_directory_is_a_failure(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    feed = elsewhere / "ads.rpz"
    feed.write_text("$TTL 300\n")
    feed.chmod(0o644)
    config = _config(tmp_path, feeds=(feed,))
    result = _by_name(check(config, Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and "outside" in result.detail and str(feed) in result.detail


def test_a_configured_feed_path_that_is_a_directory_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    feed = config.rpz_dir / "ads.rpz"
    feed.mkdir()
    result = _by_name(check(replace(config, feeds=(feed,)), Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and "not regular files" in result.detail and "ads.rpz" in result.detail


def test_a_configured_feed_that_does_not_exist_yet_is_not_a_problem(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config = replace(config, feeds=(config.rpz_dir / "ads.rpz",))
    assert _by_name(check(config, Host().system()))[CHECK_ZONE_FILES].status == STATUS_OK


def test_a_configured_feed_with_a_dot_name_is_still_judged(tmp_path: Path) -> None:
    config = _config(tmp_path)
    feed = _write_zone(config, ".hidden.rpz", mode=0o600)
    config = replace(config, feeds=(feed,))
    result = _by_name(check(config, Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FIX and ".hidden.rpz" in result.detail
    assert provision(config, Host().system())[0] == "changed: made " + str(feed) + " readable"
    assert stat.S_IMODE(feed.stat().st_mode) == 0o644


def test_a_correct_setup_passes_every_check_it_can_judge(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_zone(config)
    results = _by_name(check(config, Host().system()))
    assert {name: result.status for name, result in results.items()} == {
        CHECK_FETCHER_USER: STATUS_OK,
        CHECK_RPZ_DIR: STATUS_OK,
        CHECK_ZONE_FILES: STATUS_OK,
        CHECK_SOCKET: STATUS_OK,
        CHECK_SCRIPTS: STATUS_OK,
        CHECK_COMPARE: STATUS_SKIP,
    }


def test_a_directory_above_the_rpz_directory_that_the_fetcher_can_rewrite_is_refused(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.rpz_dir.chmod(0o700)
    host = Host(modes={tmp_path: 0o777})
    result = _by_name(check(config, host.system()))[CHECK_RPZ_DIR]
    assert (
        result.status == STATUS_FAIL and "on the way to the RPZ directory is writable by the fetcher" in result.detail
    )
    with pytest.raises(RuntimeError, match="refusing to change"):
        provision(config, host.system())
    assert stat.S_IMODE(config.rpz_dir.stat().st_mode) == 0o700


def test_a_directory_named_as_a_script_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path, scripts=(tmp_path / "bin",))
    result = _by_name(check(config, Host().system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and "is not a regular file" in result.detail


def test_a_directory_swapped_for_a_symlink_during_repair_cannot_redirect_the_repair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    zone = _write_zone(config, mode=0o600)
    target = tmp_path / "elsewhere"
    target.mkdir()
    secret = target / "ads.rpz"
    secret.write_text("root only\n")
    secret.chmod(0o600)
    moved = tmp_path / "moved"

    def swapping_view(cfg: Config, system: System, recursor: Any) -> Any:
        # The fetcher owns the directory by now: it renames it away and puts a symlink to another tree in its place.
        cfg.rpz_dir.rename(moved)
        cfg.rpz_dir.symlink_to(target)
        return rpz_provision._ZoneView(blocked="", links=[], unreadable=["ads.rpz"])

    monkeypatch.setattr(rpz_provision, "_zone_view", swapping_view)
    provision(config, Host().system())
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600  # the symlink's target was not touched
    assert stat.S_IMODE((moved / zone.name).stat().st_mode) == 0o644  # the directory that was verified was repaired


def test_a_directory_the_account_cannot_list_is_skipped_not_reported_as_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    _write_zone(config)

    def denied(self: Path) -> Any:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "iterdir", denied)
    result = _by_name(check(config, Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_SKIP and "run as root" in result.detail


def test_a_directory_the_recursor_cannot_enter_is_reported(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_zone(config)
    config.rpz_dir.chmod(0o700)
    result = _by_name(check(config, Host(strict=(config.rpz_dir,)).system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FIX and "cannot search" in result.detail


def test_a_documented_exception_also_covers_a_check_that_was_skipped(tmp_path: Path) -> None:
    host = Host(euid=UID + 1, root_uid=0)
    config = _config(tmp_path, exceptions={CHECK_SOCKET: "the chroot recursor keeps a root-only socket"})
    result = _by_name(check(config, host.system()))[CHECK_SOCKET]
    assert result.status == STATUS_EXCEPTION and "documented exception" in result.detail


def test_a_documented_exception_is_an_ok_row_so_an_old_alert_can_resolve(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.rpz_dir.chmod(0o700)
    env = {
        "RPZ_FETCH_USER": "rpz-fetch",
        "RPZ_DIR": str(config.rpz_dir),
        "RPZ_DIR_MODE": "755",
        "RPZ_SCRIPTS": ":".join(str(script) for script in config.scripts),
    }
    host = Host()
    before = {r.address: r for r in probe_rpz_provision(environ=env, system=host.system())}
    assert before[CHECK_RPZ_DIR].status == "fail"
    excused = {**env, "RPZ_PROVISION_EXCEPTIONS": f"{CHECK_RPZ_DIR}=chroot recursor keeps its own mode"}
    after = {r.address: r for r in probe_rpz_provision(environ=excused, system=host.system())}
    assert after[CHECK_RPZ_DIR].status == "ok"
    assert "documented exception: chroot recursor keeps its own mode" in after[CHECK_RPZ_DIR].detail


def test_a_documented_exception_shows_the_reason_and_does_not_fail(tmp_path: Path) -> None:
    host = Host()
    host.rec_control = subprocess.CompletedProcess([], 1, "", "denied")
    config = _config(tmp_path, exceptions={CHECK_SOCKET: "the chroot recursor keeps a root-only socket"})
    results = check(config, host.system())
    socket_result = _by_name(results)[CHECK_SOCKET]
    assert socket_result.status == STATUS_EXCEPTION
    assert "documented exception: the chroot recursor keeps a root-only socket" in socket_result.detail
    assert rpz_provision._passed(results)
    assert summarize(results).endswith("exception=1")


def test_a_duplicated_recursor_setting_is_collapsed_to_one_line_and_stays_collapsed(tmp_path: Path) -> None:
    conf = tmp_path / "recursor.conf"
    conf.write_text("socket-group=old\nlocal-address=127.0.0.1\nsocket-group=older\nsocket-mode=0600\n")
    config = _config(tmp_path, recursor_conf=conf)
    provision(config, Host().system(), apply_recursor_config=True)
    assert conf.read_text() == "socket-group=rpz-fetch\nlocal-address=127.0.0.1\nsocket-mode=0660\n"
    assert provision(config, Host().system(), apply_recursor_config=True) == ["no changes"]


def test_a_failed_ping_with_a_custom_socket_directory_is_a_failure_not_a_fix(tmp_path: Path) -> None:
    host = Host()
    host.rec_control = subprocess.CompletedProcess([], 1, "", "Unable to connect to remote")
    conf = tmp_path / "recursor.conf"
    config = _config(tmp_path, recursor_conf=conf, socket_dir="/run/pdns")
    result = _by_name(check(config, host.system()))[CHECK_SOCKET]
    assert result.status == STATUS_FAIL and "RPZ_SOCKET_DIR is /run/pdns" in result.detail
    assert "Unable to connect to remote" in result.detail


def test_a_failed_provisioning_exits_two_with_a_message_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    host = Host(euid=0, root_uid=0)
    del host.groups["rpz-fetch"]

    def failing(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 9, "", "groupadd: cannot lock /etc/group\n")

    monkeypatch.setattr(rpz_provision, "system_from_os", lambda: replace(host.system(), run=failing))
    monkeypatch.setenv("RPZ_DIR", str(tmp_path / "rpz"))
    assert main(["--provision"]) == 2
    assert "provisioning failed: groupadd --system rpz-fetch failed" in capsys.readouterr().err
    host.groups["rpz-fetch"] = SimpleNamespace(gr_name="rpz-fetch", gr_gid=FETCHER_GID, gr_mem=[])
    monkeypatch.setattr(rpz_provision, "system_from_os", host.system)
    monkeypatch.setenv("RPZ_DIR", str(tmp_path / "no" / "such" / "place"))
    monkeypatch.setattr(Path, "mkdir", lambda self, **kwargs: (_ for _ in ()).throw(PermissionError(13, "denied")))
    assert main(["--provision"]) == 2
    assert "provisioning failed" in capsys.readouterr().err


def test_a_failing_account_command_stops_the_provisioning_with_its_error(tmp_path: Path) -> None:
    host = Host()
    del host.groups["rpz-fetch"]

    def failing(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 9, "", "groupadd: cannot lock /etc/group\n")

    system = replace(host.system(), run=failing)
    with pytest.raises(RuntimeError, match="groupadd --system rpz-fetch failed: groupadd: cannot lock"):
        provision(_config(tmp_path), system)


def test_a_fetcher_owned_link_met_while_expanding_another_link_fails_the_script_check(tmp_path: Path) -> None:
    config = _config(tmp_path)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "hop").symlink_to(config.scripts[0].parent)
    entry = tmp_path / "bin-entry"
    entry.symlink_to(shared / "hop")
    scripts_config = replace(config, scripts=(entry / "rpz-ads-fetch",))
    assert _by_name(check(scripts_config, Host().system()))[CHECK_SCRIPTS].status == STATUS_OK
    result = _by_name(check(scripts_config, Host(link_owners={shared / "hop": UID + 9}).system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and f"symlink {shared / 'hop'}" in result.detail


def test_a_fetcher_that_is_root_is_a_failure_not_a_fix(tmp_path: Path) -> None:
    host = Host()
    host.users["rpz-fetch"].pw_uid = 0
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_FETCHER_USER]
    assert result.status == STATUS_FAIL and "must not run as root" in result.detail


def test_a_hard_link_in_the_rpz_directory_is_a_failure_and_provisioning_leaves_its_target_alone(tmp_path: Path) -> None:
    config = _config(tmp_path)
    secret = tmp_path / "secret"
    secret.write_text("root only\n")
    secret.chmod(0o600)
    os.link(secret, config.rpz_dir / "ads.rpz")
    result = _by_name(check(config, Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and "ads.rpz" in result.detail
    assert provision(config, Host().system())[0] == "no changes"
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600


def test_a_known_recursor_search_block_is_reported_before_a_denied_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path, dir_mode=0o750)
    _write_zone(config)

    def denied(self: Path) -> Any:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "iterdir", denied)
    host = Host(modes={tmp_path: 0o700})
    result = _by_name(check(config, host.system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and "cannot search" in result.detail


def test_a_missing_directory_is_reported_as_fixable_and_a_file_in_its_place_as_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path, rpz_dir=tmp_path / "gone")
    assert _by_name(check(config, Host().system()))[CHECK_RPZ_DIR].status == STATUS_FIX
    (tmp_path / "file").write_text("x")
    config = _config(tmp_path, rpz_dir=tmp_path / "file")
    assert _by_name(check(config, Host().system()))[CHECK_RPZ_DIR].status == STATUS_FAIL


def test_a_missing_feed_whose_directory_is_not_the_rpz_directory_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path, feeds=(tmp_path / "not-yet" / "ads.rpz",))
    result = _by_name(check(config, Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and "outside" in result.detail


def test_a_missing_group_and_user_are_reported_as_fixable(tmp_path: Path) -> None:
    host = Host()
    del host.users["rpz-fetch"]
    del host.groups["rpz-fetch"]
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_FETCHER_USER]
    assert result.status == STATUS_FIX
    assert "group rpz-fetch does not exist" in result.detail and "user rpz-fetch does not exist" in result.detail


@pytest.mark.parametrize(
    ("error", "needle"),
    [(FileNotFoundError("rec_control"), "not found"), (subprocess.TimeoutExpired(["rec_control"], 20), "timed out")],
)
def test_a_missing_or_hung_rec_control_is_a_failure(tmp_path: Path, error: BaseException, needle: str) -> None:
    host = Host()
    host.rec_control = error
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_SOCKET]
    assert result.status == STATUS_FAIL and needle in result.detail


def test_a_missing_recursor_user_is_a_failure(tmp_path: Path) -> None:
    host = Host()
    del host.users["pdns"]
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and "recursor user pdns does not exist" in result.detail


def test_a_missing_rpz_directory_below_a_directory_the_fetcher_can_rewrite_is_refused(tmp_path: Path) -> None:
    config = _config(tmp_path, rpz_dir=tmp_path / "fresh")
    host = Host(modes={tmp_path: 0o777})
    with pytest.raises(RuntimeError, match="refusing to change"):
        provision(config, host.system())
    assert not (tmp_path / "fresh").exists()


def test_a_missing_rpz_directory_in_a_world_writable_sticky_directory_is_refused(tmp_path: Path) -> None:
    config = _config(tmp_path, rpz_dir=tmp_path / "fresh")
    host = Host(modes={tmp_path: 0o1777})
    with pytest.raises(RuntimeError, match="refusing to change"):
        provision(config, host.system())
    assert not (tmp_path / "fresh").exists()


def test_a_rec_control_that_cannot_be_launched_is_a_failure(tmp_path: Path) -> None:
    host = Host()
    host.rec_control = PermissionError(13, "Permission denied")
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_SOCKET]
    assert result.status == STATUS_FAIL and "could not run rec_control as rpz-fetch: Permission denied" in result.detail


def test_a_recursor_config_created_by_provisioning_is_readable_by_the_recursor(tmp_path: Path) -> None:
    conf = tmp_path / "recursor.conf"
    provision(_config(tmp_path, recursor_conf=conf), Host().system(), apply_recursor_config=True)
    assert conf.read_text() == "socket-group=rpz-fetch\nsocket-mode=0660\n"
    assert stat.S_IMODE(conf.stat().st_mode) == 0o644


def test_a_refused_control_socket_is_fixable_and_shows_the_first_error_line(tmp_path: Path) -> None:
    host = Host()
    host.rec_control = subprocess.CompletedProcess([], 1, "", "\nUnable to connect to remote\nmore\n")
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_SOCKET]
    # No recursor configuration file is named, so provisioning cannot repair it: a failure, with a by-hand hint.
    assert result.status == STATUS_FAIL
    assert "Unable to connect to remote" in result.detail
    assert "RPZ_RECURSOR_CONF is unset" in result.detail and "--apply-recursor-config" not in result.detail
    keyed = _by_name(check(_config(tmp_path, recursor_conf=tmp_path / "recursor.conf"), host.system()))[CHECK_SOCKET]
    assert keyed.status == STATUS_FIX and "--provision --apply-recursor-config" in keyed.detail
    yaml = _by_name(check(_config(tmp_path, recursor_conf=tmp_path / "recursor.yml"), host.system()))[CHECK_SOCKET]
    assert yaml.status == STATUS_FAIL and "a YAML file" in yaml.detail and "--apply-recursor-config" not in yaml.detail


def test_a_relative_rpz_directory_is_refused() -> None:
    with pytest.raises(ValueError, match="absolute path"):
        config_from_env(build_arg_parser().parse_args(["--rpz-dir", "rpz"]), {})


def test_a_root_fetcher_is_refused_before_any_group_or_account_is_created(tmp_path: Path) -> None:
    host = Host()
    host.users["rpz-fetch"].pw_uid = 0
    del host.groups["rpz-fetch"]
    with pytest.raises(RuntimeError, match="nothing was changed"):
        provision(_config(tmp_path), host.system())
    assert host.runs == []


def test_a_root_owned_script_the_fetcher_cannot_run_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    host = Host()
    host.users["rpz-fetch"].pw_uid = UID + 5  # not the files' owner, so the "other" bits apply to it
    assert _by_name(check(config, host.system()))[CHECK_SCRIPTS].status == STATUS_OK
    config.scripts[0].chmod(0o700)
    result = _by_name(check(config, host.system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and "cannot be read and run by the fetcher" in result.detail


def test_a_route_with_too_many_symlink_hops_is_refused_not_trusted(tmp_path: Path) -> None:
    real = tmp_path / "real-rpz"
    real.mkdir()
    previous = real
    for index in range(12):
        link = tmp_path / f"hop{index}"
        link.symlink_to(previous)
        previous = link
    config = _config(tmp_path, rpz_dir=previous)
    result = _by_name(check(config, Host().system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and "too many symlink hops" in result.detail


def test_a_script_below_a_directory_the_fetcher_can_rewrite_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    result = _by_name(check(config, Host(modes={tmp_path: 0o777}).system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and f"directory {tmp_path.resolve()} is writable" in result.detail
    sticky = _by_name(check(config, Host(modes={tmp_path: 0o1777}).system()))[CHECK_SCRIPTS]
    assert sticky.status == STATUS_OK


def test_a_script_directory_the_fetcher_cannot_search_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    host = Host()
    host.users["rpz-fetch"].pw_uid = UID + 5
    config.scripts[0].parent.chmod(0o700)  # the fetcher is in the directory's group, whose bits are empty
    result = _by_name(check(config, host.system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and "cannot be searched by the fetcher" in result.detail


def test_a_script_reached_through_a_symlink_has_its_real_directory_checked(tmp_path: Path) -> None:
    config = _config(tmp_path)
    real_dir = tmp_path / "venv" / "bin"
    real_dir.mkdir(parents=True)
    real_script = real_dir / "rpz-ads-fetch"
    real_script.write_text("#!/bin/sh\n")
    real_script.chmod(0o755)
    link_dir = tmp_path / "usr-local-bin"
    link_dir.mkdir()
    link = link_dir / "rpz-ads-fetch"
    link.symlink_to(real_script)
    scripts_config = replace(config, scripts=(link,))
    assert _by_name(check(scripts_config, Host().system()))[CHECK_SCRIPTS].status == STATUS_OK
    real_dir.chmod(0o777)
    result = _by_name(check(scripts_config, Host().system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and f"directory {real_dir.resolve()} is writable" in result.detail


def test_a_sticky_directory_the_fetcher_owns_does_not_protect_what_is_inside_it(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.rpz_dir.chmod(0o700)
    protected = Host(modes={tmp_path: 0o1777})
    assert _by_name(check(config, protected.system()))[CHECK_RPZ_DIR].status != STATUS_FAIL
    owned = Host(modes={tmp_path: 0o1777}, owners={tmp_path: UID})
    result = _by_name(check(config, owned.system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and "owned by the fetcher" in result.detail


def test_a_sticky_parent_does_not_protect_a_directory_the_fetcher_owns(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.rpz_dir.chmod(0o700)
    sticky = Host(modes={tmp_path: 0o1777})
    assert _by_name(check(config, sticky.system()))[CHECK_RPZ_DIR].status != STATUS_FAIL
    owned = Host(modes={tmp_path: 0o1777}, owners={config.rpz_dir: UID})
    result = _by_name(check(config, owned.system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and "writable by the fetcher" in result.detail


def test_a_symlink_in_the_rpz_directory_is_a_failure_and_provisioning_never_follows_it(tmp_path: Path) -> None:
    config = _config(tmp_path)
    secret = tmp_path / "secret"
    secret.write_text("root only\n")
    secret.chmod(0o600)
    (config.rpz_dir / "ads.rpz").symlink_to(secret)
    result = _by_name(check(config, Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and "symlink or hard link(s)" in result.detail and "ads.rpz" in result.detail
    assert provision(config, Host().system())[0] == "no changes"
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600


def test_a_symlink_loop_in_the_rpz_directory_is_a_failure_not_a_crash(tmp_path: Path) -> None:
    loop_a, loop_b = tmp_path / "a", tmp_path / "b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    config = _config(tmp_path, rpz_dir=loop_a, scripts=())
    results = _by_name(check(config, Host().system()))
    assert results[CHECK_RPZ_DIR].status == STATUS_FAIL
    assert render_report(list(results.values())).splitlines()[-1].startswith("RPZ_PROVISION_SUMMARY")


def test_a_symlink_on_the_configured_script_route_that_the_fetcher_owns_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    link = tmp_path / "bin-link"
    link.symlink_to(config.scripts[0].parent)
    scripts_config = replace(config, scripts=(link / "rpz-ads-fetch",))
    assert _by_name(check(scripts_config, Host().system()))[CHECK_SCRIPTS].status == STATUS_OK
    result = _by_name(check(scripts_config, Host(link_owners={link: UID + 9}).system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and f"symlink {link}" in result.detail


def test_a_user_outside_the_fetcher_group_is_reported_as_fixable(tmp_path: Path) -> None:
    host = Host()
    host.users["rpz-fetch"].pw_gid = FETCHER_GID + 1
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_FETCHER_USER]
    assert result.status == STATUS_FIX and "not in group rpz-fetch" in result.detail
    host.groups["rpz-fetch"].gr_mem.append("rpz-fetch")
    assert _by_name(check(_config(tmp_path), host.system()))[CHECK_FETCHER_USER].status == STATUS_OK


def test_a_writable_script_directory_is_a_failure_even_when_the_script_is_not(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.scripts[0].parent.chmod(0o777)
    result = _by_name(check(config, Host().system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and "directory" in result.detail


def test_a_wrong_directory_owner_group_and_mode_are_each_named(tmp_path: Path) -> None:
    config = _config(tmp_path)
    host = Host()
    host.users["rpz-fetch"].pw_uid = UID + 1
    host.groups["rpz-fetch"].gr_gid = GID + 1
    host.users["rpz-fetch"].pw_gid = GID + 1
    config.rpz_dir.chmod(0o700)
    result = _by_name(check(config, host.system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FIX
    assert (
        "owner is uid" in result.detail
        and "group is gid" in result.detail
        and "mode is 0700, want 0755" in result.detail
    )


def test_a_yaml_recursor_config_is_reported_and_never_edited(tmp_path: Path) -> None:
    conf = tmp_path / "recursor.yml"
    conf.write_text("recursor:\n  threads: 2\n")
    config = _config(tmp_path, recursor_conf=conf)
    for apply in (False, True):
        lines = provision(config, Host().system(), apply_recursor_config=apply)
        assert any("is YAML" in line and "does not edit" in line for line in lines)
        assert lines[0] == "no changes"
    assert conf.read_text() == "recursor:\n  threads: 2\n"


def test_a_yaml_recursor_config_that_was_asked_to_be_edited_is_unfinished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    conf = tmp_path / "recursor.yml"
    conf.write_text("recursor:\n  threads: 2\n")
    monkeypatch.setattr(rpz_provision, "system_from_os", Host(euid=0, root_uid=0).system)
    monkeypatch.setenv("RPZ_DIR", str(config.rpz_dir))
    monkeypatch.setenv("RPZ_DIR_MODE", "755")
    monkeypatch.setenv("RPZ_RECURSOR_CONF", str(conf))
    assert main(["--provision", "--apply-recursor-config"]) == 1
    assert "unfinished:" in capsys.readouterr().out
    assert main(["--provision"]) == 0


def test_a_zone_file_the_recursor_cannot_read_is_named(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_zone(config, "ads.rpz")
    _write_zone(config, "tif.rpz", mode=0o600)
    result = _by_name(check(config, Host().system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FIX
    assert "pdns cannot read: tif.rpz" in result.detail


def test_an_ancestor_owned_by_someone_else_is_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert _by_name(check(config, Host().system()))[CHECK_SCRIPTS].status == STATUS_OK
    result = _by_name(check(config, Host(owners={tmp_path: UID + 7}).system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and f"directory {tmp_path.resolve()} is owned by uid {UID + 7}" in result.detail


def test_an_ancestor_the_fetcher_cannot_search_is_a_failure_for_the_rpz_directory(tmp_path: Path) -> None:
    config = _config(tmp_path)
    host = Host(modes={tmp_path: 0o700})
    result = _by_name(check(config, host.system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and "cannot be searched by the fetcher" in result.detail


def test_an_ancestor_the_fetcher_owns_is_refused_even_when_it_is_not_writable_now(tmp_path: Path) -> None:
    config = _config(tmp_path)
    host = Host(modes={tmp_path: 0o555}, owners={tmp_path: UID})
    result = _by_name(check(config, host.system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and "owned by the fetcher" in result.detail
    with pytest.raises(RuntimeError, match="refusing to change"):
        provision(config, host.system())


def test_an_ancestor_the_recursor_cannot_search_is_a_failure_that_provisioning_cannot_fix(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_zone(config)
    result = _by_name(check(config, Host(modes={tmp_path: 0o700}).system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and f"cannot search {tmp_path.resolve()}" in result.detail


def test_an_entry_that_cannot_be_inspected_is_not_certified_as_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    _write_zone(config)
    real_lstat = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        if self.name == "ads.rpz":
            raise PermissionError(13, "Permission denied", str(self))
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", lstat)
    assert _by_name(check(config, Host().system()))[CHECK_ZONE_FILES].status == STATUS_SKIP


def test_an_entry_that_disappears_after_the_listing_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config(tmp_path)
    _write_zone(config)
    _write_zone(config, "ghost.rpz")
    real_lstat = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        if self.name == "ghost.rpz":
            raise FileNotFoundError(self.name)
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", lstat)
    assert _by_name(check(config, Host().system()))[CHECK_ZONE_FILES].status == STATUS_OK
    assert provision(config, Host().system())[0] == "no changes"


def test_an_exception_does_not_hide_a_check_that_passes(tmp_path: Path) -> None:
    config = _config(tmp_path, exceptions={CHECK_SOCKET: "chroot"})
    assert _by_name(check(config, Host().system()))[CHECK_SOCKET].status == STATUS_OK


def test_an_explicit_recursor_update_that_cannot_be_made_is_unfinished_and_exits_non_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    unreadable = tmp_path / "recursor.conf"
    unreadable.write_text("local-address=127.0.0.1\n")
    unreadable.chmod(0o000)
    monkeypatch.setattr(rpz_provision, "system_from_os", Host(euid=0, root_uid=0).system)
    monkeypatch.setenv("RPZ_DIR", str(config.rpz_dir))
    monkeypatch.setenv("RPZ_DIR_MODE", "755")
    monkeypatch.setenv("RPZ_RECURSOR_CONF", str(unreadable))
    try:
        assert main(["--provision", "--apply-recursor-config"]) == 1
        assert "unfinished: could not read" in capsys.readouterr().out
        assert main(["--provision"]) == 0
        assert "note: could not read" in capsys.readouterr().out
    finally:
        unreadable.chmod(0o644)


def test_an_explicit_recursor_update_with_no_configuration_file_named_is_unfinished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    monkeypatch.setattr(rpz_provision, "system_from_os", Host(euid=0, root_uid=0).system)
    monkeypatch.setenv("RPZ_DIR", str(config.rpz_dir))
    monkeypatch.setenv("RPZ_DIR_MODE", "755")
    assert main(["--provision", "--apply-recursor-config"]) == 1
    assert "unfinished: RPZ_RECURSOR_CONF is unset" in capsys.readouterr().out
    assert main(["--provision"]) == 0
    assert "note: RPZ_RECURSOR_CONF is unset" in capsys.readouterr().out


def test_an_option_wins_over_the_environment() -> None:
    args = build_arg_parser().parse_args(["--user", "cli-user", "--rpz-dir", "/x", "--exception", f"{CHECK_RPZ_DIR}=r"])
    config = config_from_env(args, {"RPZ_FETCH_USER": "env-user", "RPZ_DIR": "/y"})
    assert config.user == "cli-user" and config.rpz_dir == Path("/x") and config.exceptions == {CHECK_RPZ_DIR: "r"}


def test_an_unfinished_repair_makes_the_command_exit_non_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    _write_zone(config, mode=0o600)
    host = Host(euid=0, root_uid=0)
    monkeypatch.setattr(rpz_provision, "system_from_os", host.system)
    monkeypatch.setenv("RPZ_DIR", str(config.rpz_dir))
    monkeypatch.setenv("RPZ_DIR_MODE", "755")
    real_open = os.open

    def refusing_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if Path(path).name == "ads.rpz":
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(rpz_provision.os, "open", refusing_open)
    assert main(["--provision"]) == 1
    assert "unfinished: could not repair" in capsys.readouterr().out


def test_an_unset_recursor_conf_is_reported_not_guessed(tmp_path: Path) -> None:
    lines = provision(_config(tmp_path), Host().system())
    assert any("RPZ_RECURSOR_CONF is unset" in line for line in lines)


def test_applying_the_recursor_setting_replaces_and_appends_and_is_idempotent(tmp_path: Path) -> None:
    conf = tmp_path / "recursor.conf"
    conf.write_text("# keep\nlocal-address=127.0.0.1\nsocket-group=wheel\n")
    conf.chmod(0o640)
    config = _config(tmp_path, recursor_conf=conf)
    lines = provision(config, Host().system(), apply_recursor_config=True)
    assert conf.read_text() == "# keep\nlocal-address=127.0.0.1\nsocket-group=rpz-fetch\nsocket-mode=0660\n"
    assert stat.S_IMODE(conf.stat().st_mode) == 0o640
    assert f"changed: set socket-group=rpz-fetch, socket-mode=0660 in {conf}" in lines
    assert any("restart the recursor" in line for line in lines)
    again = provision(config, Host().system(), apply_recursor_config=True)
    assert again == ["no changes"]


@pytest.mark.parametrize(
    ("env", "needle"),
    [
        ({"RPZ_DIR_MODE": "rwx"}, "octal"),
        ({"RPZ_DIR_MODE": "77777"}, "octal"),
        ({"RPZ_DIR_MODE": "055"}, "owner read, write and search"),
        ({"RPZ_DIR_MODE": "2644"}, "owner read, write and search"),
        ({"RPZ_PROVISION_EXCEPTIONS": "nonsense"}, "NAME=VALUE"),
        ({"RPZ_PROVISION_EXCEPTIONS": "no-such-check=why"}, "no known check"),
        ({"RPZ_PROVISION_COMPARE": "=x"}, "NAME=VALUE"),
    ],
)
def test_bad_configuration_is_refused(env: dict[str, str], needle: str) -> None:
    with pytest.raises(ValueError, match=needle):
        config_from_env(build_arg_parser().parse_args([]), env)


def test_both_the_configured_and_the_resolved_route_are_checked_for_a_replaceable_directory(tmp_path: Path) -> None:
    real = tmp_path / "real-rpz"
    real.mkdir()
    real.chmod(0o755)
    outer = tmp_path / "outer"
    outer.mkdir()
    (outer / "rpz").symlink_to(real)
    config = _config(tmp_path, rpz_dir=outer / "rpz")
    assert _by_name(check(config, Host().system()))[CHECK_RPZ_DIR].status != STATUS_FAIL
    result = _by_name(check(config, Host(modes={outer: 0o777}).system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and f"directory {outer}" in result.detail


def test_checks_that_crash_are_reported_as_one_unchecked_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config(tmp_path)
    env = {"RPZ_FETCH_USER": "rpz-fetch", "RPZ_DIR": str(config.rpz_dir), "RPZ_DIR_MODE": "755"}

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr("app.infra_rpz_provision.check", broken)
    results = probe_rpz_provision(environ=env, system=Host().system())
    assert results[0].status == "fail" and "boom" in results[0].detail
    assert {r.status for r in results[1:]} == {"skip"} and len(results) == 1 + len(rpz_provision.check_names())


def test_config_defaults_and_environment(tmp_path: Path) -> None:
    args = build_arg_parser().parse_args([])
    config = config_from_env(args, {})
    assert (config.user, config.group, config.recursor_user) == ("rpz-fetch", "rpz-fetch", "pdns")
    assert config.rpz_dir == Path("/var/lib/pdns-recursor/rpz") and config.dir_mode == 0o2755
    assert config.rec_control == ("rec_control",) and config.exceptions == {}

    env = {
        "RPZ_FETCH_USER": "rf",
        "RPZ_ADS_PATH": str(tmp_path / "feeds" / "ads.rpz"),
        "RPZ_DIR_MODE": "750",
        "RPZ_SCRIPTS": f"{tmp_path}/a:{tmp_path}/b",
        "RPZ_REC_CONTROL": "rec_control --config-name=x",
        "RPZ_PROVISION_EXCEPTIONS": f"{CHECK_SOCKET}=chroot; {CHECK_SCRIPTS}=packaged",
        "RPZ_PROVISION_COMPARE": f"{tmp_path}/u.service=units/u.service",
    }
    config = config_from_env(args, env)
    assert (config.user, config.group) == ("rf", "rf")
    assert config.rpz_dir == tmp_path / "feeds" and config.dir_mode == 0o750
    assert config.scripts == (tmp_path / "a", tmp_path / "b")
    assert config.rec_control == ("rec_control", "--config-name=x")
    assert config.exceptions == {CHECK_SOCKET: "chroot", CHECK_SCRIPTS: "packaged"}
    assert config.compare == ((tmp_path / "u.service", "units/u.service"),)


def test_each_child_of_a_sticky_directory_on_the_route_is_judged_by_its_own_owner(tmp_path: Path) -> None:
    real = tmp_path / "real-rpz"
    real.mkdir()
    real.chmod(0o755)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "b").symlink_to(real)
    (shared / "a").symlink_to(shared / "b")
    entry = tmp_path / "entry"
    entry.symlink_to(shared / "a")
    config = _config(tmp_path, rpz_dir=entry)
    # Both links sit in the same sticky, world-writable directory; only `b` belongs to the fetcher.
    root_links = {shared / "a": 0, shared / "b": 0, entry: 0}
    assert (
        _by_name(check(config, Host(modes={shared: 0o1777}, link_owners=root_links).system()))[CHECK_RPZ_DIR].status
        != STATUS_FAIL
    )
    fetcher_owns_b = {**root_links, shared / "b": UID}
    result = _by_name(check(config, Host(modes={shared: 0o1777}, link_owners=fetcher_owns_b).system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and "writable by the fetcher" in result.detail


def test_every_symlink_hop_on_the_route_to_the_rpz_directory_is_validated(tmp_path: Path) -> None:
    real = tmp_path / "real-rpz"
    real.mkdir()
    real.chmod(0o755)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "hop").symlink_to(real)
    entry = tmp_path / "entry"
    entry.symlink_to(shared / "hop")
    config = _config(tmp_path, rpz_dir=entry)
    assert _by_name(check(config, Host().system()))[CHECK_RPZ_DIR].status != STATUS_FAIL
    result = _by_name(check(config, Host(modes={shared: 0o777}).system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FAIL and f"directory {shared.resolve()}" in result.detail


def test_infra_health_leaves_the_console_scripts_out_until_they_are_named(tmp_path: Path) -> None:
    config = _config(tmp_path)
    env = {"RPZ_FETCH_USER": "rpz-fetch", "RPZ_DIR": str(config.rpz_dir), "RPZ_DIR_MODE": "755"}
    by_address = {r.address: r for r in probe_rpz_provision(environ=env, system=Host().system())}
    assert by_address[CHECK_SCRIPTS].status == "skip" and "RPZ_SCRIPTS is unset" in by_address[CHECK_SCRIPTS].detail


def test_infra_health_maps_each_check_to_a_result_with_the_check_name_as_its_address(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.rpz_dir.chmod(0o700)
    env = {
        "RPZ_FETCH_USER": "rpz-fetch",
        "RPZ_DIR": str(config.rpz_dir),
        "RPZ_DIR_MODE": "755",
        "RPZ_SCRIPTS": ":".join(str(script) for script in config.scripts),
    }
    results = probe_rpz_provision(environ=env, system=Host(euid=UID + 1, root_uid=0).system())
    by_address = {result.address: result for result in results}
    assert list(by_address) == [
        "configuration",
        CHECK_FETCHER_USER,
        CHECK_RPZ_DIR,
        CHECK_ZONE_FILES,
        CHECK_SOCKET,
        CHECK_SCRIPTS,
        CHECK_COMPARE,
    ]
    assert by_address[CHECK_RPZ_DIR].status == "fail" and "mode is 0700" in by_address[CHECK_RPZ_DIR].detail
    assert by_address[CHECK_FETCHER_USER].status == "ok"
    assert by_address[CHECK_SOCKET].status == "skip" and by_address[CHECK_COMPARE].status == "skip"
    assert {result.role for result in results} == {"rpz-provision"}


def test_infra_health_reports_an_invalid_configuration_as_one_failure() -> None:
    results = probe_rpz_provision(environ={"RPZ_FETCH_USER": "rpz-fetch", "RPZ_DIR_MODE": "rwx"})
    assert results[0].address == "configuration" and results[0].status == "fail" and "octal" in results[0].detail
    assert [r.address for r in results[1:]] == list(rpz_provision.check_names())
    assert {r.status for r in results[1:]} == {"skip"}


def test_infra_health_sees_nothing_until_the_fetcher_user_is_configured() -> None:
    assert probe_rpz_provision(environ={}) == []


def test_installed_copies_are_compared_with_the_checkout(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / "units").mkdir(parents=True)
    (home / "units" / "ads.service").write_text("[Service]\nUser=rpz-fetch\n")
    installed = tmp_path / "ads.service"
    installed.write_text("[Service]\nUser=rpz-fetch\n")
    config = _config(tmp_path, home_dir=home, compare=((installed, "units/ads.service"),))
    assert _by_name(check(config, Host().system()))[CHECK_COMPARE].status == STATUS_OK
    installed.write_text("[Service]\nUser=root\n")
    result = _by_name(check(config, Host().system()))[CHECK_COMPARE]
    assert result.status == STATUS_FAIL and "differs from units/ads.service" in result.detail
    installed.unlink()
    assert "unreadable" in _by_name(check(config, Host().system()))[CHECK_COMPARE].detail


def test_main_check_prints_the_report_and_exits_by_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    host = Host()
    monkeypatch.setattr(rpz_provision, "system_from_os", host.system)
    scripts = _config(tmp_path).scripts
    monkeypatch.setenv("RPZ_DIR", str(tmp_path / "rpz"))
    monkeypatch.setenv("RPZ_DIR_MODE", "755")
    monkeypatch.setenv("RPZ_SCRIPTS", ":".join(str(script) for script in scripts))
    assert main([]) == 0
    assert "RPZ_PROVISION_SUMMARY ok=5 fix=0 fail=0 skip=1 exception=0" in capsys.readouterr().out
    (tmp_path / "rpz").chmod(0o700)
    assert main(["--check"]) == 1
    assert "mode is 0700" in capsys.readouterr().out


def test_main_refuses_to_provision_without_root_and_reports_a_bad_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(rpz_provision, "system_from_os", Host(euid=UID + 1, root_uid=0).system)
    assert main(["--provision"]) == 2
    assert "must run as root" in capsys.readouterr().err
    assert main(["--dir-mode", "bad"]) == 2
    assert "octal" in capsys.readouterr().err


def test_no_scripts_means_the_console_scripts_check_is_skipped(tmp_path: Path) -> None:
    config = _config(tmp_path, scripts=())
    result = _by_name(check(config, Host().system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_SKIP and "RPZ_SCRIPTS is unset" in result.detail


def test_only_the_first_matching_permission_class_decides(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_zone(config, mode=0o044)
    host = Host()
    host.users["pdns"].pw_uid = UID  # the owner: its own bits apply, so the group and other read bits do not help
    result = _by_name(check(config, host.system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FIX and "ads.rpz" in result.detail


def test_provision_adds_a_user_that_is_outside_the_group(tmp_path: Path) -> None:
    host = Host()
    host.users["rpz-fetch"].pw_gid = FETCHER_GID + 1
    lines = provision(_config(tmp_path), host.system())
    assert host.runs == [["usermod", "--append", "--groups", "rpz-fetch", "rpz-fetch"]]
    assert "changed: added rpz-fetch to group rpz-fetch" in lines


def test_provision_creates_the_account_and_directory_and_a_second_run_changes_nothing(tmp_path: Path) -> None:
    host = Host()
    del host.users["rpz-fetch"]
    del host.groups["rpz-fetch"]
    config = _config(tmp_path, rpz_dir=tmp_path / "new" / "rpz")
    first = provision(config, host.system())
    assert host.runs[0] == ["groupadd", "--system", "rpz-fetch"]
    assert host.runs[1][:5] == ["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin"]
    assert "changed: created group rpz-fetch" in first and "changed: created user rpz-fetch" in first
    assert f"changed: created {config.rpz_dir}" in first
    assert stat.S_IMODE(config.rpz_dir.stat().st_mode) == 0o755
    runs_after_first = len(host.runs)
    assert provision(config, host.system())[0] == "no changes"
    assert len(host.runs) == runs_after_first


def test_provision_repairs_the_directory_mode_and_zone_file_readability(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.rpz_dir.chmod(0o700)
    zone = _write_zone(config, mode=0o600)
    lines = provision(config, Host().system())
    assert stat.S_IMODE(config.rpz_dir.stat().st_mode) == 0o755
    assert stat.S_IMODE(zone.stat().st_mode) == 0o644
    assert f"changed: set {config.rpz_dir} mode to 0755" in lines and f"changed: made {zone} readable" in lines
    assert provision(config, Host().system())[0] == "no changes"


def test_provisioning_is_unfinished_when_the_recursor_still_cannot_reach_the_zones(tmp_path: Path) -> None:
    config = _config(tmp_path, dir_mode=0o750)
    _write_zone(config)
    host = Host(strict=(config.rpz_dir,))
    lines = provision(config, host.system())
    assert any(line.startswith("unfinished:") and "still cannot search" in line for line in lines)


def test_provisioning_is_unfinished_when_the_recursor_user_is_missing(tmp_path: Path) -> None:
    host = Host()
    del host.users["pdns"]
    lines = provision(_config(tmp_path), host.system())
    assert any(line.startswith("unfinished:") and "recursor user pdns does not exist" in line for line in lines)


def test_provisioning_refuses_a_fetcher_account_that_is_root(tmp_path: Path) -> None:
    host = Host()
    host.users["rpz-fetch"].pw_uid = 0
    config = _config(tmp_path)
    config.rpz_dir.chmod(0o700)
    with pytest.raises(RuntimeError, match="must not run as root, so nothing was changed"):
        provision(config, host.system())
    assert stat.S_IMODE(config.rpz_dir.stat().st_mode) == 0o700


def test_provisioning_reports_feeds_it_cannot_prepare_as_unfinished(tmp_path: Path) -> None:
    config = _config(tmp_path)
    directory_feed = config.rpz_dir / "tif.rpz"
    directory_feed.mkdir()
    outside_feed = tmp_path / "elsewhere" / "ads.rpz"
    lines = provision(replace(config, feeds=(outside_feed, directory_feed)), Host().system())
    assert any(line.startswith("unfinished:") and "outside" in line and str(outside_feed) in line for line in lines)
    assert any(line.startswith("unfinished:") and "not regular files" in line and "tif.rpz" in line for line in lines)


def test_provisioning_skips_a_file_that_gained_a_second_name_after_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    zone = _write_zone(config, mode=0o600)
    other = tmp_path / "elsewhere"
    os.link(zone, other)
    real_view = rpz_provision._zone_view

    def stale_view(cfg: Config, system: System, recursor: Any) -> Any:
        view = real_view(cfg, system, recursor)
        return replace(view, links=[], unreadable=["ads.rpz"]) if view else view

    monkeypatch.setattr(rpz_provision, "_zone_view", stale_view)
    lines = provision(config, Host().system())
    assert any(line.startswith("unfinished:") and "ads.rpz" in line for line in lines)
    assert stat.S_IMODE(zone.stat().st_mode) == 0o600


def test_rewriting_the_recursor_config_keeps_its_owner_and_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = tmp_path / "recursor.conf"
    conf.write_text("local-address=127.0.0.1\n")
    owner = conf.stat()
    calls: list[tuple[str, int, int]] = []
    real_chown = os.chown

    def recording_chown(path: Any, uid: int, gid: int, **kwargs: Any) -> None:
        calls.append((str(path), uid, gid))
        real_chown(path, uid, gid, **kwargs)

    monkeypatch.setattr(rpz_provision.os, "chown", recording_chown)
    provision(_config(tmp_path, recursor_conf=conf), Host().system(), apply_recursor_config=True)
    rewritten = [call for call in calls if Path(call[0]).parent == tmp_path and ".recursor.conf." in call[0]]
    assert rewritten and rewritten[0][1:] == (owner.st_uid, owner.st_gid)


def test_scripts_not_owned_by_root_and_missing_scripts_are_failures(tmp_path: Path) -> None:
    config = _config(tmp_path)
    owned = _by_name(check(config, Host(root_uid=UID + 1).system()))[CHECK_SCRIPTS]
    assert owned.status == STATUS_FAIL and "want root" in owned.detail
    config.scripts[1].unlink()
    missing = _by_name(check(config, Host().system()))[CHECK_SCRIPTS]
    assert missing.status == STATUS_FAIL and "rpz-tif-fetch unreadable" in missing.detail


def test_scripts_that_the_fetcher_can_rewrite_are_a_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.scripts[0].chmod(0o757)
    result = _by_name(check(config, Host().system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and "rpz-ads-fetch is writable by the fetcher" in result.detail


def test_the_control_socket_is_skipped_when_it_cannot_be_tested_as_the_fetcher(tmp_path: Path) -> None:
    host = Host(euid=UID + 1, root_uid=0)
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_SOCKET]
    assert result.status == STATUS_SKIP and host.runs == []


def test_the_control_socket_is_tested_as_the_fetcher_with_its_groups(tmp_path: Path) -> None:
    host = Host(euid=0, root_uid=0)
    config = _config(tmp_path, rec_control=("rec_control", "--config-name=chroot"), socket_dir="/run/pdns")
    result = _by_name(check(config, host.system()))[CHECK_SOCKET]
    assert result.status == STATUS_OK
    assert host.runs == [["rec_control", "--config-name=chroot", "--socket-dir=/run/pdns", "ping"]]
    assert host.run_kwargs[0]["uid"] == UID and host.run_kwargs[0]["groups"] == [FETCHER_GID]


def test_the_default_directory_comes_from_either_feed_path_and_the_two_must_agree() -> None:
    args = build_arg_parser().parse_args([])
    assert config_from_env(args, {"RPZ_TIF_PATH": "/srv/rpz/tif.rpz"}).rpz_dir == Path("/srv/rpz")
    assert config_from_env(args, {"RPZ_ADS_PATH": "/srv/rpz/a.rpz", "RPZ_TIF_PATH": "/srv/rpz/t.rpz"}).rpz_dir == Path(
        "/srv/rpz"
    )
    with pytest.raises(ValueError, match="different directories"):
        config_from_env(args, {"RPZ_ADS_PATH": "/a/ads.rpz", "RPZ_TIF_PATH": "/b/tif.rpz"})
    assert config_from_env(
        args, {"RPZ_ADS_PATH": "/a/ads.rpz", "RPZ_TIF_PATH": "/b/tif.rpz", "RPZ_DIR": "/c"}
    ).rpz_dir == Path("/c")


def test_the_directories_above_the_configured_path_of_a_symlinked_script_are_checked_too(tmp_path: Path) -> None:
    config = _config(tmp_path)
    real_dir = tmp_path / "venv" / "bin"
    real_dir.mkdir(parents=True)
    real_script = real_dir / "rpz-ads-fetch"
    real_script.write_text("#!/bin/sh\n")
    real_script.chmod(0o755)
    route = tmp_path / "srv" / "f"
    (route / "bin").mkdir(parents=True)
    link = route / "bin" / "rpz-ads-fetch"
    link.symlink_to(real_script)
    scripts_config = replace(config, scripts=(link,))
    assert _by_name(check(scripts_config, Host().system()))[CHECK_SCRIPTS].status == STATUS_OK
    result = _by_name(check(scripts_config, Host(modes={route: 0o777}).system()))[CHECK_SCRIPTS]
    assert result.status == STATUS_FAIL and f"directory {route.resolve()} is writable" in result.detail


def test_the_feed_files_come_from_the_feed_path_variables(tmp_path: Path) -> None:
    args = build_arg_parser().parse_args([])
    config = config_from_env(args, {"RPZ_ADS_PATH": "/srv/rpz/ads.rpz", "RPZ_TIF_PATH": "/srv/rpz/tif.rpz"})
    assert config.feeds == (Path("/srv/rpz/ads.rpz"), Path("/srv/rpz/tif.rpz"))
    assert config_from_env(args, {}).feeds == ()


def test_the_fetchers_in_progress_dotfiles_are_not_judged_or_changed(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_zone(config)
    temp = _write_zone(config, ".ads-rpz-abc123", mode=0o600)
    state = _write_zone(config, ".ads-fetch-state.json", mode=0o600)
    assert _by_name(check(config, Host().system()))[CHECK_ZONE_FILES].status == STATUS_OK
    assert provision(config, Host().system())[0] == "no changes"
    assert stat.S_IMODE(temp.stat().st_mode) == 0o600 and stat.S_IMODE(state.stat().st_mode) == 0o600


def test_the_installed_command_runs_main_without_an_argument_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    monkeypatch.setattr(rpz_provision, "system_from_os", Host().system)
    monkeypatch.setenv("RPZ_DIR", str(config.rpz_dir))
    monkeypatch.setenv("RPZ_DIR_MODE", "755")
    monkeypatch.setenv("RPZ_SCRIPTS", ":".join(str(script) for script in config.scripts))
    monkeypatch.setattr(sys, "argv", ["rpz-provision", "--check"])
    assert main() == 0
    assert "RPZ_PROVISION_SUMMARY" in capsys.readouterr().out


def test_the_recursor_must_be_able_to_search_the_configured_path_not_only_its_target(tmp_path: Path) -> None:
    real = tmp_path / "real-rpz"
    real.mkdir()
    real.chmod(0o755)
    outer = tmp_path / "outer"
    outer.mkdir()
    (outer / "rpz").symlink_to(real)
    config = _config(tmp_path, rpz_dir=outer / "rpz")
    _write_zone(replace(config, rpz_dir=real))
    assert _by_name(check(config, Host().system()))[CHECK_ZONE_FILES].status == STATUS_OK
    result = _by_name(check(config, Host(modes={outer: 0o700}).system()))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and f"cannot search {outer}" in result.detail


def test_the_recursor_setting_is_only_reported_until_it_is_asked_for(tmp_path: Path) -> None:
    conf = tmp_path / "recursor.conf"
    conf.write_text("local-address=127.0.0.1\n")
    config = _config(tmp_path, recursor_conf=conf)
    lines = provision(config, Host().system())
    assert any(
        "needs socket-group=rpz-fetch, socket-mode=0660" in line and "--apply-recursor-config" in line for line in lines
    )
    assert conf.read_text() == "local-address=127.0.0.1\n"


def test_the_report_has_one_line_per_check_and_a_summary_line_a_monitor_can_parse(tmp_path: Path) -> None:
    config = _config(tmp_path)
    report = render_report(check(config, Host().system())).splitlines()
    assert len(report) == 7
    assert report[0].startswith("OK        fetcher-user: rpz-fetch (uid ")
    assert report[-1] == "RPZ_PROVISION_SUMMARY ok=5 fix=0 fail=0 skip=1 exception=0"
    assert summarize([Check("a", STATUS_FIX, "x"), Check("b", STATUS_FAIL, "y")]).endswith(
        "ok=0 fix=1 fail=1 skip=0 exception=0"
    )


def test_the_setgid_bit_is_part_of_the_directory_mode(tmp_path: Path) -> None:
    config = _config(tmp_path, dir_mode=0o2755)
    config.rpz_dir.chmod(0o2755)
    if stat.S_IMODE(config.rpz_dir.stat().st_mode) != 0o2755:
        pytest.skip("this filesystem does not keep the setgid bit on a directory")
    assert _by_name(check(config, Host().system()))[CHECK_RPZ_DIR].status == STATUS_OK
    config.rpz_dir.chmod(0o755)
    result = _by_name(check(config, Host().system()))[CHECK_RPZ_DIR]
    assert result.status == STATUS_FIX and "want 2755" in result.detail


def test_zone_files_are_opened_relative_to_the_verified_directory_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    _write_zone(config, mode=0o600)
    calls: list[tuple[str, Any]] = []
    real_open = os.open

    def spying_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if str(path).endswith("ads.rpz"):
            calls.append((str(path), kwargs.get("dir_fd")))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(rpz_provision.os, "open", spying_open)
    provision(config, Host().system())
    assert calls and calls[0][0] == "ads.rpz" and calls[0][1] is not None


CHROOT = Path("/srv/recursor-chroot")
# The chroot's own account database: its `pdns` is a uid the host knows nothing about (and the runner's own uid and gid
# are never in play), a member of a group that the host's `pdns` is not in.
CHROOT_UID = UID + GID + 5000
CHROOT_PASSWD = "\n".join(
    ["root:x:0:0::/root:/bin/sh", f"odd:x:{CHROOT_UID}:2000::/:/bin/false"]
    + [f"pdns:x:{CHROOT_UID + 1}:{CHROOT_UID + 1}::/:/bin/false", ""]
)
CHROOT_GROUP = f"root:x:0:\npdns:x:{CHROOT_UID + 1}:\nrpzread:x:{GID}:pdns\n"


def _chroot_system(host: Host, passwd: str = CHROOT_PASSWD, group: str = CHROOT_GROUP) -> System:
    files = {CHROOT / "etc" / "passwd": passwd, CHROOT / "etc" / "group": group}

    def read_text(path: Path) -> str:
        if path not in files:
            raise FileNotFoundError(path)
        return files[path]

    return replace(host.system(), read_text=read_text)


def test_a_chroot_recursor_is_judged_by_the_chroots_accounts_not_the_hosts(tmp_path: Path) -> None:
    host = Host()
    config = _config(tmp_path, recursor_root=CHROOT)
    _write_zone(config, mode=0o640)  # group-readable: the file's group is the test user's gid
    # On the host, `pdns` is a different account that is in no such group, so the host lookup calls the file unreadable.
    assert _by_name(check(replace(config, recursor_root=None), host.system()))[CHECK_ZONE_FILES].status == STATUS_FIX
    # In the chroot, `pdns` belongs to the group that owns the file.
    result = _by_name(check(config, _chroot_system(host)))[CHECK_ZONE_FILES]
    assert result.status == STATUS_OK, result.detail
    # Take it out of that group and the chroot's own answer is the unreadable one.
    other = _chroot_system(host, group=f"pdns:x:{CHROOT_UID + 1}:\nrpzread:x:{GID}:\n")
    assert _by_name(check(config, other))[CHECK_ZONE_FILES].status == STATUS_FIX


def test_a_chroot_recursor_user_may_be_a_number_and_a_missing_one_is_named_with_its_file(tmp_path: Path) -> None:
    host = Host()
    config = _config(tmp_path, recursor_root=CHROOT, recursor_user=str(CHROOT_UID + 1))
    _write_zone(config, mode=0o640)
    assert _by_name(check(config, _chroot_system(host)))[CHECK_ZONE_FILES].status == STATUS_OK
    # A uid with no entry has unknown groups, which can change the answer: it is not guessed at.
    unknown = replace(config, recursor_user=str(CHROOT_UID + 2))
    assert _by_name(check(unknown, _chroot_system(host)))[CHECK_ZONE_FILES].status == STATUS_FAIL
    missing = _by_name(check(replace(config, recursor_user="ghost"), _chroot_system(host)))[CHECK_ZONE_FILES]
    assert missing.status == STATUS_FAIL and f"does not exist in {CHROOT}/etc/passwd" in missing.detail

    def no_files(path: Path) -> str:
        raise FileNotFoundError(path)

    unreadable = _by_name(check(config, replace(host.system(), read_text=no_files)))[CHECK_ZONE_FILES]
    assert unreadable.status == STATUS_FAIL and f"cannot read {CHROOT}/etc/passwd" in unreadable.detail
    odd = replace(config, recursor_user="\u00b2")  # a superscript two: not a number, so a name nobody has
    assert _by_name(check(odd, _chroot_system(host)))[CHECK_ZONE_FILES].status == STATUS_FAIL


def test_the_chroot_root_comes_from_the_option_or_the_environment_and_must_be_absolute() -> None:
    parse = build_arg_parser().parse_args
    assert config_from_env(parse([]), {}).recursor_root is None
    assert config_from_env(parse([]), {"RPZ_RECURSOR_ROOT": "/srv/recursor-chroot"}).recursor_root == CHROOT
    assert config_from_env(
        parse(["--recursor-root", "/srv/c"]), {"RPZ_RECURSOR_ROOT": "/srv/recursor-chroot"}
    ).recursor_root == Path("/srv/c")
    with pytest.raises(ValueError, match="RPZ_RECURSOR_ROOT must be an absolute path"):
        config_from_env(parse([]), {"RPZ_RECURSOR_ROOT": "srv/recursor-chroot"})


def test_a_chroot_recursor_control_socket_that_cannot_be_reached_is_a_skip_not_a_fix(tmp_path: Path) -> None:
    host = Host(euid=0, root_uid=0)
    host.rec_control = subprocess.CompletedProcess([], 1, "", "Unable to connect to remote\n")
    conf = tmp_path / "recursor.conf"
    config = _config(tmp_path, recursor_root=CHROOT, recursor_conf=conf)
    result = _by_name(check(config, _chroot_system(host)))[CHECK_SOCKET]
    assert result.status == STATUS_SKIP
    assert (
        f"the recursor runs in the chroot {CHROOT}" in result.detail and "Unable to connect to remote" in result.detail
    )
    assert "sudoers" in result.detail
    # A working reload command is still an OK, and the same failure on a host recursor stays a FIX.
    host.rec_control = subprocess.CompletedProcess([], 0, "pong", "")
    assert _by_name(check(config, _chroot_system(host)))[CHECK_SOCKET].status == STATUS_OK
    host.rec_control = subprocess.CompletedProcess([], 1, "", "refused")
    assert _by_name(check(replace(config, recursor_root=None), host.system()))[CHECK_SOCKET].status == STATUS_FIX


def test_a_reload_command_the_fetcher_cannot_execute_is_a_skip_and_is_not_run(tmp_path: Path) -> None:
    host = Host(euid=0, root_uid=0)
    wrapper = tmp_path / "chroot-exec"
    wrapper.write_text("#!/bin/sh\n")
    inner = host.system()

    def stat_wrapper(path: Path) -> os.stat_result:
        if Path(path) == wrapper:
            return os.stat_result((stat.S_IFREG | 0o700, 1, 1, 1, 0, 0, 0, 0, 0, 0))  # root's, owner-only
        return inner.stat(path)

    config = _config(tmp_path, rec_control=(str(wrapper), "/usr/bin/rec_control"), recursor_root=CHROOT)
    result = _by_name(check(config, replace(_chroot_system(host), stat=stat_wrapper)))[CHECK_SOCKET]
    assert result.status == STATUS_SKIP and f"{wrapper} is not executable for rpz-fetch" in result.detail
    assert host.runs == []


def test_a_host_reload_command_that_is_missing_or_unrunnable_is_not_hidden_by_the_chroot_rules(tmp_path: Path) -> None:
    host = Host(euid=0, root_uid=0)
    host.rec_control = subprocess.CompletedProcess([], 1, "", "refused")
    result = _by_name(check(_config(tmp_path), host.system()))[CHECK_SOCKET]
    assert result.status == STATUS_FAIL and "chroot" not in result.detail


def test_only_a_command_kept_for_root_is_skipped_and_a_later_path_entry_still_counts(tmp_path: Path) -> None:
    host = Host(euid=0, root_uid=0)
    inner = host.system()
    modes = {tmp_path / "old" / "rec_control": 0o700, tmp_path / "new" / "rec_control": 0o755, tmp_path / "x": 0o600}

    def stat_modes(path: Path) -> os.stat_result:
        if Path(path) in modes:
            return os.stat_result((stat.S_IFREG | modes[Path(path)], 1, 1, 1, 0, 0, 0, 0, 0, 0))
        return inner.stat(path)

    system = replace(_chroot_system(host), stat=stat_modes)
    path = f"{tmp_path / 'old'}:{tmp_path / 'new'}"
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PATH", path)
        assert _by_name(check(_config(tmp_path, recursor_root=CHROOT), system))[CHECK_SOCKET].status == STATUS_OK
        patch.setenv("PATH", str(tmp_path / "old"))
        assert _by_name(check(_config(tmp_path, recursor_root=CHROOT), system))[CHECK_SOCKET].status == STATUS_SKIP
    # No execute bit at all is a broken install, not a root-only command: it is run, and its own error is shown.
    broken = _config(tmp_path, rec_control=(str(tmp_path / "x"),), recursor_root=CHROOT)
    host.rec_control = PermissionError(13, "Permission denied")
    ran = _by_name(check(broken, system))[CHECK_SOCKET]
    assert ran.status == STATUS_FAIL and "not executable" not in ran.detail and "Permission denied" in ran.detail
    # An empty PATH component is the current directory and comes first, so a runnable command there is what runs.
    here = tmp_path / "here"
    here.mkdir()
    modes[Path("rec_control")] = 0o755  # the candidate for an empty component is the relative name
    host.rec_control = subprocess.CompletedProcess([], 0, "pong", "")
    with pytest.MonkeyPatch.context() as patch:
        patch.chdir(here)
        patch.setenv("PATH", f":{tmp_path / 'old'}")
        assert _by_name(check(_config(tmp_path, recursor_root=CHROOT), system))[CHECK_SOCKET].status == STATUS_OK


def test_a_chroot_root_and_the_directories_above_it_are_not_on_the_recursors_path(tmp_path: Path) -> None:
    host = Host(strict=(tmp_path,))
    root = tmp_path / "chroot"
    (root / "rpz").mkdir(parents=True)
    tmp_path.chmod(0o700)  # the host directories above the chroot root: the chrooted recursor never passes through them
    config = replace(_config(tmp_path), rpz_dir=root / "rpz", recursor_root=root)
    (root / "etc").mkdir()
    (root / "etc" / "passwd").write_text(CHROOT_PASSWD)
    (root / "etc" / "group").write_text(CHROOT_GROUP)
    (root / "rpz").chmod(0o755)
    _write_zone(config, mode=0o644)
    try:
        system = replace(host.system(), read_text=Path.read_text)
        assert _by_name(check(config, system))[CHECK_ZONE_FILES].status == STATUS_OK
        assert _by_name(check(replace(config, recursor_root=None), host.system()))[CHECK_ZONE_FILES].status != STATUS_OK
    finally:
        tmp_path.chmod(0o755)


def test_account_files_that_are_not_text_are_reported_not_a_traceback(tmp_path: Path) -> None:
    host = Host()
    config = _config(tmp_path, recursor_root=CHROOT)

    def binary(path: Path) -> str:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    result = _by_name(check(config, replace(host.system(), read_text=binary)))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL and f"cannot read {CHROOT}/etc/passwd" in result.detail


def test_a_root_only_reload_command_on_a_host_recursor_is_still_run_and_reported_as_a_failure(tmp_path: Path) -> None:
    host = Host(euid=0, root_uid=0)
    host.rec_control = subprocess.CompletedProcess([], 1, "", "Permission denied")
    wrapper = tmp_path / "root-only"
    inner = host.system()

    def stat_wrapper(path: Path) -> os.stat_result:
        if Path(path) == wrapper:
            return os.stat_result((stat.S_IFREG | 0o700, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        return inner.stat(path)

    config = _config(tmp_path, rec_control=(str(wrapper),))
    result = _by_name(check(config, replace(inner, stat=stat_wrapper)))[CHECK_SOCKET]
    assert result.status == STATUS_FAIL and host.runs


def test_an_rpz_directory_outside_the_chroot_is_still_checked_for_search_permission(tmp_path: Path) -> None:
    config = _config(tmp_path, recursor_root=tmp_path / "elsewhere")
    host = Host(strict=(config.rpz_dir,))
    config.rpz_dir.chmod(0o700)
    files = replace(host.system(), read_text=lambda path: CHROOT_PASSWD if path.name == "passwd" else CHROOT_GROUP)
    result = _by_name(check(config, files))[CHECK_ZONE_FILES]
    assert result.status != STATUS_OK and "cannot search" in result.detail


def test_the_chroot_root_itself_must_be_searchable_and_a_shared_parent_of_an_outside_directory_too(
    tmp_path: Path,
) -> None:
    root = tmp_path / "jail"
    (root / "rpz").mkdir(parents=True)
    config = replace(_config(tmp_path), rpz_dir=root / "rpz", recursor_root=root)
    root.chmod(0o700)
    host = Host(strict=(root,))
    files = replace(host.system(), read_text=lambda path: CHROOT_PASSWD if path.name == "passwd" else CHROOT_GROUP)
    result = _by_name(check(config, files))[CHECK_ZONE_FILES]
    assert result.status != STATUS_OK and f"cannot search {root.resolve()}" in result.detail
    # An RPZ directory outside the chroot shares its parent with the root: that parent still counts.
    outside = tmp_path / "shared" / "rpz"
    outside.mkdir(parents=True)
    (tmp_path / "shared").chmod(0o700)
    config = replace(_config(tmp_path), rpz_dir=outside, recursor_root=tmp_path / "shared" / "jail")
    shared = _by_name(check(config, replace(Host(strict=(tmp_path / "shared",)).system(), read_text=files.read_text)))
    assert shared[CHECK_ZONE_FILES].status != STATUS_OK


def test_a_uid_with_thousands_of_digits_is_not_an_account_and_does_not_crash(tmp_path: Path) -> None:
    host = Host()
    passwd = f"pdns:x:{'9' * 4301}:5:::\n"
    config = _config(tmp_path, recursor_root=CHROOT)
    result = _by_name(check(config, _chroot_system(host, passwd=passwd)))[CHECK_ZONE_FILES]
    assert result.status == STATUS_FAIL


def test_a_chroot_root_reached_through_a_symlink_still_exempts_the_host_directories_above_the_link(
    tmp_path: Path,
) -> None:
    real = tmp_path / "real" / "jail"
    (real / "rpz").mkdir(parents=True)
    above = tmp_path / "above"
    above.mkdir()
    link = above / "jail"
    link.symlink_to(real)
    above.chmod(0o700)  # a host directory the recursor cannot search, above the link but not on its path
    config = replace(_config(tmp_path), rpz_dir=link / "rpz", recursor_root=link)
    host = Host(strict=(above,))
    files = replace(host.system(), read_text=lambda path: CHROOT_PASSWD if path.name == "passwd" else CHROOT_GROUP)
    try:
        assert _by_name(check(config, files))[CHECK_ZONE_FILES].status == STATUS_OK
    finally:
        above.chmod(0o755)


def test_a_wrapper_that_cannot_find_what_it_wraps_is_a_failure_even_in_a_chroot(tmp_path: Path) -> None:
    host = Host(euid=0, root_uid=0)
    host.rec_control = subprocess.CompletedProcess([], 127, "", "/missing/rec_control: No such file or directory")
    result = _by_name(check(_config(tmp_path, recursor_root=CHROOT), _chroot_system(host)))[CHECK_SOCKET]
    assert result.status == STATUS_FAIL and "No such file" in result.detail


def test_apply_recursor_config_is_refused_for_a_chroot_recursor(tmp_path: Path) -> None:
    conf = tmp_path / "recursor.conf"
    conf.write_text("local-address=127.0.0.1\n")
    config = _config(tmp_path, recursor_root=CHROOT, recursor_conf=conf)
    lines = provision(config, Host(euid=0, root_uid=0).system(), apply_recursor_config=True)
    assert any("--apply-recursor-config is not supported with RPZ_RECURSOR_ROOT" in line for line in lines)
    assert conf.read_text() == "local-address=127.0.0.1\n"


def test_a_symlinked_account_file_in_the_chroot_is_not_followed(tmp_path: Path) -> None:
    root = tmp_path / "jail"
    (root / "etc").mkdir(parents=True)
    (tmp_path / "accounts").write_text(CHROOT_PASSWD)
    (root / "etc" / "passwd").symlink_to(tmp_path / "accounts")
    (root / "etc" / "group").write_text(CHROOT_GROUP)
    config = _config(tmp_path, recursor_root=root)
    host = Host()
    result = _by_name(check(replace(config, rpz_dir=config.rpz_dir), replace(host.system(), read_text=Path.read_text)))
    assert result[CHECK_ZONE_FILES].status == STATUS_FAIL and "is a symlink" in result[CHECK_ZONE_FILES].detail


def test_a_symlinked_etc_in_the_chroot_is_not_followed(tmp_path: Path) -> None:
    root = tmp_path / "jail"
    root.mkdir()
    (tmp_path / "accounts").mkdir()
    (tmp_path / "accounts" / "passwd").write_text(CHROOT_PASSWD)
    (tmp_path / "accounts" / "group").write_text(CHROOT_GROUP)
    (root / "etc").symlink_to(tmp_path / "accounts")
    config = _config(tmp_path, recursor_root=root)
    result = _by_name(check(config, replace(Host().system(), read_text=Path.read_text)))
    assert result[CHECK_ZONE_FILES].status == STATUS_FAIL and "etc is a symlink" in result[CHECK_ZONE_FILES].detail


def test_both_spellings_of_a_chroot_root_are_checked_not_exempted(tmp_path: Path) -> None:
    real = tmp_path / "jail"
    (real / "rpz").mkdir(parents=True)
    (real / "self").symlink_to(".")
    real.chmod(0o700)  # admits its owner, not the recursor
    config = replace(_config(tmp_path), rpz_dir=real / "rpz", recursor_root=real / "self")
    host = Host(strict=(real,))
    files = replace(host.system(), read_text=lambda path: CHROOT_PASSWD if path.name == "passwd" else CHROOT_GROUP)
    try:
        result = _by_name(check(config, files))[CHECK_ZONE_FILES]
        assert result.status != STATUS_OK and "cannot search" in result.detail
    finally:
        real.chmod(0o755)


def test_apply_recursor_config_is_refused_before_anything_changes_for_a_chroot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    host = Host(euid=0, root_uid=0)
    monkeypatch.setattr(rpz_provision, "system_from_os", host.system)
    monkeypatch.setenv("RPZ_RECURSOR_ROOT", str(CHROOT))
    monkeypatch.setenv("RPZ_DIR", str(tmp_path))
    assert main(["--provision", "--apply-recursor-config"]) == 2
    assert "not supported with RPZ_RECURSOR_ROOT" in capsys.readouterr().err
    assert host.runs == []


def _by_name(results: list[Check]) -> dict[str, Check]:
    return {result.name: result for result in results}


def _config(tmp_path: Path, **overrides: Any) -> Config:
    rpz_dir = tmp_path / "rpz"
    rpz_dir.mkdir(exist_ok=True)
    rpz_dir.chmod(0o755)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    bin_dir.chmod(0o755)
    scripts = []
    for name in ("rpz-ads-fetch", "rpz-tif-fetch"):
        script = bin_dir / name
        script.write_text("#!/bin/sh\n")
        script.chmod(0o755)
        scripts.append(script)
    base = Config(rpz_dir=rpz_dir, scripts=tuple(scripts), dir_mode=0o755)
    return replace(base, **overrides)


def _write_zone(config: Config, name: str = "ads.rpz", mode: int = 0o644) -> Path:
    path = config.rpz_dir / name
    path.write_text("$TTL 300\n")
    path.chmod(mode)
    return path
