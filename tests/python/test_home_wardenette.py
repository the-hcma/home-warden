"""Offline tests for home-wardenette: a throwaway origin, clone and mirror, stub validators, a mail stub. Run:
uv run pytest tests/python/test_home_wardenette.py"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any


def payload_text(part: Any) -> str:
    """The decoded text of one mail part (the email package's types do not say that a part is a message)."""
    return part.get_payload(decode=True).decode()


def parts_of(message: Any) -> list[Any]:
    return message.get_payload()


HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.normpath(os.path.join(HERE, "..", "..", "app", "home_wardenette.py"))
GIT_ENV = {
    "PATH": os.environ.get("PATH", ""),
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.org",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.org",
}

# Stub validators: the exit status follows the content of the file they are given.
STUB_ZONES = (
    "import sys\ntry:\n    import shadow  # a planted module next to the script: isolated mode must not import it\n    sys.exit(7)\n"
    "except ImportError:\n    pass\nsys.exit(1 if 'BAD' in open(sys.argv[sys.argv.index('--zones') + 1]).read() else 0)\n"
)
# DHCP reads dns/zones.yml too (INPUTS): fail on BAD in dhcpd.conf, or on DHCP-REFUSE in zones (a marker the zones stub ignores).
STUB_DHCP = (
    "import sys\n"
    "conf = open(sys.argv[sys.argv.index('--conf') + 1]).read()\n"
    "zones = open(sys.argv[sys.argv.index('--dns-zones') + 1]).read()\n"
    "sys.exit(1 if 'BAD' in conf or 'DHCP-REFUSE' in zones else 0)\n"
)
# The live stub takes the directory of its marker files from a MARK= line in zones.yml, because it runs from a snapshot.
STUB_LIVE = (
    "import os, re, sys\nzones = open(sys.argv[sys.argv.index('--zones') + 1]).read()\nm = re.search(r'^MARK=(.*)$', zones, re.M)\n"
    "d = m.group(1) if m else '/nonexistent'\n"
    "sys.exit(2 if os.path.exists(os.path.join(d, 'LIVE_BROKEN')) else 1 if os.path.exists(os.path.join(d, 'LIVE_BEHIND')) else 0)\n"
)
STUB_POSTFIX = (
    "#!/bin/sh\n# postconf -c DIR -n: fails when the staged main.cf says BAD; the staged copy must hold the file from the etc dir too\n"
    '[ -e "$2/junk.cf" ] && { echo \'untracked file staged\'; exit 1; }\n[ -e "$2/was-a-file" ] && [ ! -f "$2/was-a-file" ] && { echo \'was-a-file is not a file\'; exit 1; }\n'
    '[ -e "$2/sasl" ] && [ ! -f "$2/sasl" ] && { echo \'sasl is not a file\'; exit 1; }\n'
    '[ -e "$2/tracked-link" ] && [ ! -L "$2/tracked-link" ] && { echo \'tracked-link is not a link\'; exit 1; }\n'
    "grep -q BAD \"$2/main.cf\" && { echo 'main.cf: bad'; exit 1; }\n[ -f \"$2/master.cf\" ] || { echo 'no master.cf'; exit 1; }\nexit 0\n"
)


def sh(*cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, env=GIT_ENV, capture_output=True, text=True, check=True).stdout.strip()


class GateCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.origin = os.path.join(self.tmp, "origin.git")
        self.clone = os.path.join(self.tmp, "clone")
        self.mirror = os.path.join(self.tmp, "mirror")
        self.state = os.path.join(self.tmp, "state")
        self.etc = os.path.join(self.tmp, "etc-postfix")
        self.mails = os.path.join(self.tmp, "mails")
        self.live = os.path.join(self.tmp, "live")
        os.makedirs(self.live)
        os.makedirs(self.etc)
        with open(os.path.join(self.etc, "master.cf"), "w") as handle:
            handle.write("smtp inet n - n - - smtpd\n")
        with open(os.path.join(self.etc, "main.cf"), "w") as handle:
            handle.write("# placeholder\n")
        sh("git", "init", "--bare", "-b", "main", self.origin)
        sh("git", "clone", self.origin, self.clone)
        sh("git", "checkout", "-b", "main", cwd=self.clone)
        self.fake_postfix = os.path.join(self.tmp, "postfix")
        self.write(self.fake_postfix, STUB_POSTFIX, mode=0o755)
        self.mail_cmd = os.path.join(self.tmp, "mail-stub")
        self.write(self.mail_cmd, "#!/bin/sh\ncat >> '%s'\necho ---- >> '%s'\n" % (self.mails, self.mails), mode=0o755)
        self.commit(
            {
                "dns/zones.yml": "ok 1\n",
                "dns/scripts/validate-zones": STUB_ZONES,
                "dns/scripts/check-live-dns": STUB_LIVE,
                "dhcp/dhcpd.conf": "ok 1\n",
                "dhcp/scripts/validate-dhcp": STUB_DHCP,
                "postfix/gatehost/etc/postfix/main.cf": "ok 1\n",
                "README.md": "readme 1\n",
            }
        )
        self.sync()

    def write(self, path, text, mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(text)
        os.chmod(path, mode)

    def commit(self, files):
        for path, text in files.items():
            self.write(os.path.join(self.clone, path), text)
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "change", cwd=self.clone)
        sh("git", "push", "-q", "-u", "origin", "main", cwd=self.clone)

    def sync(self, skip=()):
        """Copy the tracked files into the mirror, as the rsync does."""
        for path in sh("git", "ls-files", cwd=self.clone).splitlines():
            if path not in skip:
                dest = os.path.join(self.mirror, path)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                source = os.path.join(self.clone, path)
                if os.path.lexists(dest):
                    os.unlink(dest)
                if os.path.islink(source):
                    os.symlink(os.readlink(source), dest)
                else:
                    shutil.copy2(source, dest)

    def gate(self, *args, **overrides):
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.clone, ".git"),
            "HOME_WARDENETTE_MIRROR": self.mirror,
            "HOME_WARDENETTE_POSTFIX_DIR": "postfix/gatehost",
            "HOME_WARDENETTE_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_POSTCONF": self.fake_postfix,
            "HOME_WARDENETTE_POSTFIX_ETC": self.etc,
            # Isolate from a developer's exported override (e.g. ending in .lock).
            "HOME_WARDENETTE_REPO_LOCK": "",
        }
        env.update(overrides)
        proc = subprocess.run(
            [sys.executable, GATE] + list(args or ["--check"]), env=env, capture_output=True, text=True, timeout=120
        )
        self.assertNotIn("Traceback", proc.stderr)
        return proc.returncode, proc.stdout + proc.stderr

    def mail_count(self):
        try:
            with open(self.mails) as handle:
                return handle.read().count("----")
        except OSError:
            return 0

    def head(self):
        return sh("git", "rev-parse", "--short", "HEAD", cwd=self.clone)

    def head_full(self):
        return sh("git", "rev-parse", "HEAD", cwd=self.clone)

    def load_module(self):
        import importlib.machinery
        import importlib.util

        loader = importlib.machinery.SourceFileLoader("home_wardenette_under_test", GATE)
        spec = importlib.util.spec_from_loader("home_wardenette_under_test", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        return module

    def run_in_process(self, module, patcher, args=("--check",), extra_env=None):
        import contextlib
        import io
        from unittest import mock

        env = {
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.clone, ".git"),
            "HOME_WARDENETTE_MIRROR": self.mirror,
            "HOME_WARDENETTE_POSTFIX_DIR": "postfix/gatehost",
            "HOME_WARDENETTE_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            # Isolate from a developer's exported override unless the test sets one.
            "HOME_WARDENETTE_REPO_LOCK": "",
        }
        env.update(extra_env or {})
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, env),
            patcher,
            contextlib.redirect_stderr(err),
            contextlib.redirect_stdout(err),
        ):
            code = module.main(list(args))
        return code, err.getvalue()  # stdout and stderr together


class Check(GateCase):
    def test_first_run_checks_every_area_and_confirms_head(self):
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED head=%s areas=dhcp,dns,postfix" % self.head(), out)

    def test_an_unchanged_head_is_not_checked_again(self):
        self.gate()
        code, out = self.gate()
        self.assertEqual(code, 0)
        self.assertIn("HOME_WARDENETTE_UNCHANGED", out)

    def test_a_change_outside_the_areas_is_recorded_without_running_validators(self):
        self.gate()
        self.commit({"README.md": "readme 2\n"})
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_NOTHING_RELEVANT", out)

    def test_only_the_changed_area_is_validated(self):
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"areas=dhcp(?:\s|$)")

    def test_a_torn_mirror_waits_then_becomes_a_problem_with_one_mail(self):
        self.gate()
        self.commit({"dns/zones.yml": "ok 2\n"})
        self.sync(skip=("dns/zones.yml",))
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        self.assertEqual(self.mail_count(), 0)
        for _ in range(2):
            code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
            self.assertEqual(code, 1, out)
            self.assertIn("HOME_WARDENETTE_MIRROR_STALE", out)
            self.assertIn("dns/zones.yml", out)
        self.assertEqual(self.mail_count(), 1)

    def test_a_mirror_file_edited_after_the_sync_is_refused_even_when_it_validates(self):
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        self.write(os.path.join(self.mirror, "dhcp", "dhcpd.conf"), "ok 2 but edited on the export\n")
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_STALE", out)

    def test_a_failing_validator_is_a_problem_mailed_once_and_cleared_by_a_fix(self):
        self.gate()
        self.commit({"dns/zones.yml": "BAD\n"})
        self.sync()
        for _ in range(2):
            code, out = self.gate()
            self.assertEqual(code, 1, out)
            self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertEqual(self.mail_count(), 1)
        self.commit({"dns/zones.yml": "ok 3\n"})
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_postfix_is_checked_against_a_staged_copy_with_the_mirrored_file_laid_over_it(self):
        self.gate()
        self.commit({"postfix/gatehost/etc/postfix/main.cf": "BAD\n"})
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("postfix: exit 1", out)
        with open(os.path.join(self.etc, "main.cf")) as handle:
            self.assertEqual(handle.read(), "# placeholder\n")  # the live directory is never touched

    def test_live_dns_that_has_not_caught_up_waits_then_becomes_a_problem(self):
        self.gate()
        self.commit({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live})
        self.sync()
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_PENDING", out)
        code, out = self.gate(HOME_WARDENETTE_LIVE_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_BEHIND", out)
        os.unlink(os.path.join(self.live, "LIVE_BEHIND"))
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_a_head_that_is_not_the_upstream_is_refused(self):
        self.gate()
        self.write(os.path.join(self.clone, "dns", "zones.yml"), "local commit\n")
        sh("git", "commit", "-q", "-am", "local", cwd=self.clone)
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_HEAD_NOT_UPSTREAM", out)

    def test_the_hold_file_pauses_the_gate(self):
        self.write(os.path.join(self.state, "HOLD"), "")
        code, out = self.gate()
        self.assertEqual(code, 0)
        self.assertIn("HOME_WARDENETTE_HELD", out)

    def test_a_failed_mail_is_tried_again_on_the_next_run(self):
        self.gate()
        self.commit({"dns/zones.yml": "BAD\n"})
        self.sync()
        os.chmod(self.mail_cmd, 0o644)
        _, out = self.gate()
        self.assertIn("HOME_WARDENETTE_ALERT_FAILED", out)
        os.chmod(self.mail_cmd, 0o755)
        self.gate()
        self.assertEqual(self.mail_count(), 1)

    def test_a_missing_git_directory_is_an_environment_error(self):
        code, out = self.gate(HOME_WARDENETTE_GIT_DIR=os.path.join(self.tmp, "nope.git"))
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_GIT_FAILED", out)
        self.assertNotIn("HOME_WARDENETTE_REPO_LOCK_UNWRITABLE", out)

    def test_a_missing_git_directory_still_retries_pending_mail(self):
        # Take the state lock only to flush queued mail; do not run Git without the repo lock.
        import json

        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            handle.write(json.dumps({"subject": "queued", "body": "retry me"}) + "\n")
        code, out = self.gate(HOME_WARDENETTE_GIT_DIR=os.path.join(self.tmp, "nope.git"))
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_GIT_FAILED", out)
        self.assertEqual(self.mail_count(), 1)
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-mail")))

    def test_a_queued_non_string_body_is_dropped_and_later_mail_still_sends(self):
        import json

        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            handle.write(json.dumps({"subject": "damaged", "body": None}) + "\n")
            handle.write(json.dumps({"subject": "queued", "body": "retry me"}) + "\n")
        code, out = self.gate(HOME_WARDENETTE_GIT_DIR=os.path.join(self.tmp, "nope.git"))
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_GIT_FAILED", out)
        self.assertEqual(self.mail_count(), 1)
        with open(self.mails) as handle:
            self.assertIn("retry me", handle.read())
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-mail")))

    def test_mail_flush_stops_when_the_budget_is_exhausted(self) -> None:
        # #328 finding 2: a long queue must not hold the lock for minutes; leftover mails stay for the next run.
        # Drive the clock in-process: no sleep stubs (those race CI load and orphan pipe holders on timeout).
        import io
        import json
        from contextlib import redirect_stdout
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            for i in range(5):
                handle.write(json.dumps({"subject": "m%d" % i, "body": "body %d" % i}) + "\n")
        cfg = {
            "state": self.state,
            "mail_to": "root",
            "mail_cmd": self.mail_cmd,
            "mail_flush_budget": 90,
        }
        clock = [0.0]

        def fake_mono() -> float:
            return clock[0]

        def fake_send(
            cfg: dict[str, Any], subject: str, body: str, rich: str | None = None, timeout: float = 60.0
        ) -> bool:
            clock[0] += float(timeout)
            return True

        out = io.StringIO()
        with (
            mock.patch.object(module.time, "monotonic", side_effect=fake_mono),
            mock.patch.object(module, "send_mail", side_effect=fake_send),
            redirect_stdout(out),
        ):
            module.flush_mail(cfg)
        pending = open(os.path.join(self.state, "pending-mail")).read().strip().splitlines()
        self.assertEqual(len(pending), 4, "one 60s send plus cleanup reserve fits in a 90s budget; the rest defer")
        logged = out.getvalue()
        self.assertIn("HOME_WARDENETTE_MAIL_SENT", logged)
        self.assertIn("HOME_WARDENETTE_MAIL_FLUSH_BUDGET", logged)
        self.assertNotIn("HOME_WARDENETTE_ALERT_FAILED", logged)
        # A later flush with real send_mail drains what was left.
        cfg["mail_flush_budget"] = 600
        module.flush_mail(cfg)
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-mail")))

    def test_a_mail_flush_budget_below_one_send_is_a_bad_setting(self) -> None:
        # Equal to the reserve (or below) every queued mail would defer forever (or a timeout would overrun).
        # This suite stays unittest.TestCase (ported with the gate); new cases match that shape rather than a one-file pytest migration.
        for value in ("65", "70"):
            with self.subTest(budget=value):
                code, out = self.gate(HOME_WARDENETTE_MAIL_FLUSH_BUDGET_SEC=value)
                self.assertEqual(code, 2, out)
                self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
                self.assertIn("MAIL_FLUSH_BUDGET_SEC", out)

    def test_mail_flush_keeps_deferred_ahead_of_failed(self) -> None:
        # A sticky timeout must not starve later alerts: rewrite unattempted mails ahead of attempted failures.
        import io
        import json
        from contextlib import redirect_stdout
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        subjects = ["sticky", "later"]
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            for subject in subjects:
                handle.write(json.dumps({"subject": subject, "body": subject}) + "\n")
        cfg = {
            "state": self.state,
            "mail_to": "root",
            "mail_cmd": self.mail_cmd,
            "mail_flush_budget": 90,
        }
        clock = [0.0]

        def fake_mono() -> float:
            return clock[0]

        def fake_send(
            cfg: dict[str, Any], subject: str, body: str, rich: str | None = None, timeout: float = 60.0
        ) -> bool:
            clock[0] += float(timeout)
            return False

        out = io.StringIO()
        with (
            mock.patch.object(module.time, "monotonic", side_effect=fake_mono),
            mock.patch.object(module, "send_mail", side_effect=fake_send),
            redirect_stdout(out),
        ):
            module.flush_mail(cfg)
        pending = [
            json.loads(line)["subject"]
            for line in open(os.path.join(self.state, "pending-mail")).read().splitlines()
            if line
        ]
        self.assertEqual(pending, ["later", "sticky"], "deferred then failed so the next flush tries later first")
        logged = out.getvalue()
        self.assertIn("HOME_WARDENETTE_ALERT_FAILED", logged)
        self.assertIn("HOME_WARDENETTE_MAIL_FLUSH_BUDGET", logged)

    def test_send_mail_timeout_ends_the_process_group(self) -> None:
        # A hung sendmail (or a child that keeps a pipe open) must not hold the lock past the timeout.
        import signal
        import time

        module = self.load_module()
        sticky = os.path.join(self.tmp, "sticky-mail")
        descendant_pid_path = os.path.join(self.tmp, "sticky-descendant.pid")
        leader_pid_path = os.path.join(self.tmp, "sticky-leader.pid")
        self.write(
            sticky,
            "#!/bin/sh\nsleep 120 &\necho $! >%s\necho $$ >%s\nexec sleep 120\n"
            % (descendant_pid_path, leader_pid_path),
            mode=0o755,
        )
        cfg = {"mail_to": "root", "mail_cmd": sticky}

        def _pid_from(path: str) -> int | None:
            try:
                with open(path) as handle:
                    return int(handle.read().strip())
            except (OSError, ValueError):
                return None

        def _gone_or_zombie(pid: int) -> bool:
            state = subprocess.run(
                ["ps", "-o", "stat=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return state.stdout.strip()[:1] in ("", "Z")

        def _kill_fixture_pids() -> None:
            for path in (descendant_pid_path, leader_pid_path):
                pid = _pid_from(path)
                if pid is None:
                    continue
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

        started = time.monotonic()
        try:
            ok = module.send_mail(cfg, "subj", "body", timeout=1.0)
            elapsed = time.monotonic() - started
            self.assertFalse(ok)
            self.assertLess(elapsed, 25.0, "process-group kill must return well before the sleeper finishes")
            descendant = _pid_from(descendant_pid_path)
            self.assertIsNotNone(descendant)
            assert descendant is not None
            # Not kill(pid, 0): a zombie still answers that, and init may not have reaped yet (same as the pull timeout test).
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if _gone_or_zombie(descendant):
                    return
                time.sleep(0.05)
            self.fail("the descendant outlived the process-group kill")
        finally:
            _kill_fixture_pids()

    def test_a_busy_state_lock_on_a_missing_git_directory_is_busy(self):
        # Contention must stay exit 0; falling through to GIT_FAILED would fail the unit while another run holds state.
        import fcntl

        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "lock"), "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code, out = self.gate(HOME_WARDENETTE_GIT_DIR=os.path.join(self.tmp, "nope.git"))
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_BUSY", out)
        self.assertNotIn("HOME_WARDENETTE_GIT_FAILED", out)

    def test_a_pending_mail_drop_failure_is_reported_with_a_missing_git_directory(self):
        # flush_mail raises after MAIL_SENT when pending-mail cannot be removed; that is STATE_UNWRITABLE exit 2
        # (do not overlay GIT_FAILED — the helper already reported the actionable failure).
        import errno
        import json
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            handle.write(json.dumps({"subject": "queued", "body": "retry me"}) + "\n")
        real_drop = module.drop_state

        def boom(cfg, *names):
            if "pending-mail" in names:
                raise OSError(errno.EACCES, "denied", os.path.join(cfg["state"], "pending-mail"))
            return real_drop(cfg, *names)

        code, out = self.run_in_process(
            module,
            mock.patch.object(module, "drop_state", side_effect=boom),
            extra_env={"HOME_WARDENETTE_GIT_DIR": os.path.join(self.tmp, "nope.git")},
        )
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_STATE_UNWRITABLE", out)
        self.assertNotIn("HOME_WARDENETTE_GIT_FAILED", out)
        self.assertIn("HOME_WARDENETTE_MAIL_SENT", out)

    def test_status_reports_without_changing_anything(self):
        self.gate()
        code, out = self.gate("--status")
        self.assertEqual(code, 0)
        self.assertIn("confirmed:   %s" % self.head(), out)

    def test_force_evaluates_a_confirmed_head_again(self):
        self.gate()
        code, out = self.gate("--check", "--force")
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_a_dns_change_also_runs_the_dhcp_validator_which_reads_zones_yml(self):
        # Start from a confirmed revision so the only change is dns/zones.yml. If changed_areas ignored INPUTS, DHCP
        # would not run and this content (no BAD) would confirm — the DHCP-REFUSE marker is only checked by the DHCP stub.
        self.gate()
        self.commit({"dns/zones.yml": "ok 2\nDHCP-REFUSE\n"})
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("dhcp: exit 1", out)
        self.assertNotIn("dns: exit 1", out)

    def test_a_dhcp_only_change_hashes_zones_yml_which_its_validator_reads(self):
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        self.write(os.path.join(self.mirror, "dns", "zones.yml"), "edited on the export\n")
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("dns/zones.yml", out)

    def test_a_planted_module_next_to_a_validator_is_not_imported(self):
        # Plant beside the validator inside the snapshot (not as a mirror orphan — #328 finding 5): -I must still ignore it.
        from unittest import mock

        module = self.load_module()
        real_snap = module.snapshot

        def snap_with_plant(cfg, head, areas, into, previous=""):
            bad, unsafe = real_snap(cfg, head, areas, into, previous=previous)
            self.write(os.path.join(into, "dns", "scripts", "shadow.py"), "raise SystemExit('planted')\n")
            return bad, unsafe

        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "snapshot", snap_with_plant),
            extra_env={
                "HOME_WARDENETTE_POSTCONF": self.fake_postfix,
                "HOME_WARDENETTE_POSTFIX_ETC": self.etc,
            },
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", err)

    def test_a_sibling_helper_loaded_by_absolute_path_works_under_isolated_mode(self):
        # #328 finding 18: the gate runs check-live-dns via sys.executable -I + _LAUNCHER. A sibling helper
        # loaded by absolute path (importlib), as real check-live-dns does for validate-zones, must succeed
        # on that path. Implicit same-dir imports stay refused (planted-module test).
        self.gate()
        live_with_sibling = (
            "import importlib.machinery\n"
            "import importlib.util\n"
            "import os\n"
            "import sys\n"
            "here = os.path.dirname(os.path.abspath(__file__))\n"
            "path = os.path.join(here, 'zones_helper.py')\n"
            "loader = importlib.machinery.SourceFileLoader('zones_helper', path)\n"
            "spec = importlib.util.spec_from_loader('zones_helper', loader)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "loader.exec_module(mod)\n"
            "sys.exit(0 if mod.VALUE == 42 else 1)\n"
        )
        self.commit(
            {
                "dns/zones.yml": "ok sibling\n",
                "dns/scripts/zones_helper.py": "VALUE = 42\n",
                "dns/scripts/check-live-dns": live_with_sibling,
            }
        )
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_a_symlink_in_the_mirror_must_point_where_the_tree_says(self):
        self.gate()
        self.commit({"dns/link": "x\n"})
        os.unlink(os.path.join(self.clone, "dns", "link"))
        os.symlink("zones.yml", os.path.join(self.clone, "dns", "link"))
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "link", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        os.unlink(os.path.join(self.mirror, "dns", "link"))
        os.symlink("elsewhere", os.path.join(self.mirror, "dns", "link"))
        code, out = self.gate("--check", "--force", HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("dns/link", out)

    def test_a_live_check_that_cannot_run_is_not_reported_as_dns_being_behind(self):
        self.gate()
        self.commit({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live})
        self.sync()
        self.write(os.path.join(self.live, "LIVE_BROKEN"), "")
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_PENDING head=%s exit=2" % self.head(), out)
        code, out = self.gate(HOME_WARDENETTE_LIVE_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_LIVE_CHECK_FAILED", out)
        self.assertNotIn("HOME_WARDENETTE_LIVE_DNS_BEHIND", out)

    def test_a_number_too_long_for_int_is_an_environment_error_not_a_traceback(self) -> None:
        for name in ("HOME_WARDENETTE_LIVE_GRACE", "HOME_WARDENETTE_STEP_TIMEOUT"):
            code, out = self.gate(**{name: "9" * 5000})  # ASCII digits, but past Python's int conversion limit
            self.assertEqual(code, 2, (name, out[:300]))
            self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
            self.assertNotIn("Traceback", out)

    def test_a_number_that_fits_int_but_not_a_timeout_is_an_environment_error(self) -> None:
        # subprocess raises OverflowError when it turns such a value into a deadline.
        for name in ("HOME_WARDENETTE_STEP_TIMEOUT", "HOME_WARDENETTE_LIVE_GRACE", "HOME_WARDENETTE_SETTLE"):
            code, out = self.gate(**{name: "9" * 400})
            self.assertEqual(code, 2, (name, out[:300]))
            self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
            self.assertNotIn("Traceback", out)

    def test_the_largest_accepted_timeout_still_runs_and_one_more_is_refused(self) -> None:
        code, out = self.gate(HOME_WARDENETTE_STEP_TIMEOUT="2000000", HOME_WARDENETTE_LIVE_GRACE="2000000")
        self.assertNotIn("Traceback", out)
        self.assertNotIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertEqual(code, 0, out)
        code, out = self.gate(HOME_WARDENETTE_STEP_TIMEOUT="2000001")
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)

    def test_only_the_checkers_own_mismatch_reads_as_dns_behind(self) -> None:
        # Python itself exits 1 when it fails before the checker runs (a broken launcher import, a startup error), and 1 is
        # the checker's "answers differ", which makes --apply reload DNS and purge its cache.
        module = self.load_module()
        from unittest import mock

        checker = os.path.join(self.tmp, "dns", "scripts", "check-live-dns")
        os.makedirs(os.path.dirname(checker), exist_ok=True)
        cfg = {"tree": self.tmp, "step_timeout": 20}
        with mock.patch.object(module, "script", lambda cfg, *parts: os.path.join(cfg["tree"], *parts)):
            # An exit status is one byte: unmapped, 353 would arrive as the reserved mismatch status and 256 as success.
            wraps = (("sys.exit(%d)" % (256 + module._MISMATCH), 2), ("sys.exit(256)", 2), ("sys.exit(-1)", 2))
            for body, expected in (("sys.exit(0)", 0), ("sys.exit(1)", 1), ("sys.exit(2)", 2), *wraps):
                self.write(checker, "import sys\n%s\n" % body)
                self.assertEqual(module.live_dns(cfg)[0], expected, body)
            with mock.patch.object(module, "_LAUNCHER", "raise ImportError('broken before the checker')"):
                status, out = module.live_dns(cfg)
        self.assertEqual(status, 2, out)
        self.assertIn("broken before the checker", out)

    def test_the_yaml_probe_does_not_write_bytecode_into_the_interpreter_environment(self) -> None:
        module = self.load_module()
        from unittest import mock

        seen: list = []
        with mock.patch.object(module, "run", lambda cmd, timeout, **_: (seen.append(cmd), (0, ""))[1]):
            module.check_validator_environment({"tree": "/x/tree"})
        self.assertIn(
            "-B", seen[0]
        )  # -I ignores PYTHONDONTWRITEBYTECODE; a root-owned .pyc in a user's pipx env is a trap
        # The same empty cache prefix the validators use: a damaged cached yaml must not fail what they would import.
        self.assertIn("pycache_prefix=" + os.path.join("/x/tree", ".pyc"), seen[0])

    def test_a_setting_that_looks_like_a_digit_but_is_not_a_number_is_an_environment_error(self) -> None:
        for value in ("\u00b2", "\u2460", "1\u00b2", "", "-1", "1.5", " 3"):
            code, out = self.gate(HOME_WARDENETTE_LIVE_GRACE=value)
            self.assertEqual(code, 2, (value, out))
            self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
            self.assertNotIn("Traceback", out)

    def test_a_non_numeric_setting_is_an_environment_error_not_a_crash(self):
        code, out = self.gate(HOME_WARDENETTE_LIVE_GRACE="soon")
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)

    def test_an_interpreter_that_cannot_import_yaml_is_reported_before_anything_runs(self) -> None:
        module = self.load_module()
        from unittest import mock

        with mock.patch.object(
            module, "run", lambda cmd, timeout, **_: (1, "ModuleNotFoundError: No module named 'yaml'")
        ):
            with self.assertRaises(module.Gate) as caught:
                module.check_validator_environment({"tree": "/x/tree"})
        self.assertEqual(caught.exception.code, "HOME_WARDENETTE_VALIDATOR_ENV")
        self.assertEqual(caught.exception.status, 2)
        self.assertIn("cannot import yaml", str(caught.exception))
        with mock.patch.object(module, "run", lambda cmd, timeout, **_: (0, "")):
            module.check_validator_environment({"tree": "/x/tree"})  # an interpreter that has it is silent

    def _broken_yaml_probe(self, module: Any) -> Any:
        from unittest import mock

        return mock.patch.object(
            module, "check_validator_environment", side_effect=module.Gate("HOME_WARDENETTE_VALIDATOR_ENV", "no yaml")
        )

    def test_a_missing_pyyaml_does_not_stop_a_held_or_unchanged_gate(self) -> None:
        module = self.load_module()
        self.gate()  # confirms the starting commit
        code, out = self.run_in_process(module, self._broken_yaml_probe(module))
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_UNCHANGED", out)  # nothing to validate: PyYAML is not needed
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        os.makedirs(self.state, exist_ok=True)
        self.write(os.path.join(self.state, "HOLD"), "")
        code, out = self.run_in_process(module, self._broken_yaml_probe(module))
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_HELD", out)

    def test_a_missing_pyyaml_is_reported_even_when_the_commit_touches_nothing_validated(self) -> None:
        # The live DNS check runs on every evaluation and imports PyYAML as well, so an evaluated run needs it either way.
        module = self.load_module()
        self.gate()
        self.commit({"README.md": "not in any area\n"})
        self.sync()
        code, out = self.run_in_process(module, self._broken_yaml_probe(module))
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_VALIDATOR_ENV", out)

    def test_a_missing_pyyaml_is_reported_when_a_validator_has_to_run(self) -> None:
        module = self.load_module()
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        before = self.mail_count()
        code, out = self.run_in_process(module, self._broken_yaml_probe(module))
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_VALIDATOR_ENV", out)
        self.assertEqual(self.mail_count(), before + 1, out)  # the operator is told, not only stderr
        with open(os.path.join(self.state, "last-error")) as handle:
            self.assertIn("HOME_WARDENETTE_VALIDATOR_ENV", handle.read())  # and --status shows it
        self.run_in_process(module, self._broken_yaml_probe(module))
        self.assertEqual(self.mail_count(), before + 1)  # once per commit

    def test_where_the_repository_lives_has_no_default(self):
        for name in ("HOME_WARDENETTE_GIT_DIR", "HOME_WARDENETTE_MIRROR"):
            code, out = self.gate(**{name: ""})
            self.assertEqual(code, 2, out)
            self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
            self.assertIn("%s is not set" % name, out)

    def test_the_postfix_directory_defaults_to_the_short_host_name(self):
        module = self.load_module()
        env = {k: v for k, v in os.environ.items() if not k.startswith("HOME_WARDENETTE_")}
        env.update({"HOME_WARDENETTE_GIT_DIR": "/x/git", "HOME_WARDENETTE_MIRROR": "/x/mirror"})
        from unittest import mock

        with mock.patch.dict(os.environ, env, clear=True):
            cfg = module.settings()
        self.assertEqual(cfg["postfix_dir"], "postfix/" + os.uname().nodename.split(".")[0])
        self.assertEqual(cfg["repo_url"], "")  # no link target unless one is configured
        self.assertEqual(cfg["chroot_exec"], "")  # pdns_control runs directly unless a wrapper is configured
        self.assertEqual((cfg["pdns_unit"], cfg["recursor_unit"]), ("pdns", "pdns-recursor"))

    def test_pdns_control_runs_directly_when_no_wrapper_is_configured(self):
        module = self.load_module()
        calls = []

        def run(cmd, timeout, **_):
            calls.append(cmd)
            return 0, ""

        from unittest import mock

        with (
            mock.patch.object(module, "run", run),
            mock.patch.object(module, "live_dns", lambda cfg: (0, "")),
            mock.patch.object(module, "mirror_matches", return_value=True),
        ):
            base = {
                "pdns_control": "/opt/pdns_control",
                "pdns_socket_dir": "",
                "step_timeout": 5,
                "settle": 0,
                "head": "a" * 40,
            }
            module.apply_dns({**base, "chroot_exec": ""})
            module.apply_dns({**base, "chroot_exec": "/opt/wrap", "pdns_socket_dir": "/run/x"})
        direct, wrapped = calls[:3], calls[3:6]
        self.assertTrue(all(c[0] == "/opt/pdns_control" for c in direct), direct)
        self.assertFalse(any(a.startswith("--socket-dir") for c in direct for a in c), direct)  # none unless configured
        self.assertEqual([c[-1] for c in direct], ["reload", "rediscover", "purge"])
        self.assertTrue(all(c[:2] == ["/opt/wrap", "/opt/pdns_control"] for c in wrapped), wrapped)
        self.assertTrue(all("--socket-dir=/run/x" in c for c in wrapped), wrapped)

    def test_a_postfix_directory_that_would_match_nothing_is_a_configuration_error(self):
        for value in ("/", "///", "/postfix/host", "postfix/../x", "postfix//host", "."):
            code, out = self.gate(HOME_WARDENETTE_POSTFIX_DIR=value)
            self.assertEqual(code, 2, (value, out))
            self.assertIn("HOME_WARDENETTE_POSTFIX_DIR must be a relative path", out)

    def test_a_host_with_no_postfix_directory_in_the_repository_is_told_so(self):
        host = os.uname().nodename.split(".")[0]
        code, out = self.gate(HOME_WARDENETTE_POSTFIX_DIR="")  # the default: postfix/<short host name>
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertIn("HEAD has no files under postfix/%s/etc/postfix/" % host, out)

    def test_a_directory_that_looks_like_a_pathspec_is_taken_literally(self):
        # A decoy that git would select if it read ":config/site" as pathspec magic (it fails validation), and the
        # real, literally named directory (it passes).
        self.commit(
            {
                "config/site/etc/postfix/main.cf": "BAD\n",
                "config/site/etc/postfix/master.cf": "ok\n",
                ":config/site/etc/postfix/main.cf": "ok 1\n",
                ":config/site/etc/postfix/master.cf": "ok\n",
            }
        )
        self.sync()
        code, out = self.gate(HOME_WARDENETTE_POSTFIX_DIR=":config/site")
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_white_space_around_the_postfix_directory_is_refused(self):
        for value in ("postfix/site ", " postfix/site", "postfix/site\n"):
            code, out = self.gate(HOME_WARDENETTE_POSTFIX_DIR=value)
            self.assertEqual(code, 2, (value, out))
            self.assertIn("must not have white space around it", out)

    def test_a_confirmation_with_no_recorded_directory_is_not_trusted(self):
        code, out = self.gate()
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        os.unlink(os.path.join(self.state, "postfix-dir"))  # a state directory from before the directory was recorded
        code, out = self.gate()
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED was=unrecorded now=postfix/gatehost", out)
        self.assertNotIn("HOME_WARDENETTE_UNCHANGED", out)

    def test_relative_locations_are_made_absolute_before_git_runs_from_elsewhere(self):
        module = self.load_module()
        from unittest import mock

        env = {
            "HOME_WARDENETTE_GIT_DIR": ".git",
            "HOME_WARDENETTE_MIRROR": "mirror",
            "HOME_WARDENETTE_PULL_CHECKOUT": ".",
            # Direct settings()/pull_settings() calls skip GateCase helpers; clear a developer override.
            "HOME_WARDENETTE_REPO_LOCK": "",
        }
        with mock.patch.dict(os.environ, env):
            cfg = module.settings()
            pull = module.pull_settings()
        self.assertEqual(cfg["git_dir"], os.path.abspath(".git"))
        self.assertEqual(cfg["mirror"], os.path.abspath("mirror"))
        self.assertEqual((pull["checkout"], pull["git_dir"]), (os.path.abspath("."), os.path.abspath(".git")))

    def test_a_changed_postfix_directory_voids_what_was_confirmed_for_the_old_one(self):
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        code, out = self.gate()
        self.assertIn("HOME_WARDENETTE_UNCHANGED", out)
        code, out = self.gate(HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere")
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED was=postfix/gatehost now=postfix/elsewhere", out)
        self.assertNotIn("HOME_WARDENETTE_UNCHANGED", out)
        self.assertIn("HEAD has no files under postfix/elsewhere/etc/postfix/", out)

    def test_the_postfix_area_follows_the_configured_directory(self):
        module = self.load_module()
        cfg = {"postfix_dir": "postfix/other/"}
        self.assertEqual(module.area_prefixes(cfg)["postfix"], ("postfix/other/",))

    def test_status_does_not_create_the_state_directory(self):
        code, _ = self.gate("--status")
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(self.state))

    def test_a_validator_deleted_from_head_but_left_in_the_mirror_is_not_executed(self):
        # Snapshot-only: with no evaluation base the orphan check does not apply, so a leftover mirror validator must
        # still not run. First evaluation has no confirmed/base; plant a BOOM script on the mirror after HEAD drops it.
        boom = os.path.join(self.tmp, "validator-boom")
        sh("git", "rm", "-q", "dhcp/scripts/validate-dhcp", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "drop", cwd=self.clone)
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        self.write(
            os.path.join(self.mirror, "dhcp", "scripts", "validate-dhcp"),
            "open(%r, 'w').write('ran')\n" % boom,
        )
        self.assertTrue(os.path.exists(os.path.join(self.mirror, "dhcp", "scripts", "validate-dhcp")))
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("dhcp: exit", out)
        self.assertNotIn("HOME_WARDENETTE_MIRROR_STALE", out)
        self.assertFalse(os.path.exists(boom), "leftover mirror validator must not run from outside the snapshot")

    def test_a_file_deleted_in_head_but_left_on_the_mirror_blocks_confirmation(self) -> None:
        # #328 finding 5: rsync without --delete leaves a removed zone file; the gate must not confirm.
        self.gate()
        self.commit({"dns/extra-zone.yml": "keep-me\n"})
        self.sync()
        self.gate()
        sh("git", "rm", "-q", "dns/extra-zone.yml", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "drop-extra", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()  # copies tracked files only; does not prune the deleted path from the mirror
        self.assertTrue(os.path.exists(os.path.join(self.mirror, "dns", "extra-zone.yml")))
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_STALE", out)
        self.assertIn("extra-zone.yml", out)

    def test_a_blob_replaced_by_a_tree_on_head_is_not_a_mirror_orphan(self) -> None:
        # #328 finding 5: base had blob dns/foo; HEAD has dns/foo/zone.yml. The mirror path is now a directory — not leftover.
        self.gate()
        self.commit({"dns/foo": "was-a-file\n"})
        self.sync()
        self.gate()
        os.unlink(os.path.join(self.clone, "dns", "foo"))
        self.write(os.path.join(self.clone, "dns", "foo", "zone.yml"), "now-a-tree\n")
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "file-to-tree", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        os.unlink(os.path.join(self.mirror, "dns", "foo"))  # make room for the directory HEAD now has
        self.sync()
        self.assertTrue(os.path.isdir(os.path.join(self.mirror, "dns", "foo")))
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 0, out)
        self.assertNotIn("HOME_WARDENETTE_MIRROR_STALE", out)

    def test_an_unreadable_evaluation_base_skips_the_orphan_check(self) -> None:
        # When the last confirmed commit is gone from the clone, orphan check must not raise and stick the gate.
        self.gate()
        self.commit({"dns/extra-zone.yml": "keep-me\n"})
        self.sync()
        self.gate()
        sh("git", "rm", "-q", "dns/extra-zone.yml", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "drop-extra", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()
        self.assertTrue(os.path.exists(os.path.join(self.mirror, "dns", "extra-zone.yml")))
        with open(os.path.join(self.state, "confirmed"), "w") as handle:
            handle.write("0" * 40)
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        self.assertNotIn("HOME_WARDENETTE_MIRROR_STALE", out)
        self.assertNotIn("HOME_WARDENETTE_GIT_FAILED", out)

    def test_a_tree_replaced_by_a_tracked_symlink_is_not_a_mirror_orphan(self) -> None:
        # HEAD replaces dns/alias/ with a symlink to dns/real/; lexists(alias/zone.yml) follows the link — not leftover.
        self.gate()
        self.commit({"dns/alias/zone.yml": "via-alias\n", "dns/real/zone.yml": "via-real\n"})
        self.sync()
        self.gate()
        shutil.rmtree(os.path.join(self.clone, "dns", "alias"))
        os.symlink("real", os.path.join(self.clone, "dns", "alias"))
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "alias-symlink", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        shutil.rmtree(os.path.join(self.mirror, "dns", "alias"))
        self.sync()
        self.assertTrue(os.path.islink(os.path.join(self.mirror, "dns", "alias")))
        self.assertTrue(os.path.lexists(os.path.join(self.mirror, "dns", "alias", "zone.yml")))
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 0, out)
        self.assertNotIn("HOME_WARDENETTE_MIRROR_STALE", out)

    def test_a_missing_postconf_is_a_validation_failure_not_state_unwritable(self) -> None:
        # OSError from launching postconf must stay on the validation alert path (not main's STATE_UNWRITABLE).
        self.gate()
        self.commit({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        self.sync()
        code, out = self.gate(HOME_WARDENETTE_POSTCONF="/nonexistent/postconf-for-test")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertIn("cannot run postconf", out)
        self.assertNotIn("HOME_WARDENETTE_STATE_UNWRITABLE", out)

    def test_an_untracked_file_in_the_mirror_is_never_staged_for_postfix(self):
        # Untracked leftovers are not finding 5 (only base→HEAD deletions); staging still ignores junk.cf.
        self.gate()
        self.commit({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        self.sync()
        self.write(os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "junk.cf"), "x\n")
        code, out = self.gate()
        self.assertEqual(code, 0, out)

    def test_a_mirror_directory_that_is_a_symlink_is_refused(self):
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        elsewhere = os.path.join(self.tmp, "elsewhere")
        shutil.copytree(os.path.join(self.mirror, "dhcp"), elsewhere)
        shutil.rmtree(os.path.join(self.mirror, "dhcp"))
        os.symlink(elsewhere, os.path.join(self.mirror, "dhcp"))
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_STALE", out)

    def test_a_commit_that_alternates_between_two_problems_mails_each_once(self):
        self.gate()
        self.commit({"dns/zones.yml": "BAD\n"})
        self.sync(skip=("dns/zones.yml",))
        self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")  # stale
        self.sync()
        self.gate()  # validation failed
        os.unlink(os.path.join(self.mirror, "dns", "zones.yml"))
        self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")  # stale again
        self.assertEqual(self.mail_count(), 2)

    def test_reverting_a_failed_change_clears_the_waiting_and_problem_state(self):
        self.gate()
        self.commit({"dns/zones.yml": "BAD\n"})
        self.sync()
        self.gate()
        self.commit({"dns/zones.yml": "ok 1\n"})  # back to the confirmed tree
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_NOTHING_RELEVANT", out)
        _, status = self.gate("--status")
        self.assertNotIn("last problem", status)
        self.assertNotIn("waiting since", status)

    def test_a_tracked_postfix_subdirectory_is_staged_not_fatal(self):
        self.gate()
        self.commit({"postfix/gatehost/etc/postfix/tables/passwd": "x\n"})
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)

    def test_postfix_files_replace_what_is_in_the_live_directory_whatever_its_kind(self):
        os.makedirs(os.path.join(self.etc, "sasl"))
        self.write(os.path.join(self.etc, "was-a-file", "inside"), "a directory in the live directory\n")
        self.gate()
        self.commit(
            {
                "postfix/gatehost/etc/postfix/sasl": "now a file\n",
                "postfix/gatehost/etc/postfix/was-a-file": "now a file\n",
            }
        )
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)

    def test_a_head_that_deletes_main_cf_is_not_checked_against_the_old_live_one(self):
        self.write(os.path.join(self.etc, "main.cf"), "ok live\n")  # the live directory still holds a main.cf
        self.gate()
        self.commit({"postfix/gatehost/etc/postfix/master.cf": "ok\n"})
        sh("git", "rm", "-q", "postfix/gatehost/etc/postfix/main.cf", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "drop main.cf", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()
        # Prune the deleted path so finding 5 does not mask the validate_postfix message under test.
        os.unlink(os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "main.cf"))
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("main.cf", out)
        self.assertNotIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_a_head_without_postfix_files_says_so_instead_of_blaming_the_live_directory(self):
        self.gate()
        sh("git", "rm", "-q", "-r", "postfix", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "drop postfix", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()
        # Prune mirror leftovers so finding 5 does not mask the empty-tree validate_postfix message.
        shutil.rmtree(os.path.join(self.mirror, "postfix"), ignore_errors=True)
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("HEAD has no files under postfix/gatehost/etc/postfix/", out)

    def test_a_revert_is_not_confirmed_while_the_mirror_still_holds_the_reverted_change(self):
        self.gate()
        self.commit({"dns/zones.yml": "BAD\n"})
        self.sync()
        code, _ = self.gate()
        self.assertEqual(code, 1)
        self.commit({"dns/zones.yml": "ok 1\n"})  # the tree is the confirmed one again; the mirror still has BAD
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        self.assertNotIn("CONFIRMED", out)
        self.sync()
        code, out = self.gate()
        self.assertIn("HOME_WARDENETTE_NOTHING_RELEVANT", out)

    def test_a_tracked_symlink_that_leads_out_of_the_verified_files_is_refused(self):
        self.gate()
        self.commit({"dns/placeholder": "x\n"})
        os.unlink(os.path.join(self.clone, "dns", "placeholder"))
        os.symlink(os.path.join(self.tmp, "outside"), os.path.join(self.clone, "dns", "scripts", "validate-zones.link"))
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "link", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("lead out of the verified files", out)

    def test_a_forced_run_that_could_not_finish_is_picked_up_again_by_the_next_run(self):
        self.gate()
        self.write(os.path.join(self.mirror, "dhcp", "dhcpd.conf"), "edited on the export\n")
        code, out = self.gate("--check", "--force")
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_STALE", out)

    def test_a_tracked_symlink_in_the_postfix_files_is_refused_not_staged(self):
        self.gate()
        self.commit({"postfix/gatehost/etc/postfix/x": "x\n"})
        os.unlink(os.path.join(self.clone, "postfix/gatehost/etc/postfix/x"))
        os.symlink("../../../../dns/zones.yml", os.path.join(self.clone, "postfix/gatehost/etc/postfix/x"))
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "link", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("tracked symlink (x)", out)

    def test_a_forced_run_that_ends_in_a_problem_is_not_cleared_by_the_next_run(self):
        self.commit({"dns/zones.yml": "ok 1\nMARK=%s\n" % self.live})
        self.sync()
        self.gate()
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        _, out = self.gate("--check", "--force")
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_PENDING", out)
        code, out = self.gate(HOME_WARDENETTE_LIVE_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_BEHIND", out)

    def test_a_fifo_at_a_tracked_path_is_a_mismatch_not_a_hang(self):
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        os.unlink(os.path.join(self.mirror, "dhcp", "dhcpd.conf"))
        os.mkfifo(os.path.join(self.mirror, "dhcp", "dhcpd.conf"))
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_STALE", out)

    def test_a_revert_is_not_confirmed_while_live_dns_still_serves_the_reverted_change(self):
        self.commit({"dns/zones.yml": "ok 1\nMARK=%s\n" % self.live})
        self.sync()
        self.gate()
        self.commit({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live})
        self.sync()
        self.write(
            os.path.join(self.live, "LIVE_BEHIND"), ""
        )  # the server never took 2, then someone loaded it by hand: still wrong for HEAD
        self.gate()
        self.commit({"dns/zones.yml": "ok 1\nMARK=%s\n" % self.live})  # back to the confirmed tree
        self.sync()
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_PENDING", out)
        self.assertNotIn("CONFIRMED", out)

    def test_an_unwritable_temp_directory_is_our_failure_not_the_mirrors(self):
        from unittest import mock

        module = self.load_module()
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        code, err = self.run_in_process(
            module, mock.patch.object(module.tempfile, "mkdtemp", side_effect=OSError("disk full"))
        )
        self.assertEqual(code, 2)
        self.assertIn("HOME_WARDENETTE_SNAPSHOT_FAILED", err)

    def test_a_failure_writing_the_snapshot_is_not_reported_as_the_mirror_differing(self):
        from unittest import mock

        module = self.load_module()
        self.gate()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        code, err = self.run_in_process(
            module, mock.patch.object(module.os, "chmod", side_effect=OSError("read-only file system"))
        )
        self.assertEqual(code, 2)
        self.assertIn("HOME_WARDENETTE_SNAPSHOT_FAILED", err)
        self.assertNotIn("MIRROR", err)
        self.assertEqual(self.mail_count(), 0)

    def test_a_symlink_entry_under_a_symlinked_mirror_directory_is_refused(self):
        self.gate()
        self.commit({"dns/sub/x": "x\n"})
        os.unlink(os.path.join(self.clone, "dns", "sub", "x"))
        os.symlink("../zones.yml", os.path.join(self.clone, "dns", "sub", "x"))
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "link", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        self.sync()
        elsewhere = os.path.join(self.tmp, "elsewhere")
        shutil.copytree(os.path.join(self.mirror, "dns", "sub"), elsewhere, symlinks=True)
        shutil.rmtree(os.path.join(self.mirror, "dns", "sub"))
        os.symlink(elsewhere, os.path.join(self.mirror, "dns", "sub"))
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="0")
        self.assertEqual(code, 1, out)
        self.assertIn("dns/sub/x", out)

    def test_a_second_run_while_the_lock_is_held_does_nothing(self):
        import fcntl

        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "lock"), "w") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            code, out = self.gate()
        self.assertEqual(code, 0)
        self.assertIn("HOME_WARDENETTE_BUSY", out)

    def test_a_held_repo_lock_makes_the_gate_busy(self):
        # #328 finding 15/17: gate and pull share HOME_WARDENETTE_REPO_LOCK so a pull cannot move
        # the checkout under a running gate (and the gate's git reads are covered by that lock).
        import fcntl

        repo_lock = os.path.join(self.tmp, "shared-repo-lock")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            code, out = self.gate(HOME_WARDENETTE_REPO_LOCK=repo_lock)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_BUSY", out)
        self.assertIn(repo_lock, out)

    def test_repo_lock_must_not_end_in_lock_suffix(self):
        # pull_stale_locks would otherwise unlink a custom $GIT_DIR/*.lock while the flock is held.
        bad = os.path.join(self.clone, ".git", "repo.lock")
        code, out = self.gate(HOME_WARDENETTE_REPO_LOCK=bad)
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn(".lock", out)

    def test_repo_lock_override_must_be_absolute(self):
        # Relative overrides resolve per cwd; pull and gate would take different files.
        code, out = self.gate(HOME_WARDENETTE_REPO_LOCK="relative-repo-lock")
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("absolute", out)

    def test_repo_lock_must_not_live_under_state(self):
        # apply-enabled is replaced before the repo lock; a flock on that path would not exclude a concurrent pull.
        bad = os.path.join(self.state, "apply-enabled")
        code, out = self.gate(HOME_WARDENETTE_REPO_LOCK=bad)
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state directory", out)

    def test_repo_lock_must_not_live_under_the_git_directory(self):
        # A fast-forward can replace refs/objects under a held flock; keep the reserved default by leaving REPO_LOCK unset.
        bad = os.path.join(self.clone, ".git", "refs", "heads", "main")
        code, out = self.gate(HOME_WARDENETTE_REPO_LOCK=bad)
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("git directory", out)

    def test_repo_lock_must_not_live_under_pull_state(self):
        # Cross-mode: the gate refuses a path under HOME_WARDENETTE_PULL_STATE when that env is visible to it.
        pull_state = os.path.join(self.tmp, "pull-state")
        os.makedirs(pull_state, exist_ok=True)
        bad = os.path.join(pull_state, "last-error")
        code, out = self.gate(HOME_WARDENETTE_PULL_STATE=pull_state, HOME_WARDENETTE_REPO_LOCK=bad)
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state directory", out)

    def test_repo_lock_must_not_alias_the_state_lock(self):
        # A second LOCK_EX on the same inode is always BUSY, so every run would no-op successfully.
        alias = os.path.join(self.state, "lock")
        code, out = self.gate(HOME_WARDENETTE_REPO_LOCK=alias)
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state lock", out)

    def test_repo_lock_must_not_alias_a_symlinked_state_lock(self):
        # abspath alone misses STATE as a symlink to another directory; realpath must catch it.
        real_state = os.path.join(self.tmp, "real-state")
        os.makedirs(real_state, exist_ok=True)
        link_state = os.path.join(self.tmp, "link-state")
        os.symlink(real_state, link_state)
        alias = os.path.join(real_state, "lock")
        code, out = self.gate(HOME_WARDENETTE_STATE=link_state, HOME_WARDENETTE_REPO_LOCK=alias)
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state lock", out)

    def test_repo_lock_must_not_alias_a_hardlinked_state_lock(self):
        os.makedirs(self.state, exist_ok=True)
        state_lock = os.path.join(self.state, "lock")
        with open(state_lock, "w") as handle:
            handle.write("")
        hard = os.path.join(self.tmp, "hard-repo-lock")
        os.link(state_lock, hard)
        code, out = self.gate(HOME_WARDENETTE_REPO_LOCK=hard)
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state lock", out)

    def test_status_does_not_take_the_repo_lock(self):
        import fcntl

        repo_lock = os.path.join(self.tmp, "shared-repo-lock-status")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            code, out = self.gate("--status", HOME_WARDENETTE_REPO_LOCK=repo_lock)
        self.assertEqual(code, 0, out)
        self.assertNotIn("HOME_WARDENETTE_BUSY", out)
        self.assertIn("head:", out)

    def test_status_tolerates_an_invalid_repo_lock_setting(self):
        # Operators must still read last state while fixing HOME_WARDENETTE_REPO_LOCK.
        code, out = self.gate("--status", HOME_WARDENETTE_REPO_LOCK="/tmp/repo.lock")
        self.assertEqual(code, 0, out)
        self.assertIn("head:", out)
        self.assertNotIn("HOME_WARDENETTE_BAD_SETTING", out)

    def test_repo_lock_defaults_under_the_git_dir_without_a_lock_suffix(self):
        # Under git_dir so a work-tree `git status` stays clean. Must not end in .lock (pull_stale_locks). open_lock_file
        # must not mkdir a missing git_dir (that would hide PULL_NO_GIT_DIR).
        from unittest import mock

        module = self.load_module()
        git_dir = os.path.join(self.clone, ".git")
        env = {
            "HOME_WARDENETTE_GIT_DIR": git_dir,
            "HOME_WARDENETTE_MIRROR": self.mirror,
            "HOME_WARDENETTE_POSTFIX_DIR": "postfix/gatehost",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("HOME_WARDENETTE_REPO_LOCK", None)
            cfg = module.settings()
        self.assertEqual(cfg["repo_lock"], os.path.join(git_dir, "home-wardenette-repo"))
        self.assertFalse(cfg["repo_lock"].endswith(".lock"))
        missing = os.path.join(self.tmp, "no-such.git", "home-wardenette-repo")
        with self.assertRaises(OSError):
            module.open_lock_file(missing)
        self.assertFalse(os.path.isdir(os.path.join(self.tmp, "no-such.git")))

    def test_default_repo_lock_is_allowed_when_git_dir_is_under_state(self):
        # The under-state ban applies to HOME_WARDENETTE_REPO_LOCK overrides only — not the default under git_dir.
        from unittest import mock

        module = self.load_module()
        git_dir = os.path.join(self.state, "nested.git")
        os.makedirs(git_dir, exist_ok=True)
        env = {
            "HOME_WARDENETTE_GIT_DIR": git_dir,
            "HOME_WARDENETTE_MIRROR": self.mirror,
            "HOME_WARDENETTE_POSTFIX_DIR": "postfix/gatehost",
            "HOME_WARDENETTE_STATE": self.state,
        }
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("HOME_WARDENETTE_REPO_LOCK", None)
            cfg = module.settings()
        self.assertEqual(cfg["repo_lock"], os.path.join(git_dir, "home-wardenette-repo"))

    def test_open_lock_file_creates_world_writable_and_refuses_a_symlink(self):
        # Create mode 0666 so root and the puller can both open; reopen preserves an existing mode; no symlink follow.
        import errno

        module = self.load_module()
        path = os.path.join(self.tmp, "repo-lock-new")
        with module.open_lock_file(path) as handle:
            mode = os.fstat(handle.fileno()).st_mode & 0o777
        self.assertEqual(mode, 0o666)
        # An existing file keeps its permissions (an override may name a private file that was never a lock).
        os.chmod(path, 0o600)
        with module.open_lock_file(path) as handle:
            mode = os.fstat(handle.fileno()).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        target = os.path.join(self.tmp, "repo-lock-target")
        with open(target, "w") as handle:
            handle.write("x")
        os.chmod(target, 0o600)
        link = os.path.join(self.tmp, "repo-lock-link")
        os.symlink(target, link)
        with self.assertRaises(OSError) as raised:
            module.open_lock_file(link)
        self.assertIn(raised.exception.errno, (errno.ELOOP, errno.EPERM))
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)

    def test_open_lock_file_does_not_widen_mode_through_a_hard_link(self):
        # Reopen must not fchmod an existing file (hard link or otherwise).
        module = self.load_module()
        target = os.path.join(self.tmp, "repo-lock-hard-target")
        with open(target, "w") as handle:
            handle.write("x")
        os.chmod(target, 0o600)
        link = os.path.join(self.tmp, "repo-lock-hard-link")
        os.link(target, link)
        with module.open_lock_file(link) as handle:
            mode = os.fstat(handle.fileno()).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)

    def test_concurrent_write_state_does_not_share_a_tmp_name(self):
        import threading

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        cfg = {"state": self.state}
        errors = []

        def writer(n):
            try:
                for i in range(40):
                    module.write_state(cfg, "apply-enabled", "1-%d-%d" % (n, i))
            except Exception as exc:  # collect any race failure for the assertion below
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [], errors)
        with open(os.path.join(self.state, "apply-enabled")) as handle:
            self.assertTrue(handle.read().strip().startswith("1-"))
        leftovers = [name for name in os.listdir(self.state) if name.endswith(".tmp")]
        self.assertEqual(leftovers, [], leftovers)

    def test_write_state_keeps_status_readable_mode(self):
        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        module.write_state({"state": self.state}, "confirmed", "abc")
        mode = os.stat(os.path.join(self.state, "confirmed")).st_mode & 0o777
        self.assertEqual(mode, 0o644)

    def test_write_state_keeps_pending_mail_private(self):
        # Queued apply/alert mail can hold a configuration diff; keep it 0600 while status-facing state stays 0644.
        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        module.write_state({"state": self.state}, "pending-mail", '{"subject":"x","body":"y"}')
        mode = os.stat(os.path.join(self.state, "pending-mail")).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_grace_waited_resets_on_non_ascii_digit_timestamp(self):
        # isdigit() accepts ² but int() raises; treat that as a fresh clock instead of crashing the gate.
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        head = "abc123"
        fixed_now = 1_700_000_000
        self.write(os.path.join(self.state, "grace-mirror"), "%s ²\n" % head)
        with mock.patch.object(module.time, "time", return_value=fixed_now):
            waited = module.grace_waited({"state": self.state}, head, "grace-mirror")
        self.assertEqual(waited, 0)
        with open(os.path.join(self.state, "grace-mirror")) as handle:
            seen_head, seen_ts = handle.read().split()
        self.assertEqual(seen_head, head)
        self.assertEqual(seen_ts, str(fixed_now))

    def test_write_state_fchmod_failure_unlinks_tmp(self):
        # fchmod runs after fdopen owns the descriptor so a mode failure still closes it; only the unlink remains.
        import errno
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)

        def boom(_fd, _mode):
            raise OSError(errno.EPERM, "Operation not permitted")

        with mock.patch.object(os, "fchmod", boom):
            with self.assertRaises(OSError):
                module.write_state({"state": self.state}, "confirmed", "abc")
        leftovers = [name for name in os.listdir(self.state) if name.endswith(".tmp")]
        self.assertEqual(leftovers, [], leftovers)
        self.assertFalse(os.path.exists(os.path.join(self.state, "confirmed")))

    def test_a_lock_error_other_than_contention_is_a_failure(self):
        import errno
        import fcntl
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        real_flock = fcntl.flock
        calls = {"n": 0}

        def enolck(fd, op):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_flock(fd, op)
            raise OSError(errno.ENOLCK, "No locks available")

        code, err = self.run_in_process(module, mock.patch("fcntl.flock", enolck))
        self.assertEqual(code, 2, err)
        self.assertIn("HOME_WARDENETTE_LOCK_FAILED", err)
        self.assertNotIn("HOME_WARDENETTE_BUSY", err)

    def test_a_lock_permission_error_is_a_failure_not_busy(self):
        import errno
        import fcntl
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        real_flock = fcntl.flock
        calls = {"n": 0}

        def eacces(fd, op):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_flock(fd, op)
            raise OSError(errno.EACCES, "Permission denied")

        code, err = self.run_in_process(module, mock.patch("fcntl.flock", eacces))
        self.assertEqual(code, 2, err)
        self.assertIn("HOME_WARDENETTE_LOCK_FAILED", err)
        self.assertNotIn("HOME_WARDENETTE_BUSY", err)

    def test_a_repo_lock_error_other_than_contention_is_a_failure(self):
        import errno
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)

        def enolck(_fd, _op):
            raise OSError(errno.ENOLCK, "No locks available")

        code, err = self.run_in_process(module, mock.patch("fcntl.flock", enolck))
        self.assertEqual(code, 2, err)
        self.assertIn("HOME_WARDENETTE_REPO_LOCK_FAILED", err)
        self.assertNotIn("HOME_WARDENETTE_BUSY", err)

    def test_a_repo_lock_error_still_retries_pending_mail(self):
        # Before the shared repo lock, the gate flushed mail under the state lock; keep that on repo-lock failures.
        import errno
        import fcntl
        import json
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            handle.write(json.dumps({"subject": "queued", "body": "retry me"}) + "\n")
        real_flock = fcntl.flock
        calls = {"n": 0}

        def enolck_once(fd, op):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError(errno.ENOLCK, "No locks available")
            return real_flock(fd, op)

        code, err = self.run_in_process(module, mock.patch("fcntl.flock", enolck_once))
        self.assertEqual(code, 2, err)
        self.assertIn("HOME_WARDENETTE_REPO_LOCK_FAILED", err)
        self.assertIn("HOME_WARDENETTE_MAIL_SENT", err)
        self.assertEqual(self.mail_count(), 1)
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-mail")))

    def test_a_busy_repo_lock_still_retries_pending_mail(self) -> None:
        # Contention on the shared repo lock must still flush under the free state lock (no Git).
        import fcntl
        import json

        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            handle.write(json.dumps({"subject": "queued", "body": "retry me"}) + "\n")
        repo_lock = os.path.join(self.tmp, "shared-repo-lock-busy-mail")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code, out = self.gate(HOME_WARDENETTE_REPO_LOCK=repo_lock)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_BUSY", out)
        self.assertIn("HOME_WARDENETTE_MAIL_SENT", out)
        self.assertEqual(self.mail_count(), 1)
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-mail")))

    def test_a_busy_repo_lock_with_mail_state_write_failure_is_a_failure(self) -> None:
        # Repo-lock BUSY + flush_mail OSError must exit 2 (STATE_UNWRITABLE), not a successful busy skip.
        import errno
        import fcntl
        import json
        from typing import Any
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "pending-mail"), "w") as handle:
            handle.write(json.dumps({"subject": "queued", "body": "retry me"}) + "\n")
        real_drop = module.drop_state

        def boom(cfg: dict[str, Any], *names: str) -> None:
            if "pending-mail" in names:
                raise OSError(errno.EACCES, "denied", os.path.join(cfg["state"], "pending-mail"))
            return real_drop(cfg, *names)

        repo_lock = os.path.join(self.tmp, "shared-repo-lock-busy-mail-write")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code, err = self.run_in_process(
                module,
                mock.patch.object(module, "drop_state", side_effect=boom),
                extra_env={"HOME_WARDENETTE_REPO_LOCK": repo_lock},
            )
        self.assertEqual(code, 2, err)
        self.assertIn("HOME_WARDENETTE_STATE_UNWRITABLE", err)
        self.assertIn("HOME_WARDENETTE_MAIL_SENT", err)
        self.assertNotIn("HOME_WARDENETTE_BUSY", err)

    def test_a_busy_repo_lock_with_state_lock_enolck_is_a_failure(self) -> None:
        # Repo-lock BUSY must not exit 0 when the mail retry's state flock fails (ENOLCK) — that is LOCK_FAILED.
        import errno
        import fcntl
        from typing import Any
        from unittest import mock

        module = self.load_module()
        os.makedirs(self.state, exist_ok=True)
        repo_lock = os.path.join(self.tmp, "shared-repo-lock-busy-enolck")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            repo_id = os.fstat(holder.fileno())
            real_flock = fcntl.flock

            def flock(fd: Any, op: int) -> None:
                fileno = fd if isinstance(fd, int) else fd.fileno()
                st = os.fstat(fileno)
                if (st.st_dev, st.st_ino) == (repo_id.st_dev, repo_id.st_ino):
                    return real_flock(fd, op)
                raise OSError(errno.ENOLCK, "No locks available")

            code, err = self.run_in_process(
                module,
                mock.patch("fcntl.flock", flock),
                extra_env={"HOME_WARDENETTE_REPO_LOCK": repo_lock},
            )
        self.assertEqual(code, 2, err)
        self.assertIn("HOME_WARDENETTE_LOCK_FAILED", err)
        self.assertNotIn("HOME_WARDENETTE_BUSY", err)

    def test_a_missing_git_directory_reports_an_unopenable_state_lock(self) -> None:
        # A directory at state/lock is the actionable failure; do not overlay GIT_FAILED on top of it.
        os.makedirs(os.path.join(self.state, "lock"))
        code, out = self.gate(HOME_WARDENETTE_GIT_DIR=os.path.join(self.tmp, "nope.git"))
        self.assertEqual(code, 2, out)
        self.assertIn("HOME_WARDENETTE_STATE_UNWRITABLE", out)
        self.assertNotIn("HOME_WARDENETTE_GIT_FAILED", out)

    def test_changed_areas_tolerates_a_non_utf8_path_outside_the_areas(self):
        # A path that is not valid UTF-8 must be ignored when it is outside dns/dhcp/postfix: decoding the whole list as
        # UTF-8 would raise before those paths are filtered.
        from unittest import mock

        module = self.load_module()
        cfg = {
            "git_dir": os.path.join(self.clone, ".git"),
            "postfix_dir": "postfix/gatehost",
            "pdns_unit": "pdns",
            "recursor_unit": "pdns-recursor",
        }
        payload = b"README.md\0docs/caf\xe9.txt\0"  # latin-1 é: not valid UTF-8
        with mock.patch.object(module, "git_raw", return_value=payload):
            areas = module.changed_areas(cfg, "a" * 40, "b" * 40)
        self.assertEqual(areas, [])  # neither path is under a service area

    def test_mirror_stale_detail_escapes_a_non_utf8_path(self):
        # problem() writes last-error as text; a surrogate path must not raise UnicodeEncodeError there.
        import time
        from unittest import mock

        module = self.load_module()
        self.gate()
        self.commit({"dns/zones.yml": "ok 2\n"})
        self.sync()
        bad = "dns/caf\udce9.txt"  # decoded latin-1 é as a surrogate
        os.makedirs(self.state, exist_ok=True)
        self.write(os.path.join(self.state, "first-seen"), "%s %d" % (self.head_full(), int(time.time()) - 10_000))
        with mock.patch.object(module, "snapshot", return_value=([bad], [])):
            code, err = self.run_in_process(
                module,
                mock.patch.object(module, "grace_waited", return_value=10_000),
                ("--check",),
                {"HOME_WARDENETTE_MIRROR_GRACE": "0"},
            )
        self.assertEqual(code, 1, err)
        self.assertIn("HOME_WARDENETTE_MIRROR_STALE", err)
        self.assertIn(r"\xe9", err)

    def test_unsafe_symlink_detail_escapes_a_non_utf8_path(self):
        from unittest import mock

        module = self.load_module()
        self.gate()
        self.commit({"dns/zones.yml": "ok 2\n"})
        self.sync()
        bad = "dns/caf\udce9.txt"
        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "snapshot", return_value=([], [bad])),
            ("--check",),
            {},
        )
        self.assertEqual(code, 1, err)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", err)
        self.assertIn(r"\xe9", err)

    def test_validator_failure_detail_escapes_a_non_utf8_path(self):
        # A Postfix validator can echo a raw filesystem name that is not valid UTF-8; problem() must still write last-error.
        from unittest import mock

        module = self.load_module()
        self.gate()
        self.commit({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        self.sync()
        detail = "tracked-link caf\udce9 is not a link"
        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "validate_postfix", return_value=(1, detail)),
            ("--check",),
            {},
        )
        self.assertEqual(code, 1, err)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", err)
        self.assertIn(r"\xe9", err)
        with open(os.path.join(self.state, "last-error")) as handle:
            self.assertIn(r"\xe9", handle.read())

    def test_mirror_grace_does_not_inherit_a_prior_validation_wait(self):
        # first-seen used to start at the first failed evaluation of HEAD. A validation failure that lasted past the
        # mirror grace would make the first mirror mismatch look already stale.
        import time

        self.gate()
        self.commit({"dns/zones.yml": "BAD\n"})
        self.sync()
        self.gate()  # validation failed: leaves first-seen for this HEAD
        self.write(os.path.join(self.state, "first-seen"), "%s %d" % (self.head_full(), int(time.time()) - 10_000))
        os.unlink(os.path.join(self.mirror, "dns", "zones.yml"))  # mirror now differs; grace-mirror must start fresh
        code, out = self.gate(HOME_WARDENETTE_MIRROR_GRACE="3600")
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        self.assertNotIn("HOME_WARDENETTE_MIRROR_STALE", out)

    def test_live_dns_grace_does_not_inherit_a_prior_validation_wait(self):
        # Same clock split as the mirror test: an aged first-seen for this HEAD (from an earlier unfinished evaluation)
        # must not make the first live-DNS mismatch look already past HOME_WARDENETTE_LIVE_GRACE.
        import time

        self.gate()
        self.commit({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live})
        self.sync()
        self.write(os.path.join(self.state, "first-seen"), "%s %d" % (self.head_full(), int(time.time()) - 10_000))
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        code, out = self.gate(HOME_WARDENETTE_LIVE_GRACE="3600")
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_PENDING", out)
        self.assertNotIn("HOME_WARDENETTE_LIVE_DNS_BEHIND", out)


# One stub for the chroot helper, systemctl and postfix (the gate runs them with a minimal environment, so the stub reads its paths
# from stub.conf next to it): it logs its command line, fails when STATE.fail.<name> exists, and a pdns
# `purge` makes the live DNS catch up unless STATE.stuck exists. `systemctl is-active` prints "active".
STUB_TOOL = (
    '#!/bin/sh\nname=$(basename "$0")\n. "$(dirname "$0")/stub.conf"\necho "$name $*" >> "$STUB_LOG"\n'
    '[ -e "$STUB_LOG.fail.$name.$1" ] && { echo "$name $1 failed"; exit 1; }\n'
    '[ -e "$STUB_LOG.fail.$name" ] && { echo "$name failed"; exit 1; }\n'
    'case "$*" in *purge*) [ -e "$STUB_LOG.stuck" ] || rm -f "$STUB_LIVE/LIVE_BEHIND";; esac\n'
    'case "$1" in is-active) echo active;; esac\nexit 0\n'
)


class Apply(GateCase):
    def setUp(self):
        super().setUp()
        self.log = os.path.join(self.tmp, "tools.log")
        self.tools = {}
        self.write(os.path.join(self.tmp, "stub.conf"), "STUB_LOG='%s'\nSTUB_LIVE='%s'\n" % (self.log, self.live))
        for name in ("chroot-exec", "systemctl", "postfix-cmd"):
            path = os.path.join(self.tmp, name)
            self.write(path, STUB_TOOL, mode=0o755)
            self.tools[name] = path
        self.apply_env = {
            "HOME_WARDENETTE_CHROOT_EXEC": self.tools["chroot-exec"],
            "HOME_WARDENETTE_SYSTEMCTL": self.tools["systemctl"],
            "HOME_WARDENETTE_POSTFIX": self.tools["postfix-cmd"],
            "HOME_WARDENETTE_SETTLE": "0",
            "HOME_WARDENETTE_PDNS_UNIT": "pdns-custom",
            "HOME_WARDENETTE_PDNS_SOCKET_DIR": "/run/example-pdns",
            "HOME_WARDENETTE_RECURSOR_UNIT": "pdns-recursor-custom",
        }
        code, out = self.gate("--apply", **self.apply_env)  # the baseline run
        self.assertIn("HOME_WARDENETTE_BASELINE", out)
        self.deploy_postfix_etc()  # live etc matches the verified tree for later --apply --force / postfix steps

    def gate(self, *args, **overrides):
        # An --apply under a non-default Postfix directory needs live etc to match that layout first.
        if args and args[0] == "--apply" and overrides.get("HOME_WARDENETTE_POSTFIX_DIR"):
            self.deploy_postfix_etc(overrides["HOME_WARDENETTE_POSTFIX_DIR"])
        return super().gate(*args, **overrides)

    def apply(self, **extra):
        env = dict(self.apply_env)
        env.update(extra)
        return self.gate("--apply", **env)

    def calls(self):
        try:
            with open(self.log) as handle:
                return handle.read().splitlines()
        except OSError:
            return []

    def deploy_postfix_etc(self, postfix_dir="postfix/gatehost"):
        """Copy tracked Postfix files from the mirror into the live etc dir (what a host deploy does before --apply)."""
        src = os.path.join(self.mirror, *postfix_dir.strip("/").split("/"), "etc", "postfix")
        if not os.path.isdir(src):
            return
        for dirpath, _dirnames, filenames in os.walk(src):
            for name in filenames:
                rel = os.path.relpath(os.path.join(dirpath, name), src)
                dest = os.path.join(self.etc, rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                if os.path.lexists(dest):
                    os.unlink(dest)
                shutil.copy2(os.path.join(dirpath, name), dest)

    def change(self, files):
        self.commit(files)
        self.sync()
        hosts = {path.split("/")[1] for path in files if path.startswith("postfix/") and len(path.split("/")) >= 2}
        # Live etc can only hold one layout at a time; prefer the default host when several are written.
        if "gatehost" in hosts:
            self.deploy_postfix_etc("postfix/gatehost")
        elif hosts:
            self.deploy_postfix_etc("postfix/" + sorted(hosts)[0])

    def fail_tool(self, name):
        self.write(self.log + ".fail." + name, "")

    def test_the_first_apply_run_only_records_the_baseline(self):
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.mail_count(), 0)

    def test_check_never_touches_a_service(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), [])

    def test_check_does_not_confirm_a_service_change_after_apply(self):
        # After A is applied, a validating --check on B must not record B as confirmed: the next --apply would otherwise
        # exit unchanged and leave DHCP running A.
        before = self.head_full()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        self.assertNotIn("HOME_WARDENETTE_CONFIRMED", out)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), before)
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("systemctl restart isc-dhcp-server", "\n".join(self.calls()))
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_check_force_on_a_confirmed_head_still_confirms_after_apply(self):
        # --check --force re-validates every area, but must not treat that as service work owed: own is every area only for
        # --apply --force. Otherwise an apply host leaves first-seen and APPLY_OWED forever until the next --apply.
        code, out = self.gate("--check", "--force", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        self.assertNotIn("HOME_WARDENETTE_APPLY_OWED", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "first-seen")))

    def test_apply_seeds_apply_enabled_even_when_head_is_unchanged(self):
        # Hosts that applied under the old copy have confirmed but no apply-enabled. The first --apply after the switch
        # must stamp the marker even when HEAD is already confirmed, so a later --check cannot advance the baseline.
        os.unlink(os.path.join(self.state, "apply-enabled"))
        before = self.head_full()
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_UNCHANGED", out)
        with open(os.path.join(self.state, "apply-enabled")) as handle:
            self.assertEqual(handle.read().strip(), "1")
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        self.assertNotIn("HOME_WARDENETTE_CONFIRMED", out)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), before)

    def test_a_busy_apply_still_stamps_apply_enabled(self):
        # A contended lock must not leave an upgraded apply host unmarked: otherwise --check can confirm a service change
        # that the next --apply then skips.
        import fcntl

        os.unlink(os.path.join(self.state, "apply-enabled"))
        with open(os.path.join(self.state, "lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_BUSY", out)
        with open(os.path.join(self.state, "apply-enabled")) as handle:
            self.assertEqual(handle.read().strip(), "1")
        before = self.head_full()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), before)

    def test_check_rejects_a_postfix_dir_change_on_an_apply_host(self):
        # Clearing confirmed on --check would make the next --apply a baseline that skips restarts for pending areas.
        before = self.head_full()
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), before)
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_MISMATCH", out)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), before)
        self.assertTrue(os.path.exists(os.path.join(self.state, "apply-enabled")))

    def test_restoring_postfix_dir_clears_mismatch_last_error(self):
        # A mismatch writes last-error without setting first-seen; restoring the recorded directory must clear that
        # specific error so an UNCHANGED run does not leave --status stuck on the stale mismatch.
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 1, out)
        with open(os.path.join(self.state, "last-error")) as handle:
            self.assertTrue(handle.read().startswith("HOME_WARDENETTE_POSTFIX_DIR_MISMATCH"))
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_UNCHANGED", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-error")))
        code, out = self.gate("--status", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertNotIn("POSTFIX_DIR_MISMATCH", out)

    def test_apply_with_a_new_postfix_dir_still_restarts_pending_areas(self):
        # Pending DHCP must not be dropped when --apply rebinds Postfix to a new directory.
        self.change(
            {
                "dhcp/dhcpd.conf": "ok 2\n",
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED", out)
        self.assertIn("systemctl restart isc-dhcp-server", "\n".join(self.calls()))
        self.assertNotIn("HOME_WARDENETTE_BASELINE", out)

    def test_postfix_rebind_keeps_owed_areas_missing_from_the_new_diff(self):
        # A partial apply left dhcp owed; the next commit reverts that DHCP change while Postfix moves. The rebind must
        # merge saved owed-areas with the git diff so DHCP is still restarted (and must keep the old confirmed revision as
        # the apply base so an empty confirmed does not own every area and reload PowerDNS first).
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        self.apply()
        os.unlink(self.log + ".fail.systemctl.restart")
        with open(os.path.join(self.state, "owed-areas")) as handle:
            self.assertEqual(handle.read().strip(), "dhcp")
        self.change(
            {
                "dhcp/dhcpd.conf": "ok 1\n",
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        before = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED", out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before + 1)
        self.assertEqual([c for c in self.calls() if c.endswith(" purge") or c.endswith(" rediscover")], [])

    def test_check_postfix_dir_change_without_apply_enabled_keeps_confirmed(self):
        # Upgrade window: apply-enabled is missing. --check with a new Postfix directory must not delete confirmed when
        # layout validation fails (or when a concurrent --apply stamps the marker and returns BUSY): only --apply rebinds
        # the checkpoint. Report-only validates the new layout without touching it.
        os.unlink(os.path.join(self.state, "apply-enabled"))
        before = self.head_full()
        with open(os.path.join(self.state, "postfix-dir")) as handle:
            recorded = handle.read().strip()
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED", out)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertNotIn("HOME_WARDENETTE_UNCHANGED", out)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), before)
        with open(os.path.join(self.state, "postfix-dir")) as handle:
            self.assertEqual(handle.read().strip(), recorded)

    def test_postfix_rebind_revalidates_layout_when_only_dhcp_changed(self):
        # The new Postfix directory already existed at the confirmed revision; HEAD then changes only DHCP. Rebind must
        # still run validate_postfix on the new directory (a bad main.cf must fail) without restarting Postfix — including
        # a retry of the same HEAD after the first attempt already wrote postfix-dir.
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "BAD\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        before_postfix = len([c for c in self.calls() if "reload postfix" in c or "restart postfix" in c])
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED", out)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertIn("postfix:", out)
        self.assertEqual(
            len([c for c in self.calls() if "reload postfix" in c or "restart postfix" in c]),
            before_postfix,
        )
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertIn("postfix:", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "confirmed")))

    def test_check_rolls_back_confirmed_when_apply_enabled_appears_mid_run(self):
        # Upgrade race: --check saw no apply-enabled, then a concurrent --apply stamped it before confirmed was written.
        # Rolling the confirmation back keeps the next --apply from skipping the service change.
        from unittest import mock

        os.unlink(os.path.join(self.state, "apply-enabled"))
        before = self.head_full()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        module = self.load_module()
        real_write = module.write_state

        def stamp_apply_enabled_before_confirmed(cfg, name, text):
            if name == "confirmed":
                real_write(cfg, "apply-enabled", "1")
            real_write(cfg, name, text)

        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "write_state", stamp_apply_enabled_before_confirmed),
            ("--check",),
            self.apply_env,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", err)
        self.assertNotIn("HOME_WARDENETTE_CONFIRMED", err)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), before)

    def test_postfix_rebind_persists_diff_base_across_mirror_wait(self):
        # A DHCP-only rebind that returns for a torn mirror must remember the prior confirmed revision. Otherwise the
        # retry sees an empty confirmed and selects every area, reloading DNS before DHCP (and a DNS failure can block it).
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        prior = self.head_full()
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync(skip=("dhcp/dhcpd.conf",))
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED", out)
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "confirmed")))
        with open(os.path.join(self.state, "rebind-base")) as handle:
            self.assertEqual(handle.read().strip(), prior)
        with open(os.path.join(self.state, "owed-areas")) as handle:
            self.assertEqual(handle.read().strip(), "dhcp")
        self.sync()
        before_dns = len([c for c in self.calls() if c.endswith(" purge") or c.endswith(" rediscover")])
        before_dhcp = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before_dhcp + 1)
        self.assertEqual(
            len([c for c in self.calls() if c.endswith(" purge") or c.endswith(" rediscover")]), before_dns
        )
        self.assertFalse(os.path.exists(os.path.join(self.state, "rebind-base")))

    def test_pending_apply_survives_apply_enabled_stamp_after_confirm(self):
        # Upgrade race past the post-confirm apply-enabled read: --check writes confirmed, the read still sees no marker,
        # then a busy --apply stamps apply-enabled before the lock. A durable pending-apply handoff must keep the next
        # --apply from treating the DHCP change as already done.
        from unittest import mock

        os.unlink(os.path.join(self.state, "apply-enabled"))
        before = self.head_full()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        module = self.load_module()
        real_write = module.write_state
        real_drop = module.drop_state
        confirmed_written = {"done": False}

        def track_confirmed(cfg, name, text):
            real_write(cfg, name, text)
            if name == "confirmed":
                confirmed_written["done"] = True

        def stamp_after_confirm_clear(cfg, *names):
            if confirmed_written["done"] and "first-seen" in names:
                real_write(cfg, "apply-enabled", "1")
            real_drop(cfg, *names)

        code, err = self.run_in_process(
            module,
            mock.patch.multiple(
                module,
                write_state=track_confirmed,
                drop_state=stamp_after_confirm_clear,
            ),
            ("--check",),
            self.apply_env,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", err)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertNotEqual(handle.read().strip(), before)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            pending = handle.read().strip()
        self.assertTrue(pending.startswith(before + " "), pending)
        self.assertIn("dhcp", pending)
        before_dhcp = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertNotIn("HOME_WARDENETTE_UNCHANGED", out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before_dhcp + 1)
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-apply")))

    def test_rebind_mirror_wait_then_new_commit_is_not_a_baseline(self):
        # A directory-only rebind that waits on the mirror leaves rebind-base with no confirmed/owed. A DHCP commit before
        # the retry must not flip the run into baseline mode (which would confirm without restarting DHCP).
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        shutil.rmtree(os.path.join(self.mirror, "postfix", "elsewhere"), ignore_errors=True)
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        self.assertTrue(os.path.exists(os.path.join(self.state, "rebind-base")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "confirmed")))
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        before_dhcp = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertNotIn("HOME_WARDENETTE_BASELINE", out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before_dhcp + 1)

    def test_rebind_writes_checkpoint_before_dropping_confirmed(self):
        # Persist rebind-base and merged owed before unlinking confirmed, so a crash mid-rebind cannot look like a fresh
        # baseline that skips a leftover restart.
        from unittest import mock

        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        self.apply()
        os.unlink(self.log + ".fail.systemctl.restart")
        self.change(
            {
                "dhcp/dhcpd.conf": "ok 1\n",
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        module = self.load_module()
        real_write = module.write_state
        real_drop = module.drop_state
        saw = {"rebind": False, "owed": False}

        def track_write(cfg, name, text):
            if name == "rebind-base":
                saw["rebind"] = True
            if name == "owed-areas":
                saw["owed"] = True
            real_write(cfg, name, text)

        def track_drop(cfg, *names):
            if "confirmed" in names:
                self.assertTrue(saw["rebind"], "rebind-base must be on disk before confirmed is dropped")
                self.assertTrue(saw["owed"], "owed-areas must be on disk before confirmed is dropped")
            real_drop(cfg, *names)

        code, err = self.run_in_process(
            module,
            mock.patch.multiple(module, write_state=track_write, drop_state=track_drop),
            ("--apply",),
            {
                **self.apply_env,
                "HOME_WARDENETTE_POSTFIX_DIR": "postfix/elsewhere",
                "HOME_WARDENETTE_POSTCONF": self.fake_postfix,
                "HOME_WARDENETTE_POSTFIX_ETC": self.etc,
            },
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED", err)

    def test_pending_apply_merges_across_checks_and_survives_docs_only(self):
        # Upgrade window: successive --check runs must keep the earliest unapplied base and merge areas. A later
        # docs-only confirmation must not clear the handoff, and apply must still restart DHCP (and hint a pdns.conf
        # restart when that was in the handoff span).
        os.unlink(os.path.join(self.state, "apply-enabled"))
        base = self.head_full()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            self.assertEqual(handle.read().strip(), "%s dhcp" % base)
        self.change({"dns/pdns.conf": "ok 2\n"})
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            pending = handle.read().strip()
        self.assertTrue(pending.startswith(base + " "), pending)
        self.assertIn("dhcp", pending)
        self.assertIn("dns", pending)
        self.change({"README.md": "docs only\n"})
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            pending = handle.read().strip()
        self.assertTrue(pending.startswith(base + " "), pending)
        self.assertIn("dhcp", pending)
        before_dhcp = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before_dhcp + 1)
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-apply")))
        # Apply mail for dns/pdns.conf must mention the unit that still needs a restart by hand — not merely the filename.
        # Use decoded_mails (MIME-aware) rather than a whole-file quopri decode, which can raise UnicodeDecodeError on the
        # multipart HTML part under CI.
        self.assertIn(
            "`systemctl restart pdns-custom` is still to do by hand.",
            self.decoded_mails()[-1],
        )

    def test_postfix_completion_does_not_skip_reload_after_layout_change(self):
        # applied-areas recording postfix under layout Q must not skip a reload when the next run uses layout R.
        from unittest import mock

        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
                "postfix/third/etc/postfix/main.cf": "# ok\n",
                "postfix/third/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "ok 2\n",
                "postfix/third/etc/postfix/main.cf": "ok 2\n",
            }
        )
        # Partial apply under elsewhere: postfix reloads, then crash before confirmed.
        module = self.load_module()
        real_write = module.write_state

        def fail_before_confirmed(cfg, name, text):
            if name == "confirmed":
                raise OSError("simulated crash before confirmed")
            real_write(cfg, name, text)

        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "write_state", fail_before_confirmed),
            ("--apply",),
            {
                **self.apply_env,
                "HOME_WARDENETTE_POSTFIX_DIR": "postfix/elsewhere",
                "HOME_WARDENETTE_POSTCONF": self.fake_postfix,
                "HOME_WARDENETTE_POSTFIX_ETC": self.etc,
            },
        )
        self.assertEqual(code, 2, err)
        with open(os.path.join(self.state, "applied-areas")) as handle:
            self.assertIn("postfix", handle.read())
        before = len([c for c in self.calls() if "reload postfix" in c])
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/third", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "reload postfix" in c]), before + 1)

    def test_postfix_rebind_keeps_verified_dhcp_completion(self):
        # DHCP succeeded and Postfix failed under layout P; rebinding to Q must not clear DHCP from applied-areas.
        from unittest import mock

        self.change(
            {
                "dhcp/dhcpd.conf": "ok 2\n",
                "postfix/gatehost/etc/postfix/main.cf": "ok 2\n",
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        module = self.load_module()

        def fail_postfix(_cfg):
            return 1, "simulated postfix failure"

        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "apply_postfix", fail_postfix),
            ("--apply",),
            {
                **self.apply_env,
                "HOME_WARDENETTE_POSTCONF": self.fake_postfix,
                "HOME_WARDENETTE_POSTFIX_ETC": self.etc,
            },
        )
        self.assertEqual(code, 1, err)
        with open(os.path.join(self.state, "applied-areas")) as handle:
            applied = handle.read().strip()
        self.assertIn("dhcp", applied)
        self.assertNotIn("postfix", applied)
        before_dhcp = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        self.deploy_postfix_etc("postfix/elsewhere")
        code, out = self.gate(
            "--apply",
            HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere",
            HOME_WARDENETTE_POSTCONF=self.fake_postfix,
            HOME_WARDENETTE_POSTFIX_ETC=self.etc,
            **self.apply_env,
        )
        self.assertEqual(code, 0, out)
        # Rebind note proves we took the layout-change path; DHCP was not restarted again (completion kept across rebind).
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_CHANGED", out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before_dhcp)

    def test_check_does_not_overwrite_unfinished_apply_rebind_layout(self):
        # Apply rebind to Q waiting on the mirror leaves rebind-base + postfix-dir=Q without confirmed. A later --check
        # under P must not rewrite postfix-dir to P.
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        shutil.rmtree(os.path.join(self.mirror, "postfix", "elsewhere"), ignore_errors=True)
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        with open(os.path.join(self.state, "postfix-dir")) as handle:
            self.assertEqual(handle.read().strip(), "postfix/elsewhere")
        self.assertTrue(os.path.exists(os.path.join(self.state, "rebind-base")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "confirmed")))
        code, out = self.gate("--check", **self.apply_env)  # default postfix/gatehost
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_POSTFIX_DIR_MISMATCH", out)
        with open(os.path.join(self.state, "postfix-dir")) as handle:
            self.assertEqual(handle.read().strip(), "postfix/elsewhere")

    def test_resolved_mirror_stale_clears_last_error_before_apply_owed(self):
        # After MIRROR_STALE, sync and re-check: APPLY_OWED returns before confirmation, but last-error must not keep
        # the resolved mirror problem.
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.apply()  # stamps apply-enabled
        self.commit({"dhcp/dhcpd.conf": "ok 3\n"})
        self.sync()
        os.unlink(os.path.join(self.mirror, "dhcp", "dhcpd.conf"))
        code, out = self.gate("--check", HOME_WARDENETTE_MIRROR_GRACE="0", **self.apply_env)
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_MIRROR_STALE", out)
        with open(os.path.join(self.state, "last-error")) as handle:
            self.assertIn("HOME_WARDENETTE_MIRROR_STALE", handle.read())
        self.sync()
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-error")))

    def test_check_rebind_without_service_diff_keeps_pending_base(self):
        # Upgrade window: --check with a new Postfix directory and no service work under that directory must still
        # hand off the prior revision so --apply under the old directory can reload Postfix for the missed change.
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        os.unlink(os.path.join(self.state, "apply-enabled"))
        base = self.head_full()
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            pending = handle.read().strip()
        self.assertEqual(pending, base)
        before = len([c for c in self.calls() if "reload postfix" in c])
        # Simulate the concurrent apply stamp after check confirmed under elsewhere.
        self.write(os.path.join(self.state, "apply-enabled"), "1\n")
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/gatehost", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "reload postfix" in c]), before + 1)

    def test_check_rebind_crash_after_confirmed_does_not_pair_new_rev_with_old_dir(self):
        # If --check writes confirmed before postfix-dir during a directory switch and then stops, the new revision is
        # left paired with the old directory. A later docs-only revision under that old directory must still catch an
        # invalid Postfix config there (it was never validated for the advanced confirmation).
        from unittest import mock

        os.unlink(os.path.join(self.state, "apply-enabled"))
        prior = self.head_full()
        with open(os.path.join(self.state, "postfix-dir")) as handle:
            recorded = handle.read().strip()
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
                "postfix/gatehost/etc/postfix/main.cf": "BAD\n",
            }
        )
        module = self.load_module()
        real_write = module.write_state
        confirmed_written = {"done": False}

        def drop_postfix_dir_after_confirmed(cfg, name, text):
            # Crash window: confirmed lands, then the process dies before postfix-dir is updated.
            if name == "confirmed":
                real_write(cfg, name, text)
                confirmed_written["done"] = True
                return
            if name == "postfix-dir" and confirmed_written["done"]:
                return
            real_write(cfg, name, text)

        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "write_state", drop_postfix_dir_after_confirmed),
            ("--check",),
            {
                **self.apply_env,
                "HOME_WARDENETTE_POSTFIX_DIR": "postfix/elsewhere",
                "HOME_WARDENETTE_POSTCONF": self.fake_postfix,
                "HOME_WARDENETTE_POSTFIX_ETC": self.etc,
            },
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(confirmed_written["done"], err)
        with open(os.path.join(self.state, "confirmed")) as handle:
            interrupted = handle.read().strip()
        self.assertNotEqual(interrupted, prior)
        with open(os.path.join(self.state, "postfix-dir")) as handle:
            # Either the directory advanced with the revision, or a durable rebind marker remains — never a silent
            # new-revision / old-directory pair with no marker.
            after_dir = handle.read().strip()
        rebind_base = os.path.exists(os.path.join(self.state, "rebind-base"))
        self.assertTrue(
            after_dir != recorded or rebind_base,
            "confirmed advanced under the old directory with no rebind marker",
        )
        self.change({"README.md": "docs only\n"})
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR=recorded, **self.apply_env)
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertIn("postfix:", out)

    def test_failed_postfix_apply_clears_layout_completion_before_reload(self):
        # Without confirmed, a layout switch does not drop applied-postfix-dir. A failed reload under R must clear Q's
        # marker first; otherwise switching back to Q skips a needed reload because the old marker still matches.
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        self.change(
            {
                "postfix/gatehost/etc/postfix/main.cf": "ok 2\n",
                "postfix/elsewhere/etc/postfix/main.cf": "ok 2\n",
            }
        )
        head = self.head_full()
        # Mid-apply crash after Postfix completed under Q: completion markers remain, confirmed is gone, owed keeps
        # the run from flipping into a first-install baseline on the next apply.
        self.write(os.path.join(self.state, "applied-areas"), "%s postfix\n" % head)
        self.write(os.path.join(self.state, "applied-postfix-dir"), "postfix/gatehost\n")
        self.write(os.path.join(self.state, "owed-areas"), "postfix\n")
        os.unlink(os.path.join(self.state, "confirmed"))
        self.fail_tool("postfix-cmd.status")
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 1, out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "applied-postfix-dir")))
        os.unlink(self.log + ".fail.postfix-cmd.status")
        before = len([c for c in self.calls() if "reload postfix" in c])
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/gatehost", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "reload postfix" in c]), before + 1)

    def test_pending_base_alone_keeps_apply_from_unchanged(self):
        # Checks that switch away and back can leave pending-apply as only a base revision (no areas). Apply must still
        # diff from that base instead of returning UNCHANGED for the already-confirmed HEAD.
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        os.unlink(os.path.join(self.state, "apply-enabled"))
        base = self.head_full()
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            self.assertEqual(handle.read().strip(), base)
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/gatehost", **self.apply_env)
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            self.assertEqual(handle.read().strip(), base)
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), self.head_full())
        self.write(os.path.join(self.state, "apply-enabled"), "1\n")
        before = len([c for c in self.calls() if "reload postfix" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertNotIn("HOME_WARDENETTE_UNCHANGED", out)
        self.assertEqual(len([c for c in self.calls() if "reload postfix" in c]), before + 1)

    def test_apply_does_not_reload_postfix_for_a_check_handoff_under_another_directory(self):
        # A --check under elsewhere that saw a Postfix change there must not make --apply under gatehost reload when
        # gatehost's own files are unchanged. Recalculate areas for the apply directory from the handoff base.
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
            }
        )
        self.apply()
        os.unlink(os.path.join(self.state, "apply-enabled"))
        base = self.head_full()
        self.change({"postfix/elsewhere/etc/postfix/main.cf": "ok 2\n"})
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.state, "pending-apply")) as handle:
            pending = handle.read().strip()
        self.assertTrue(pending.startswith(base), pending)
        self.assertIn("postfix", pending)
        self.write(os.path.join(self.state, "apply-enabled"), "1\n")
        before = list(self.calls())
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/gatehost", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(
            [c for c in self.calls() if "reload postfix" in c],
            [c for c in before if "reload postfix" in c],
            out,
        )

    def test_apply_rebind_uses_pending_handoff_base_not_validation_confirmed(self):
        # Upgrade window: --check under elsewhere confirms a revision that changed both layouts and hands off the prior
        # base. A later commit restores gatehost. Apply under gatehost must compare from the handoff base, not the
        # elsewhere validation revision, or the rebind invents a Postfix reload.
        self.apply()
        os.unlink(os.path.join(self.state, "apply-enabled"))
        base = self.head_full()
        self.change(
            {
                "postfix/elsewhere/etc/postfix/main.cf": "# ok\n",
                "postfix/elsewhere/etc/postfix/master.cf": "# ok\n",
                "postfix/gatehost/etc/postfix/main.cf": "ok both layouts\n",
            }
        )
        code, out = self.gate("--check", HOME_WARDENETTE_POSTFIX_DIR="postfix/elsewhere", **self.apply_env)
        self.assertEqual(code, 0, out)
        mid = self.head_full()
        with open(os.path.join(self.state, "confirmed")) as handle:
            self.assertEqual(handle.read().strip(), mid)
        with open(os.path.join(self.state, "postfix-dir")) as handle:
            self.assertEqual(handle.read().strip(), "postfix/elsewhere")
        with open(os.path.join(self.state, "pending-apply")) as handle:
            pending = handle.read().strip()
        self.assertTrue(pending.startswith(base), pending)
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 1\n"})
        self.write(os.path.join(self.state, "apply-enabled"), "1\n")
        before = list(self.calls())
        code, out = self.gate("--apply", HOME_WARDENETTE_POSTFIX_DIR="postfix/gatehost", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(
            [c for c in self.calls() if "reload postfix" in c],
            [c for c in before if "reload postfix" in c],
            out,
        )

    def test_confirm_retires_owed_before_applied_areas(self):
        # After confirmation, owed-areas must be dropped before applied-areas so a crash mid-cleanup cannot restart
        # work that confirmed already records as done.
        from unittest import mock

        module = self.load_module()
        order = []
        real_drop = module.drop_state

        def track(cfg, *names):
            order.extend(names)
            real_drop(cfg, *names)

        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.run_in_process(
            module,
            mock.patch.object(module, "drop_state", track),
            ("--apply",),
            self.apply_env,
        )
        self.assertEqual(code, 0, out)
        self.assertIn("owed-areas", order)
        self.assertIn("applied-areas", order)
        self.assertLess(order.index("owed-areas"), order.index("applied-areas"), order)

    def test_first_check_without_prior_confirmed_does_not_write_pending_apply(self):
        # A fresh state directory's first --check is establishing a baseline, not recording work for --apply to replay.
        import shutil

        shutil.rmtree(self.state)
        os.makedirs(self.state)
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "pending-apply")))
        before = list(self.calls())
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_UNCHANGED", out)
        self.assertEqual(self.calls(), before)

    def test_a_live_check_that_cannot_even_import_is_not_taken_for_dns_that_is_behind(self) -> None:
        # Python exits 1 on an uncaught exception, the same status check-live-dns uses for "answers differ": a broken
        # interpreter or a missing module must not make the gate reload DNS (and purge its cache) over and over.
        self.change(
            {
                "dns/zones.yml": "ok 2\nMARK=%s\n" % self.live,
                "dns/scripts/check-live-dns": "import a_module_that_is_not_installed_anywhere\n",
            }
        )
        code, out = self.apply(HOME_WARDENETTE_LIVE_GRACE="0")
        self.assertEqual(self.calls(), [], out)  # nothing was reloaded
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_LIVE_CHECK_FAILED", out)
        self.assertNotIn("HOME_WARDENETTE_LIVE_DNS_BEHIND", out)

    def test_a_live_check_that_exits_with_a_message_is_not_taken_for_dns_that_is_behind(self) -> None:
        # sys.exit("text") ends the process with status 1 after printing the text: the same status as "answers differ".
        self.change(
            {
                "dns/zones.yml": "ok 2\nMARK=%s\n" % self.live,
                "dns/scripts/check-live-dns": "import sys\nsys.exit('fatal: the resolver is not reachable')\n",
            }
        )
        code, out = self.apply(HOME_WARDENETTE_LIVE_GRACE="0")
        self.assertEqual(self.calls(), [], out)  # nothing was reloaded
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_LIVE_CHECK_FAILED", out)
        self.assertIn("the resolver is not reachable", out)  # the message is kept, for whoever reads the alert
        self.assertNotIn("HOME_WARDENETTE_LIVE_DNS_BEHIND", out)

    def test_a_live_check_keeps_its_numeric_exit_codes(self) -> None:
        # 0, 1 and 2 are the check's own answers (clean, differs, could not run): the launcher must not change them.
        for code, expect in ((0, "HOME_WARDENETTE_CONFIRMED"), (2, "HOME_WARDENETTE_LIVE_CHECK_FAILED")):
            self.change(
                {
                    "dns/zones.yml": "ok %d\nMARK=%s\n" % (code + 10, self.live),
                    "dns/scripts/check-live-dns": "import sys\nsys.exit(%d)\n" % code,
                }
            )
            _, out = self.apply(HOME_WARDENETTE_LIVE_GRACE="0")
            self.assertIn(expect, out, (code, out))

    def test_a_dns_change_reloads_rediscovers_purges_and_mails_once(self):
        self.change({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live})
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(
            [c.split()[-1] for c in self.calls()], ["reload", "rediscover", "purge"]
        )  # zones.yml is a DHCP input: no restart
        self.assertIn("--socket-dir=/run/example-pdns", self.calls()[0])
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        self.assertEqual(self.mail_count(), 1)
        with open(self.mails) as handle:
            self.assertIn("applied dns", handle.read())
        self.apply()
        self.assertEqual(len(self.calls()), 3)
        self.assertEqual(self.mail_count(), 1)

    def test_a_dhcp_change_restarts_the_server_and_checks_it_stays_up(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(
            self.calls(),
            [
                "systemctl restart isc-dhcp-server",
                "systemctl is-active isc-dhcp-server",
                "systemctl is-active isc-dhcp-server",
            ],
        )
        self.assertEqual(self.mail_count(), 1)

    def test_a_postfix_change_checks_then_reloads(self):
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        calls = self.calls()
        self.assertTrue(
            calls and calls[0].startswith("postfix-cmd -c ") and calls[0].endswith(" check"),
            calls,
        )
        self.assertEqual(calls[1:], ["systemctl reload postfix", "postfix-cmd status", "postfix-cmd status"])
        self.assertIn("HOME_WARDENETTE_APPLIED", out)

    def test_postfix_apply_refuses_when_live_etc_diverges_from_the_verified_tree(self) -> None:
        # #328 finding 16: staged check passed, but live postfix_etc still has the old tracked file.
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        with open(os.path.join(self.etc, "main.cf"), "w") as handle:
            handle.write("ok stale-live\n")
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_APPLY_FAILED", out)
        self.assertIn("does not match the verified tree", out)
        self.assertIn("main.cf", out)
        self.assertEqual([c for c in self.calls() if "reload" in c], [])

    def test_postfix_apply_refuses_when_live_etc_keeps_a_file_head_deleted(self) -> None:
        # Base tracked extra.cf; HEAD deletes it; live still has it — staging would reload the undeployed deletion.
        self.change(
            {
                "postfix/gatehost/etc/postfix/main.cf": "ok 2\n",
                "postfix/gatehost/etc/postfix/extra.cf": "tracked-extra\n",
            }
        )
        self.apply()
        sh("git", "rm", "-q", "postfix/gatehost/etc/postfix/extra.cf", cwd=self.clone)
        self.commit({"postfix/gatehost/etc/postfix/main.cf": "ok 3\n"})
        self.sync()
        # Mirror pruned (as with --delete); live still holds the deleted tracked file.
        os.unlink(os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "extra.cf"))
        self.deploy_postfix_etc()  # updates main.cf only; does not remove live extra.cf
        self.assertTrue(os.path.exists(os.path.join(self.etc, "extra.cf")))
        before_reloads = len([c for c in self.calls() if "reload" in c])
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_APPLY_FAILED", out)
        self.assertIn("still has", out)
        self.assertIn("extra.cf", out)
        self.assertEqual(len([c for c in self.calls() if "reload" in c]), before_reloads)

    def test_postfix_apply_proceeds_when_a_deleted_tracked_file_is_already_gone_from_live(self) -> None:
        # Same deletion as above, but live was pruned too — apply must reload, not refuse.
        self.change(
            {
                "postfix/gatehost/etc/postfix/main.cf": "ok 2\n",
                "postfix/gatehost/etc/postfix/extra.cf": "tracked-extra\n",
            }
        )
        self.apply()
        sh("git", "rm", "-q", "postfix/gatehost/etc/postfix/extra.cf", cwd=self.clone)
        self.commit({"postfix/gatehost/etc/postfix/main.cf": "ok 3\n"})
        self.sync()
        os.unlink(os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "extra.cf"))
        os.unlink(os.path.join(self.etc, "extra.cf"))
        self.deploy_postfix_etc()
        self.assertFalse(os.path.exists(os.path.join(self.etc, "extra.cf")))
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLIED", out)
        self.assertIn("systemctl reload postfix", "\n".join(self.calls()))

    def test_postfix_apply_skips_deleted_check_when_evaluation_base_is_unreadable(self) -> None:
        # An unreadable base must not raise; apply proceeds once live matches HEAD's remaining files.
        self.change(
            {
                "postfix/gatehost/etc/postfix/main.cf": "ok 2\n",
                "postfix/gatehost/etc/postfix/extra.cf": "tracked-extra\n",
            }
        )
        self.apply()
        sh("git", "rm", "-q", "postfix/gatehost/etc/postfix/extra.cf", cwd=self.clone)
        self.commit({"postfix/gatehost/etc/postfix/main.cf": "ok 3\n"})
        self.sync()
        os.unlink(os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "extra.cf"))
        self.deploy_postfix_etc()
        # Live still has extra.cf, but base is unreadable — deletion check is skipped.
        with open(os.path.join(self.state, "confirmed"), "w") as handle:
            handle.write("0" * 40)
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLIED", out)
        self.assertNotIn("still has", out)

    def test_postfix_apply_allows_a_blob_replaced_by_a_tree_on_live(self) -> None:
        # Base had blob foo; HEAD has foo/bar; live has directory foo — not an undeployed deletion.
        self.change(
            {
                "postfix/gatehost/etc/postfix/main.cf": "ok 2\n",
                "postfix/gatehost/etc/postfix/foo": "was-a-file\n",
            }
        )
        self.apply()
        os.unlink(os.path.join(self.clone, "postfix", "gatehost", "etc", "postfix", "foo"))
        self.write(os.path.join(self.clone, "postfix", "gatehost", "etc", "postfix", "foo", "bar"), "now-a-tree\n")
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "foo-to-tree", cwd=self.clone)
        sh("git", "push", "-q", cwd=self.clone)
        os.unlink(os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "foo"))
        self.sync()
        os.unlink(os.path.join(self.etc, "foo"))
        os.makedirs(os.path.join(self.etc, "foo"), exist_ok=True)
        self.write(os.path.join(self.etc, "foo", "bar"), "now-a-tree\n")
        with open(os.path.join(self.etc, "main.cf"), "w") as handle:
            handle.write("ok 2\n")  # deploy_postfix_etc would also write main from mirror
        self.deploy_postfix_etc()
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLIED", out)
        self.assertNotIn("still has", out)

    def test_postfix_diverge_detail_escapes_a_non_utf8_path(self) -> None:
        # apply-error is strict text; a surrogate in the diverge path must not raise before the attempt is recorded.
        from unittest import mock

        module = self.load_module()
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        bad = "caf\udce9.cf"
        env = {
            **self.apply_env,
            "HOME_WARDENETTE_POSTCONF": self.fake_postfix,
            "HOME_WARDENETTE_POSTFIX_ETC": self.etc,
        }
        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "live_postfix_diverges", return_value=bad),
            ("--apply",),
            env,
        )
        self.assertEqual(code, 1, err)
        self.assertIn("HOME_WARDENETTE_APPLY_FAILED", err)
        self.assertIn(r"\xe9", err)
        with open(os.path.join(self.state, "apply-error")) as handle:
            self.assertIn(r"\xe9", handle.read())

    def test_several_areas_apply_in_the_order_dns_dhcp_postfix(self):
        self.change(
            {
                "postfix/gatehost/etc/postfix/main.cf": "ok 2\n",
                "dhcp/dhcpd.conf": "ok 2\n",
                "dns/zones.yml": "ok 2\nMARK=%s\n" % self.live,
            }
        )
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        applied = [l.split("area=")[1] for l in out.splitlines() if "HOME_WARDENETTE_APPLIED" in l]
        self.assertEqual(applied, ["dns", "dhcp", "postfix"])
        self.assertEqual(self.mail_count(), 1)

    def test_a_change_outside_the_areas_applies_and_mails_nothing(self):
        self.change({"README.md": "readme 2\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.mail_count(), 0)

    def test_a_failed_validation_applies_nothing(self):
        self.change({"dhcp/dhcpd.conf": "BAD\n"})
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_VALIDATION_FAILED", out)
        self.assertEqual(self.calls(), [])

    def test_a_hold_applies_nothing(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        os.makedirs(self.state, exist_ok=True)
        self.write(os.path.join(self.state, "HOLD"), "")
        code, out = self.apply()
        self.assertEqual(code, 0)
        self.assertIn("HOME_WARDENETTE_HELD", out)
        self.assertEqual(self.calls(), [])

    def test_a_failed_restart_is_a_problem_mailed_once_and_not_confirmed(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_APPLY_FAILED", out)
        self.assertNotIn("HOME_WARDENETTE_CONFIRMED", out)
        self.apply()
        self.assertEqual(self.mail_count(), 1)

    def test_a_retry_repeats_only_the_area_that_failed(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n", "dns/zones.yml": "ok 2\nMARK=%s\n" % self.live})
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        self.fail_tool("systemctl.restart")
        self.apply()
        dns_calls = len([c for c in self.calls() if "pdns_control" in c])
        os.unlink(self.log + ".fail.systemctl.restart")
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "pdns_control" in c]), dns_calls)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_a_service_that_dies_after_the_restart_is_a_failure(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.is-active")
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertIn("isc-dhcp-server is not active", out)

    def test_dns_that_still_disagrees_after_the_reload_is_a_failure(self):
        self.change({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live})
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        self.write(self.log + ".stuck", "")
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_APPLY_FAILED", out)
        self.assertIn("check-live-dns exit 1", out)

    def test_a_failed_postfix_check_stops_before_the_reload(self):
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        self.fail_tool("postfix-cmd")
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertEqual([c for c in self.calls() if "reload" in c], [])

    def test_dns_that_is_behind_its_files_is_reloaded_even_when_dns_did_not_change(self):
        self.change({"dns/zones.yml": "ok 1\nMARK=%s\n" % self.live})  # the MARK line lets the stub see the marker
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        self.change({"dhcp/dhcpd.conf": "ok 3\n"})  # only DHCP changes; DNS is behind its unchanged files
        before = len([c for c in self.calls() if "pdns_control" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertGreater(len([c for c in self.calls() if "pdns_control" in c]), before)

    def test_the_gate_gives_up_after_the_allowed_attempts_and_says_so_once(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        for _ in range(3):
            self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
        before = len(self.calls())
        code, out = self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
        self.assertEqual(code, 1, out)
        self.assertIn("HOME_WARDENETTE_APPLY_GAVE_UP", out)
        self.assertEqual(len(self.calls()), before)
        self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
        self.assertEqual(self.mail_count(), 2)  # the failure, then the give-up, each once

    def test_a_new_commit_gets_fresh_attempts(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        for _ in range(4):
            self.apply(HOME_WARDENETTE_APPLY_TRIES="2")
        os.unlink(self.log + ".fail.systemctl.restart")
        self.change({"dhcp/dhcpd.conf": "ok 3\n"})
        code, out = self.apply(HOME_WARDENETTE_APPLY_TRIES="2")
        self.assertEqual(code, 0, out)

    def test_a_mirror_that_moves_on_after_validation_is_not_loaded(self):
        from unittest import mock

        module = self.load_module()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})

        def validate_then_sync(cfg):  # a newer sync lands between the validation and the restart
            self.write(os.path.join(self.mirror, "dhcp", "dhcpd.conf"), "ok 3\n")
            return 0, ""

        code, err = self.run_in_process(
            module, mock.patch.object(module, "validate_dhcp", validate_then_sync), ("--apply",), self.apply_env
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_APPLY_PENDING", err)
        self.assertNotIn("CONFIRMED", err)
        self.assertEqual(self.calls(), [])

    def test_a_mirror_that_moves_during_apply_is_not_stamped_applied(self) -> None:
        # #328 finding 1: after a successful restart the mirror must still match HEAD before applied-areas is written.
        from unittest import mock

        module = self.load_module()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        calls = {"n": 0}
        real_matches = module.mirror_matches

        def matches_then_moves(cfg: dict[str, Any], head: str, area: str) -> bool:
            calls["n"] += 1
            if calls["n"] == 1:
                return real_matches(cfg, head, area)  # pre-apply: still HEAD
            # Post-apply: a newer sync landed during the restart — refuse to stamp applied for B.
            self.write(os.path.join(self.mirror, "dhcp", "dhcpd.conf"), "ok 3 from a later sync\n")
            return real_matches(cfg, head, area)

        code, err = self.run_in_process(
            module, mock.patch.object(module, "mirror_matches", matches_then_moves), ("--apply",), self.apply_env
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_APPLY_PENDING", err)
        self.assertIn("the mirror changed during apply", err)
        self.assertNotIn("HOME_WARDENETTE_CONFIRMED", err)
        self.assertNotIn("HOME_WARDENETTE_APPLIED", err)
        self.assertFalse(os.path.exists(os.path.join(self.state, "applied-areas")))

    def test_postfix_apply_stamps_even_if_the_mirror_moves_after_reload(self) -> None:
        # Postfix reloads from live /etc/postfix; a mirror sync after a verified reload must not unstamp.
        from unittest import mock

        module = self.load_module()
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        real_systemctl = module.systemctl

        def systemctl_and_move(cfg: dict[str, Any], *args: str) -> tuple[int, str]:
            result = real_systemctl(cfg, *args)
            if len(args) >= 2 and args[0] == "reload" and args[1] == "postfix":
                self.write(
                    os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "main.cf"),
                    "ok 3 from a later sync\n",
                )
            return result

        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "systemctl", systemctl_and_move),
            ("--apply",),
            dict(self.apply_env, HOME_WARDENETTE_POSTCONF=self.fake_postfix, HOME_WARDENETTE_POSTFIX_ETC=self.etc),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_APPLIED", err)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", err)
        self.assertNotIn("HOME_WARDENETTE_APPLY_PENDING", err)
        # Confirm retires applied-areas; the APPLIED note is the stamp signal for this run.

    def test_dns_that_slipped_back_after_it_was_applied_is_applied_again_before_confirming(self):
        self.change({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live, "dhcp/dhcpd.conf": "ok 2\n"})
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        self.fail_tool("systemctl.restart")
        self.apply()  # DNS applied and verified, DHCP failed
        os.unlink(self.log + ".fail.systemctl.restart")
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")  # the server fell behind again
        before = len([c for c in self.calls() if "purge" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "purge" in c]), before + 1)
        self.assertFalse(os.path.exists(os.path.join(self.live, "LIVE_BEHIND")))

    def test_check_does_not_confirm_a_commit_whose_apply_is_owed(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        self.apply()
        code, out = self.gate("--check", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        self.assertNotIn("CONFIRMED", out)
        os.unlink(self.log + ".fail.systemctl.restart")
        code, out = self.apply()
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)
        self.assertIn("restart isc-dhcp-server", " ".join(self.calls()[-3:]))

    def test_check_does_not_confirm_a_later_head_while_an_earlier_apply_is_owed(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        self.apply()
        self.change({"README.md": "readme 2\n"})  # HEAD moves on
        code, out = self.gate("--check", **self.apply_env)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        self.assertNotIn("CONFIRMED", out)

    def test_the_postfix_mail_says_a_reload_is_not_a_restart(self):
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        self.apply()
        self.assertIn("inet_interfaces", self.decoded_mails()[-1])

    def test_force_after_a_partial_apply_applies_every_area_again(self):
        self.change({"dns/zones.yml": "ok 2\nMARK=%s\n" % self.live, "dhcp/dhcpd.conf": "ok 2\n"})
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        self.fail_tool("systemctl.restart")
        self.apply()
        os.unlink(self.log + ".fail.systemctl.restart")
        before = len([c for c in self.calls() if "purge" in c])
        code, out = self.gate("--apply", "--force", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "purge" in c]), before + 1)

    def test_a_live_check_that_cannot_run_does_not_confirm_the_baseline(self) -> None:
        shutil.rmtree(self.state)  # a host that never confirmed anything
        self.commit(
            {
                "dns/zones.yml": "ok 1\nMARK=%s\n" % self.live,
                "dns/scripts/check-live-dns": "import sys\nsys.exit(2)\n",
            }
        )
        self.sync()
        code, out = self.apply(HOME_WARDENETTE_LIVE_GRACE="0")
        self.assertEqual(code, 1, out)  # reported through the grace path, as on any other run
        self.assertIn("HOME_WARDENETTE_LIVE_CHECK_FAILED", out)
        self.assertNotIn("HOME_WARDENETTE_CONFIRMED", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "confirmed")))
        with open(self.mails) as handle:
            mail = handle.read()
        self.assertIn("The baseline was not confirmed", mail)
        self.assertNotIn("only recorded a baseline", mail)

    def test_live_dns_that_is_behind_does_not_keep_the_baseline_from_being_recorded(self):
        shutil.rmtree(self.state)  # a host that never confirmed anything
        self.commit({"dns/zones.yml": "ok 1\nMARK=%s\n" % self.live})
        self.sync()
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_BASELINE_LIVE_DNS_NOT_CLEAN", out)
        self.assertIn("HOME_WARDENETTE_BASELINE head", out)
        self.commit({"dhcp/dhcpd.conf": "ok 2\n"})
        self.sync()
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertIn("restart isc-dhcp-server", " ".join(self.calls()))

    def test_a_forced_apply_that_waits_on_the_mirror_still_owes_every_area(self):
        self.write(os.path.join(self.mirror, "dhcp", "dhcpd.conf"), "edited on the export\n")
        code, out = self.gate("--apply", "--force", **self.apply_env)
        self.assertIn("HOME_WARDENETTE_MIRROR_PENDING", out)
        self.sync()
        before = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before + 1)

    def test_a_failure_mail_that_could_not_be_sent_is_kept_and_sent_by_a_later_run(self):
        self.change({"dns/zones.yml": "BAD\n"})
        os.chmod(self.mail_cmd, 0o644)  # sendmail cannot run
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertEqual(self.mail_count(), 0)
        os.chmod(self.mail_cmd, 0o755)
        self.apply()
        self.assertEqual(self.mail_count(), 1)

    def test_a_forced_apply_that_failed_is_retried_by_the_next_ordinary_run(self):
        self.fail_tool("systemctl.restart")
        code, out = self.gate("--apply", "--force", **self.apply_env)
        self.assertEqual(code, 1, out)
        os.unlink(self.log + ".fail.systemctl.restart")
        before = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before + 1)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_an_area_applied_for_a_commit_that_never_confirmed_is_applied_again_after_a_revert(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n", "postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        self.fail_tool("postfix-cmd")
        self.apply()  # DHCP restarted with B, Postfix failed
        os.unlink(self.log + ".fail.postfix-cmd")
        self.change({"dhcp/dhcpd.conf": "ok 1\n"})  # C: DHCP back to the confirmed A, Postfix still B
        before = len([c for c in self.calls() if "restart isc-dhcp-server" in c])
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), before + 1)

    def test_a_sync_race_before_any_area_still_leaves_the_apply_owed(self):
        from unittest import mock

        module = self.load_module()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})

        def validate_then_sync(cfg):
            self.write(os.path.join(self.mirror, "dhcp", "dhcpd.conf"), "ok 3\n")
            return 0, ""

        self.run_in_process(
            module, mock.patch.object(module, "validate_dhcp", validate_then_sync), ("--apply",), self.apply_env
        )
        self.sync()  # the mirror settles on HEAD
        code, out = self.gate("--check", **self.apply_env)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        self.assertNotIn("CONFIRMED", out)
        code, out = self.apply()
        self.assertIn("restart isc-dhcp-server", " ".join(self.calls()))
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_a_mail_that_could_not_be_sent_is_kept_and_sent_by_a_later_run(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.apply(HOME_WARDENETTE_MAIL_CMD="/bin/false")
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_ALERT_FAILED", out)
        self.assertEqual(self.mail_count(), 0)
        code, out = self.apply()
        self.assertIn("HOME_WARDENETTE_MAIL_SENT", out)
        self.assertEqual(self.mail_count(), 1)
        self.apply()
        self.assertEqual(self.mail_count(), 1)

    def decoded_mails(self):
        """Every mail in the stub's file as plain text: each MIME part decoded (the raw file is quoted-printable, which breaks lines and writes = as =3D)."""
        import email

        with open(self.mails) as handle:
            raw = handle.read()
        texts = []
        for chunk in [c for c in raw.split("\n----\n") if c.strip()]:
            message = email.message_from_string(chunk)
            parts = parts_of(message) if message.is_multipart() else [message]
            texts.append("\n".join(payload_text(part) for part in parts))
        return texts

    def test_the_apply_mail_has_a_short_diff_of_the_applied_areas_only(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n", "README.md": "readme 2\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        self.assertIn("Change since the last confirmed commit:", text)
        self.assertIn("-ok 1", text)
        self.assertIn("+ok 2", text)
        self.assertNotIn("readme 2", text)

    def test_a_long_diff_in_the_mail_is_cut_and_says_how_to_see_the_rest(self):
        self.change({"dhcp/dhcpd.conf": "ok 1\n" + "".join("line %d\n" % n for n in range(200))})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        self.assertIn("line 0", text)
        self.assertNotIn("line 199", text)
        self.assertRegex(text, r"\.\.\. \d+ more line\(s\): git diff ")

    def test_the_apply_mail_is_multipart_with_a_coloured_html_diff(self):
        import email

        self.change({"dhcp/dhcpd.conf": "ok <2> & more\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        with open(self.mails) as handle:
            raw = handle.read().split("\n----\n")[0]
        message = email.message_from_string(raw)
        self.assertEqual(message.get_content_type(), "multipart/alternative")
        self.assertIn("Home Warden (", message["From"])
        self.assertIn("<home-warden@", message["From"])
        parts = {part.get_content_type(): payload_text(part) for part in parts_of(message)}
        self.assertIn("Sent by: Home Warden on ", parts["text/plain"])
        self.assertIn("home-wardenette (", parts["text/plain"])
        self.assertIn("+ok <2> & more", parts["text/plain"])
        self.assertNotIn("index ", parts["text/plain"])
        self.assertIn("### dhcp/dhcpd.conf", parts["text/plain"])
        page = parts["text/html"]
        self.assertIn("ok &lt;2&gt; &amp; more", page)  # the diff is escaped
        self.assertNotIn("<2>", page)
        self.assertIn("background:#e6ffec", page)  # an added line
        self.assertIn("background:#ffebe9", page)  # a removed line
        self.assertIn('background:#ffffff;color:#1f2328">Sent by: Home Warden on ', page)

    def test_a_removed_line_that_starts_with_two_dashes_is_kept_in_the_diff(self):
        self.change({"dhcp/dhcpd.conf": "ok 1\n-- two dashes\n"})
        self.apply()
        self.change({"dhcp/dhcpd.conf": "ok 1\n++ two plus\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        last = text[text.rindex("Applied on") :]
        self.assertIn("--- two dashes", last)  # a removed line "-- two dashes"
        self.assertIn("+++ two plus", last)  # an added line "++ two plus"

    def test_a_mode_only_change_and_a_new_empty_file_show_what_happened(self):
        module = self.load_module()
        os.chmod(os.path.join(self.clone, "dhcp", "dhcpd.conf"), 0o755)
        self.write(os.path.join(self.clone, "dhcp", "empty.conf"), "")
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "mode", cwd=self.clone)
        cfg = {"base": "HEAD~1", "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        text = module.applied_diff(cfg, "HEAD", ["dhcp"])
        self.assertIn("old mode 100644", text)
        self.assertIn("new mode 100755", text)
        self.assertIn("### dhcp/empty.conf\nnew file mode 100644", text)

    def test_a_path_with_a_quote_keeps_its_name_in_the_heading(self):
        module = self.load_module()
        self.commit({'dhcp/x"y': "x\n"})
        cfg = {"base": "HEAD~1", "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        self.assertIn('### dhcp/x"y\n', module.applied_diff(cfg, "HEAD", ["dhcp"]) + "\n")

    def test_a_file_that_becomes_a_symlink_and_a_non_ascii_path_get_their_own_headings(self):
        module = self.load_module()
        self.commit({"dhcp/a": "one\n", "dhcp/b": "two\n", "dhcp/\u00e9t\u00e9": "x\n"})
        os.unlink(os.path.join(self.clone, "dhcp", "a"))
        os.symlink("b", os.path.join(self.clone, "dhcp", "a"))
        self.write(os.path.join(self.clone, "dhcp", "b"), "three\n")
        self.write(os.path.join(self.clone, "dhcp", "\u00e9t\u00e9"), "y\n")
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "type change", cwd=self.clone)
        cfg = {"base": "HEAD~1", "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        text = module.applied_diff(cfg, "HEAD", ["dhcp"])
        self.assertEqual(text.count("### dhcp/a\n"), 2, text)  # deleted as a file, created as a symlink
        self.assertIn("### dhcp/b\n", text)
        self.assertIn("### dhcp/\u00e9t\u00e9\n", text)

    def test_a_line_with_a_form_feed_or_line_separator_stays_one_line_in_the_diff(self):
        module = self.load_module()
        self.commit({"dhcp/odd": "one\x0ctwo\u2028three\n"})
        cfg = {"base": "HEAD~1", "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        text = module.applied_diff(cfg, "HEAD", ["dhcp"])
        self.assertIn("+one\x0ctwo\u2028three", text)

    def test_commit_links_name_the_commit_the_pull_request_and_the_issues(self):
        module = self.load_module()
        cfg = {"repo_url": "https://example.test/o/r"}
        head = "a" * 40
        got = module.commit_links(cfg, head, "feat: x (#29) (#50)")
        self.assertEqual(
            got,
            [
                ("Commit", "a" * 12, "https://example.test/o/r/commit/" + head),
                ("Pull request", "#50", "https://example.test/o/r/pull/50"),
                ("Issue", "#29", "https://example.test/o/r/issues/29"),
            ],
        )
        self.assertEqual([l[0] for l in module.commit_links(cfg, head, "chore: y (#49)")], ["Commit", "Pull request"])
        self.assertEqual([l[0] for l in module.commit_links(cfg, head, "plain subject")], ["Commit"])
        self.assertEqual(
            [l[1] for l in module.commit_links(cfg, head, "fix: #3, #3 and #4 (#7)") if l[0] == "Issue"], ["#3", "#4"]
        )
        self.assertEqual(
            [l[1] for l in module.commit_links(cfg, head, "fix: see #500 (#50)") if l[0] == "Issue"], ["#500"]
        )  # whole numbers
        self.assertEqual(
            [l[0] for l in module.commit_links(cfg, head, "fix: see #50 (#50)")], ["Commit", "Pull request", "Issue"]
        )
        self.assertEqual(module.commit_links({}, head, "x (#1)"), [])

    def test_the_apply_mail_links_the_commit_the_pull_request_and_the_issue(self):
        self.write(os.path.join(self.clone, "dhcp", "dhcpd.conf"), "ok 2\n")
        sh("git", "add", "-A", cwd=self.clone)
        sh("git", "commit", "-q", "-m", "feat: a <b> change (#29) (#50)", cwd=self.clone)
        sh("git", "push", "-q", "-u", "origin", "main", cwd=self.clone)
        self.sync()
        code, out = self.apply(HOME_WARDENETTE_REPO_URL="https://git.example.test/org/config")
        self.assertEqual(code, 0, out)
        import email

        with open(self.mails) as handle:
            raw = handle.read().split("\n----\n")[0]
        parts = {part.get_content_type(): payload_text(part) for part in parts_of(email.message_from_string(raw))}
        base = "https://git.example.test/org/config"
        self.assertIn("Pull request: #50 %s/pull/50" % base, parts["text/plain"])
        self.assertIn("Issue: #29 %s/issues/29" % base, parts["text/plain"])
        self.assertIn("Commit: %s %s/commit/%s" % (self.head_full(), base, self.head_full()), parts["text/plain"])
        self.assertEqual(parts["text/plain"].count("Commit:"), 1)  # one line, not two
        self.assertIn('<a href="%s/pull/50"' % base, parts["text/html"])
        self.assertIn('<a href="%s/issues/29"' % base, parts["text/html"])
        self.assertIn('<a href="%s/commit/%s"' % (base, self.head_full()), parts["text/html"])
        self.assertIn("a &lt;b&gt; change", parts["text/html"])  # the subject is still escaped

    def test_the_repository_url_can_be_turned_off(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        code, out = self.apply(HOME_WARDENETTE_REPO_URL="")
        self.assertEqual(code, 0, out)
        self.assertNotIn("https://", self.decoded_mails()[-1])

    def test_a_lone_carriage_return_survives_the_mail_encoding(self):
        self.change({"dhcp/dhcpd.conf": "ok 1\none\rtwo \u00e9\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        self.assertIn("+one\rtwo \u00e9", text)

    def test_the_diff_does_not_depend_on_the_repository_diff_prefix_settings(self):
        module = self.load_module()
        sh("git", "config", "diff.noprefix", "true", cwd=self.clone)
        self.commit({"dhcp/x": "x\n"})
        cfg = {"base": "HEAD~1", "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        self.assertIn("### dhcp/x\n", module.applied_diff(cfg, "HEAD", ["dhcp"]) + "\n")

    def test_a_lagging_server_reaches_the_apply_mail(self):
        from unittest import mock

        module = self.load_module()
        self.change({"dns/zones.yml": "ok 1\nMARK=%s\n" % self.live})
        self.apply()
        self.write(os.path.join(self.live, "LIVE_BEHIND"), "")
        self.change({"dhcp/dhcpd.conf": "ok 3\n"})
        seen = []
        real = module.mail_applied

        def spy(cfg, head, fresh):
            seen.append((bool(cfg.get("behind")), tuple(fresh)))
            return real(cfg, head, fresh)

        code, err = self.run_in_process(
            module, mock.patch.object(module, "mail_applied", spy), ("--apply",), dict(self.apply_env)
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(seen[0][0], True, seen)
        self.assertIn("dns", seen[0][1])

    def test_a_queued_mail_with_an_html_part_is_resent_as_multipart(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        os.chmod(self.mail_cmd, 0o644)  # sendmail cannot run: the apply mail stays queued
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertFalse(os.path.exists(self.mails))
        os.chmod(self.mail_cmd, 0o755)
        self.apply()
        with open(self.mails) as handle:
            raw = handle.read()
        self.assertIn("Content-Type: multipart/alternative", raw)
        self.assertIn("text/html", raw)

    def test_an_empty_dns_diff_names_a_server_that_fell_behind(self):
        module = self.load_module()
        cfg = {
            "base": self.head(),
            "git_dir": os.path.join(self.clone, ".git"),
            "postfix_dir": "postfix/gatehost",
            "behind": True,
        }
        self.assertIn("fallen behind its files", module.applied_diff(cfg, self.head(), ["dns"]))

    def test_a_path_with_a_space_and_b_slash_keeps_its_name_in_the_heading(self):
        module = self.load_module()
        self.commit({"dhcp/a b/c": "x\n"})
        cfg = {"base": "HEAD~1", "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        self.assertIn("### dhcp/a b/c\n", module.applied_diff(cfg, "HEAD", ["dhcp"]) + "\n")

    def test_a_binary_or_mode_change_is_not_a_bare_heading(self):
        module = self.load_module()
        self.commit({"dhcp/blob.bin": "ab\0cd\n"})
        cfg = {"base": "HEAD~1", "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        text = module.applied_diff(cfg, "HEAD", ["dhcp"])
        self.assertIn("### dhcp/blob.bin", text)
        self.assertIn("Binary files", text)

    def test_an_empty_diff_without_force_names_the_owed_area_of_an_earlier_commit(self):
        module = self.load_module()
        cfg = {"base": self.head(), "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        self.assertIn("owed by an earlier run that did not finish", module.applied_diff(cfg, self.head(), ["dhcp"]))

    def test_a_diff_git_cannot_produce_says_so_in_the_mail(self):
        module = self.load_module()
        cfg = {"base": "1" * 40, "git_dir": os.path.join(self.clone, ".git"), "postfix_dir": "postfix/gatehost"}
        self.assertIn("The diff is not available", module.applied_diff(cfg, self.head(), ["dhcp"]))

    def test_a_forced_apply_of_a_confirmed_head_says_the_diff_is_empty_because_it_was_forced(self):
        code, out = self.gate("--apply", "--force", **self.apply_env)
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        self.assertIn("a forced run", text)

    def test_a_diff_of_few_very_long_lines_is_cut_by_characters(self):
        self.change({"dhcp/dhcpd.conf": "ok 1\n" + "".join("%d %s\n" % (n, "x" * 900) for n in range(10))})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        self.assertNotIn("9 " + "x" * 900, text)
        self.assertIn("0 " + "x" * 900, text)  # the first lines are there, whole
        self.assertRegex(text, r"\.\.\. \d+ more line\(s\): git diff ")

    def test_without_an_earlier_confirmed_commit_the_mail_says_there_is_nothing_to_compare(self):
        module = self.load_module()
        self.assertIn("No earlier confirmed commit", module.applied_diff({"base": ""}, "h" * 40, ["dhcp"]))

    def test_a_change_to_a_file_read_only_at_start_is_applied_by_reload_and_the_mail_names_the_restart(self):
        self.change({"dns/pdns.conf": "loglevel=5\n"})
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        self.assertIn("systemctl restart pdns-custom", text)

    def test_a_retry_that_applies_only_dhcp_does_not_repeat_the_dns_restart_hint(self):
        self.change({"dns/pdns.conf": "loglevel=5\n", "dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        self.apply()
        os.unlink(self.log + ".fail.systemctl.restart")
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        text = self.decoded_mails()[-1]
        last = text[text.rindex("Applied on") :]
        self.assertIn("dhcp", last.splitlines()[0])
        self.assertNotIn("systemctl restart pdns-custom", last)

    def test_a_mirror_that_moves_during_postfix_check_is_not_reloaded(self):
        from unittest import mock

        module = self.load_module()
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        real = module.run

        def run_and_sync(cmd, *args, **kwargs):
            result = real(cmd, *args, **kwargs)
            if cmd and cmd[0] == self.tools["postfix-cmd"] and cmd[-1] == "check":
                self.write(os.path.join(self.mirror, "postfix", "gatehost", "etc", "postfix", "main.cf"), "ok 3\n")
            return result

        code, err = self.run_in_process(
            module,
            mock.patch.object(module, "run", run_and_sync),
            ("--apply",),
            dict(self.apply_env, HOME_WARDENETTE_POSTCONF=self.fake_postfix, HOME_WARDENETTE_POSTFIX_ETC=self.etc),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("HOME_WARDENETTE_APPLY_PENDING", err)
        self.assertEqual([c for c in self.calls() if "reload" in c], [])

    def test_a_live_check_that_cannot_run_does_not_drop_what_is_owed(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.commit({"dns/zones.yml": "ok 1\nMARK=%s\n" % self.live})
        self.sync()
        self.write(os.path.join(self.live, "LIVE_BROKEN"), "")
        code, out = self.apply()
        self.assertIn("HOME_WARDENETTE_LIVE_DNS_PENDING", out)
        os.unlink(os.path.join(self.live, "LIVE_BROKEN"))
        code, out = self.gate("--check", **self.apply_env)
        self.assertIn("HOME_WARDENETTE_APPLY_OWED", out)
        code, out = self.apply()
        self.assertIn("restart isc-dhcp-server", " ".join(self.calls()))

    def test_the_restart_hint_is_a_command_that_can_be_pasted(self):
        self.change({"dns/pdns.conf": "loglevel=5\n"})
        self.apply()
        text = self.decoded_mails()[-1]
        self.assertIn("`systemctl restart pdns-custom` is still to do", text)

    def test_a_forced_apply_still_names_the_restart_a_changed_startup_file_needs(self):
        self.change({"dns/pdns.conf": "loglevel=5\n"})
        self.gate("--apply", "--force", **self.apply_env)
        self.assertIn("systemctl restart pdns-custom", self.decoded_mails()[-1])

    def test_a_command_ended_by_a_signal_is_a_failure_not_a_sync_race(self):
        from unittest import mock

        module = self.load_module()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        real = module.run

        def killed(cmd, *args, **kwargs):
            return (
                (-1, "terminated by SIGHUP")
                if cmd[0] == self.tools["systemctl"] and cmd[1] == "restart"
                else real(cmd, *args, **kwargs)
            )

        code, err = self.run_in_process(module, mock.patch.object(module, "run", killed), ("--apply",), self.apply_env)
        self.assertEqual(code, 1, err)
        self.assertIn("HOME_WARDENETTE_APPLY_FAILED", err)
        self.assertNotIn("APPLY_PENDING", err)

    def test_a_dead_postfix_master_after_the_reload_is_a_failure(self):
        self.change({"postfix/gatehost/etc/postfix/main.cf": "ok 2\n"})
        self.fail_tool("postfix-cmd.status")
        code, out = self.apply()
        self.assertEqual(code, 1, out)
        self.assertIn("postfix status after the reload", out)

    def test_a_repeated_evaluation_of_a_confirmed_head_applies_nothing(self):
        self.gate(
            "--check", "--force", **self.apply_env
        )  # leaves nothing unfinished here, so make it unfinished by hand
        self.write(os.path.join(self.state, "first-seen"), "%s 1" % sh("git", "rev-parse", "HEAD", cwd=self.clone))
        code, out = self.apply()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), [])

    def test_sync_races_do_not_count_toward_the_give_up(self):
        from unittest import mock

        module = self.load_module()
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        for turn in range(4):

            def validate_then_sync(cfg, turn=turn):
                self.write(os.path.join(self.mirror, "dhcp", "dhcpd.conf"), "race %d\n" % turn)
                return 0, ""

            self.run_in_process(
                module,
                mock.patch.object(module, "validate_dhcp", validate_then_sync),
                ("--apply",),
                dict(self.apply_env, HOME_WARDENETTE_APPLY_TRIES="2"),
            )
            self.sync()
        code, out = self.apply(HOME_WARDENETTE_APPLY_TRIES="2")
        self.assertEqual(code, 0, out)
        self.assertNotIn("GAVE_UP", out)

    def test_check_force_does_not_clear_a_give_up(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        for _ in range(3):
            self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
        self.gate("--check", "--force", **self.apply_env)
        code, out = self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
        self.assertIn("HOME_WARDENETTE_APPLY_GAVE_UP", out)

    def test_the_give_up_message_does_not_grow_from_run_to_run(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        for _ in range(3):
            self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
        sizes = []
        for _ in range(3):
            self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
            with open(os.path.join(self.state, "last-error")) as handle:
                sizes.append(len(handle.read()))
        self.assertEqual(len(set(sizes)), 1, sizes)

    def test_force_after_a_give_up_resets_the_attempts_and_applies_again(self):
        self.change({"dhcp/dhcpd.conf": "ok 2\n"})
        self.fail_tool("systemctl.restart")
        for _ in range(4):
            self.apply(HOME_WARDENETTE_APPLY_TRIES="3")
        os.unlink(self.log + ".fail.systemctl.restart")
        code, out = self.gate("--apply", "--force", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertIn("HOME_WARDENETTE_CONFIRMED", out)

    def test_a_hold_stops_even_a_forced_run(self):
        self.write(os.path.join(os.makedirs(self.state, exist_ok=True) or self.state, "HOLD"), "")
        code, out = self.gate("--apply", "--force", **self.apply_env)
        self.assertIn("HOME_WARDENETTE_HELD", out)
        self.assertEqual(self.calls(), [])

    def test_force_applies_every_area_again(self):
        before = len(self.calls())
        code, out = self.apply(**{})
        self.assertEqual(len(self.calls()), before)
        code, out = self.gate("--apply", "--force", **self.apply_env)
        self.assertEqual(code, 0, out)
        self.assertEqual(len([c for c in self.calls() if "restart isc-dhcp-server" in c]), 1)
        self.assertIn("pdns_control", " ".join(self.calls()))

    def test_a_bad_numeric_setting_is_refused(self):
        code, out = self.apply(HOME_WARDENETTE_APPLY_TRIES="x")
        self.assertEqual(code, 2)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)


if __name__ == "__main__":
    unittest.main()
