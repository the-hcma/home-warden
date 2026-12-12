"""Tests for the --pull mode of app/home_wardenette.py. No network: a local bare repository stands in for GitHub, and the mail
command is a stub that records what would be sent. Needs git.

Run: uv run pytest tests/python/test_home_wardenette_pull.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.normpath(os.path.join(HERE, "..", "..", "app", "home_wardenette.py"))

EXTRA_PATH = [
    d for d in ("/opt/homebrew/opt/util-linux/bin", "/opt/homebrew/opt/coreutils/libexec/gnubin") if os.path.isdir(d)
]
PATH = os.pathsep.join(EXTRA_PATH + [os.environ.get("PATH", "")])
HAVE_TOOLS = shutil.which("git", path=PATH) is not None

GIT_ENV = {
    "PATH": PATH,
    "HOME": "/nonexistent",
    "GIT_CONFIG_GLOBAL": os.devnull,  # the developer's global config signs commits and sets other policy
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.test",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.test",
}


def git(cwd, *args):
    return subprocess.run(
        ["git", "-C", cwd, *args], env=GIT_ENV, capture_output=True, text=True, check=True
    ).stdout.strip()


@unittest.skipUnless(HAVE_TOOLS, "git is required")
class Pull(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="home-wardenette-pull-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.origin = os.path.join(self.tmp, "origin.git")
        self.seed = os.path.join(self.tmp, "seed")
        self.checkout = os.path.join(self.tmp, "checkout")
        self.state = os.path.join(self.tmp, "state")
        self.mail_out = os.path.join(self.tmp, "mail.out")
        self.mail_cmd = os.path.join(self.tmp, "mailstub")
        with open(self.mail_cmd, "w") as handle:
            handle.write('#!/bin/sh\ncat >> "%s"\necho "-----" >> "%s"\n' % (self.mail_out, self.mail_out))
        os.chmod(self.mail_cmd, 0o755)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", self.origin], env=GIT_ENV, check=True)
        subprocess.run(["git", "clone", "-q", self.origin, self.seed], env=GIT_ENV, check=True, capture_output=True)
        self.commit(self.seed, "a.txt", "one")
        git(self.seed, "push", "-q", "origin", "HEAD:main")
        subprocess.run(["git", "clone", "-q", self.origin, self.checkout], env=GIT_ENV, check=True, capture_output=True)

    def commit(self, repo, name, text):
        with open(os.path.join(repo, name), "w") as handle:
            handle.write(text)
        git(repo, "add", name)
        git(repo, "commit", "-q", "-m", "change " + text)

    def push_upstream(self, name, text):
        self.commit(self.seed, name, text)
        git(self.seed, "push", "-q", "origin", "HEAD:main")

    def test_where_the_checkout_lives_has_no_default(self):
        for name in ("HOME_WARDENETTE_PULL_CHECKOUT", "HOME_WARDENETTE_GIT_DIR"):
            for mode in ("--pull", "--pull --status"):
                result = self.run_pull(*mode.split()[1:], **{name: ""})
                out = result.stdout + result.stderr
                self.assertEqual(result.returncode, 2, out)
                self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
                self.assertIn("%s is not set" % name, out)

    def run_pull(self, *args, **overrides):
        env = dict(GIT_ENV)
        env.update(
            {
                "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
                "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
                "HOME_WARDENETTE_PULL_STATE": self.state,
                "HOME_WARDENETTE_PULL_GIT_TIMEOUT": "20",
                "HOME_WARDENETTE_PULL_STALE_AFTER": "3600",
                "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
                "HOME_WARDENETTE_MAIL_TO": "root",
                # Isolate from a developer's exported override (e.g. ending in .lock).
                "HOME_WARDENETTE_REPO_LOCK": "",
            }
        )
        env.update(overrides)
        return subprocess.run(
            [sys.executable, SCRIPT, "--pull", *args], env=env, capture_output=True, text=True, timeout=60
        )

    def mails(self):
        if not os.path.exists(self.mail_out):
            return 0
        with open(self.mail_out) as handle:
            return handle.read().count("-----")

    def age(self, path, seconds):
        old = os.path.getmtime(path) - seconds
        os.utime(path, (old, old))

    def fake_ps(self, listing, status=0, during=""):
        """A directory to put first on PATH whose `ps` runs the shell snippet `during` (a change made while the process list is read) and
        then prints `listing`."""
        bin_dir = os.path.join(self.tmp, "psbin")
        os.makedirs(bin_dir, exist_ok=True)
        with open(os.path.join(bin_dir, "ps"), "w") as handle:
            handle.write("#!/bin/sh\n%s\nprintf '%%s' '%s'\nexit %d\n" % (during, listing, status))
        os.chmod(os.path.join(bin_dir, "ps"), 0o755)
        return {"PATH": bin_dir + os.pathsep + PATH}

    def test_a_stale_index_lock_is_removed_and_the_pull_then_succeeds(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        self.push_upstream("b.txt", "two")
        result = self.run_pull(**self.fake_ps("bash\n"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_STALE_LOCK_REMOVED path=index.lock", result.stdout)
        self.assertFalse(os.path.exists(lock))
        self.assertIn("HOME_WARDENETTE_PULL_UPDATED", result.stdout)

    def test_a_stale_ref_lock_under_refs_is_removed(self):
        lock = os.path.join(self.checkout, ".git", "refs", "remotes", "origin", "main.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        self.push_upstream("b.txt", "two")
        result = self.run_pull(**self.fake_ps("bash\n"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(os.path.exists(lock))

    def test_a_young_lock_is_left_alone_and_the_merge_fails(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.push_upstream("b.txt", "two")
        result = self.run_pull(**self.fake_ps("bash\n"))
        self.assertTrue(os.path.exists(lock))
        self.assertNotIn("STALE_LOCK_REMOVED", result.stdout)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_NOT_FAST_FORWARD", result.stdout + result.stderr)

    def test_a_stale_lock_is_kept_while_any_git_process_runs(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        result = self.run_pull(**self.fake_ps("bash\n/usr/bin/git\n"))
        self.assertTrue(os.path.exists(lock))
        self.assertNotIn("STALE_LOCK_REMOVED", result.stdout)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_STALE_LOCK_KEPT reason=git-running locks=1", result.stdout)

    def test_a_lock_refreshed_while_the_process_list_is_read_is_kept(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        result = self.run_pull(**self.fake_ps("bash\n", during="touch '%s'" % lock))
        self.assertTrue(os.path.exists(lock), result.stdout + result.stderr)
        self.assertNotIn("STALE_LOCK_REMOVED", result.stdout)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_STALE_LOCK_CHANGED path=index.lock", result.stdout)

    def test_a_lock_replaced_by_a_new_file_while_the_process_list_is_read_is_kept(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        result = self.run_pull(**self.fake_ps("bash\n", during="rm -f '%s' && : > '%s'" % (lock, lock)))
        self.assertTrue(os.path.exists(lock), result.stdout + result.stderr)
        self.assertNotIn("STALE_LOCK_REMOVED", result.stdout)
        self.assertIn("HOME_WARDENETTE_PULL_STALE_LOCK_CHANGED", result.stdout)
        self.assertLess(time.time() - os.path.getmtime(lock), 600)  # it is the new, young file, not the old one

    def test_a_lock_replaced_by_a_directory_while_the_process_list_is_read_is_kept(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        result = self.run_pull(**self.fake_ps("bash\n", during="rm -f '%s' && mkdir '%s'" % (lock, lock)))
        self.assertTrue(os.path.isdir(lock), result.stdout + result.stderr)
        self.assertNotIn("STALE_LOCK_REMOVED", result.stdout)
        self.assertIn("HOME_WARDENETTE_PULL_STALE_LOCK_CHANGED", result.stdout)

    def test_an_unchanged_stale_lock_is_still_removed_when_another_lock_changed(self):
        keep = os.path.join(self.checkout, ".git", "index.lock")
        gone = os.path.join(self.checkout, ".git", "refs", "remotes", "origin", "main.lock")
        for path in (keep, gone):
            open(path, "w").close()
            self.age(path, 3600)
        result = self.run_pull(**self.fake_ps("bash\n", during="touch '%s'" % keep))
        self.assertTrue(os.path.exists(keep) and not os.path.exists(gone), result.stdout + result.stderr)
        self.assertIn("STALE_LOCK_CHANGED path=index.lock", result.stdout)
        self.assertIn("STALE_LOCK_REMOVED path=refs/remotes/origin/main.lock", result.stdout)

    def test_a_git_credential_helper_does_not_keep_a_stale_lock(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        result = self.run_pull(**self.fake_ps("bash\ngit-credential-cache--daemon\n"))
        self.assertFalse(os.path.exists(lock))
        self.assertIn("STALE_LOCK_REMOVED", result.stdout)

    def test_a_stale_lock_is_kept_when_the_process_list_cannot_be_read(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 3600)
        result = self.run_pull(**self.fake_ps("", status=1))
        self.assertTrue(os.path.exists(lock))
        self.assertNotIn("STALE_LOCK_REMOVED", result.stdout)
        self.assertIn("STALE_LOCK_KEPT reason=ps-failed", result.stdout)

    def test_the_threshold_can_be_changed_and_a_lock_directory_is_never_removed(self):
        lock = os.path.join(self.checkout, ".git", "index.lock")
        open(lock, "w").close()
        self.age(lock, 30)
        directory = os.path.join(self.checkout, ".git", "odd.lock")
        os.makedirs(directory)
        self.age(directory, 3600)
        result = self.run_pull(HOME_WARDENETTE_PULL_STALE_LOCK_AFTER="10", **self.fake_ps("bash\n"))
        self.assertFalse(os.path.exists(lock))
        self.assertTrue(os.path.isdir(directory))
        self.assertIn("path=index.lock", result.stdout)

    def test_unchanged_checkout_is_a_success_and_stamps_last_sync(self):
        result = self.run_pull()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_UNCHANGED head=", result.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.state, "last-sync")))

    def test_new_upstream_commit_is_fast_forwarded(self):
        before = git(self.checkout, "rev-parse", "--short", "HEAD")
        self.push_upstream("b.txt", "two")
        result = self.run_pull()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        after = git(self.checkout, "rev-parse", "--short", "HEAD")
        self.assertNotEqual(before, after)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_UPDATED from=%s to=%s files=1" % (before, after), result.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.checkout, "b.txt")))

    def test_a_checkout_that_is_only_ahead_of_upstream_is_not_a_successful_pull(self) -> None:
        # `merge --ff-only` exits 0 and changes nothing when HEAD is ahead of upstream. The gate rejects such a checkout, so
        # recording a sync would clear the outage state and keep the staleness alarm quiet while nothing can be applied.
        self.run_pull()  # a first, successful pull stamps last-sync and clears everything
        self.assertTrue(os.path.exists(os.path.join(self.state, "last-sync")))
        os.unlink(os.path.join(self.state, "last-sync"))
        self.commit(self.checkout, "local.txt", "local")  # one local commit, upstream has not moved
        result = self.run_pull()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_NOT_FAST_FORWARD", result.stdout)
        self.assertIn("ahead/behind=1/0", result.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-sync")))  # no sync was recorded
        self.assertTrue(os.path.exists(os.path.join(self.state, "first-failure")))  # the outage clock started

    def test_a_diverged_checkout_fails_with_the_counts_and_is_not_merged(self):
        self.commit(self.checkout, "local.txt", "local")
        self.push_upstream("b.txt", "two")
        head = git(self.checkout, "rev-parse", "HEAD")
        result = self.run_pull()
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_NOT_FAST_FORWARD", result.stdout)
        self.assertIn("ahead/behind=1/1", result.stdout)
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), head)
        self.assertTrue(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-sync")))
        self.assertEqual(self.mails(), 0)  # a fresh failure does not mail yet

    def test_fetch_still_records_upstream_when_the_fast_forward_fails(self):
        self.commit(self.checkout, "local.txt", "local")
        self.push_upstream("b.txt", "two")
        upstream = git(self.seed, "rev-parse", "--short", "HEAD")
        self.run_pull()
        self.assertEqual(git(self.checkout, "rev-parse", "--short", "origin/main"), upstream)
        status = self.run_pull("--status")
        self.assertEqual(status.returncode, 0)
        self.assertIn("1 ahead, 1 behind", status.stdout)
        self.assertIn("failing since", status.stdout)

    def test_a_long_outage_mails_root_once_and_a_success_clears_it(self):
        git(self.checkout, "remote", "set-url", "origin", os.path.join(self.tmp, "does-not-exist.git"))
        first = self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="0")
        self.assertEqual(first.returncode, 1)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_FETCH_FAILED", first.stdout)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_ALERT_SENT to=root", first.stdout)
        self.assertEqual(self.mails(), 1)
        with open(self.mail_out) as handle:
            mail = handle.read()
        self.assertIn("To: root", mail)
        self.assertIn("Subject: home-wardenette pull on ", mail)
        self.assertIn("HOME_WARDENETTE_PULL_FETCH_FAILED", mail)
        second = self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="0")
        self.assertEqual(second.returncode, 1)
        self.assertEqual(self.mails(), 1)  # once per outage
        git(self.checkout, "remote", "set-url", "origin", self.origin)
        third = self.run_pull()
        self.assertEqual(third.returncode, 0, third.stdout + third.stderr)
        for name in ("first-failure", "alerted", "last-error"):
            self.assertFalse(os.path.exists(os.path.join(self.state, name)), name)
        # a new outage after the recovery mails again
        git(self.checkout, "remote", "set-url", "origin", os.path.join(self.tmp, "does-not-exist.git"))
        self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="0")
        self.assertEqual(self.mails(), 2)

    def test_a_failed_mail_is_retried_on_the_next_run(self):
        git(self.checkout, "remote", "set-url", "origin", os.path.join(self.tmp, "does-not-exist.git"))
        bad = os.path.join(self.tmp, "badmail")
        with open(bad, "w") as handle:
            handle.write("#!/bin/sh\nexit 1\n")
        os.chmod(bad, 0o755)
        result = self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="0", HOME_WARDENETTE_MAIL_CMD=bad)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_ALERT_FAILED", result.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.state, "alerted")))
        self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="0")
        self.assertEqual(self.mails(), 1)

    def test_a_failure_shorter_than_the_threshold_does_not_mail(self):
        git(self.checkout, "remote", "set-url", "origin", os.path.join(self.tmp, "does-not-exist.git"))
        result = self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="3600")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.mails(), 0)

    def test_a_run_that_finds_the_lock_held_does_nothing(self):
        import fcntl

        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "lock"), "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)  # held by this process for the duration of the run
            result = self.run_pull()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_BUSY", result.stdout)

    def test_a_held_repo_lock_makes_the_pull_busy(self):
        # #328 finding 15/17: shared repo lock excludes the gate from a concurrent pull (and covers git on the
        # pinned directory while either mode runs).
        import fcntl

        repo_lock = os.path.join(self.tmp, "shared-repo-lock")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            result = self.run_pull(HOME_WARDENETTE_REPO_LOCK=repo_lock)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_BUSY", result.stdout)
        self.assertIn(repo_lock, result.stdout)

    def test_a_mail_flush_budget_below_one_send_is_a_bad_setting(self) -> None:
        # --pull does not flush queued mail, but validates the same floor so a too-low override fails both units alike.
        # run_pull is the established entrypoint check in this suite (not a stubbed subprocess), matching sibling BAD_SETTING tests.
        for value in ("65", "70"):
            with self.subTest(budget=value):
                result = self.run_pull(HOME_WARDENETTE_MAIL_FLUSH_BUDGET_SEC=value)
                out = result.stdout + result.stderr
                self.assertEqual(result.returncode, 2, out)
                self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
                self.assertIn("MAIL_FLUSH_BUDGET_SEC", out)

    def test_repo_lock_must_not_end_in_lock_suffix(self):
        bad = os.path.join(self.checkout, ".git", "repo.lock")
        result = self.run_pull(HOME_WARDENETTE_REPO_LOCK=bad)
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn(".lock", out)

    def test_repo_lock_override_must_be_absolute(self):
        result = self.run_pull(HOME_WARDENETTE_REPO_LOCK="relative-repo-lock")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("absolute", out)

    def test_repo_lock_must_not_live_under_pull_state(self):
        bad = os.path.join(self.state, "last-error")
        result = self.run_pull(HOME_WARDENETTE_REPO_LOCK=bad)
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state directory", out)

    def test_repo_lock_must_not_live_under_the_checkout(self):
        bad = os.path.join(self.checkout, "README.md")
        result = self.run_pull(HOME_WARDENETTE_REPO_LOCK=bad)
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("pull checkout", out)

    def test_repo_lock_must_not_live_under_the_git_directory(self):
        bad = os.path.join(self.checkout, ".git", "refs", "heads", "main")
        result = self.run_pull(HOME_WARDENETTE_REPO_LOCK=bad)
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("git directory", out)

    def test_repo_lock_must_not_live_under_gate_state(self):
        # Cross-mode: --pull refuses a path under HOME_WARDENETTE_STATE when that env is visible to it.
        gate_state = os.path.join(self.tmp, "gate-state")
        os.makedirs(gate_state, exist_ok=True)
        bad = os.path.join(gate_state, "apply-enabled")
        result = self.run_pull(HOME_WARDENETTE_STATE=gate_state, HOME_WARDENETTE_REPO_LOCK=bad)
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state directory", out)

    def test_repo_lock_must_not_alias_the_pull_state_lock(self):
        alias = os.path.join(self.state, "lock")
        result = self.run_pull(HOME_WARDENETTE_REPO_LOCK=alias)
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, out)
        self.assertIn("HOME_WARDENETTE_BAD_SETTING", out)
        self.assertIn("state lock", out)

    def test_pull_status_does_not_take_the_repo_lock(self):
        import fcntl

        repo_lock = os.path.join(self.tmp, "shared-repo-lock-status")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            result = self.run_pull("--status", HOME_WARDENETTE_REPO_LOCK=repo_lock)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("HOME_WARDENETTE_PULL_BUSY", result.stdout)
        self.assertIn("head:", result.stdout)

    def test_pull_status_tolerates_an_invalid_repo_lock_setting(self):
        result = self.run_pull("--status", HOME_WARDENETTE_REPO_LOCK="/tmp/repo.lock")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        self.assertIn("head:", result.stdout)
        self.assertNotIn("HOME_WARDENETTE_BAD_SETTING", out)

    def test_a_lock_error_other_than_contention_is_a_failure(self):
        import errno
        import importlib.machinery
        import importlib.util
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_lock_under_test", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_lock_under_test", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        # Repo lock is acquired first; let it succeed so this still covers the pull-state flock path.
        real_flock = module.fcntl.flock
        calls = {"n": 0}

        def enolck(fd, op):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_flock(fd, op)
            raise OSError(errno.ENOLCK, "No locks available")

        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(module.fcntl, "flock", enolck),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 2, text)
        self.assertIn("HOME_WARDENETTE_PULL_LOCK_FAILED", text)
        self.assertNotIn("HOME_WARDENETTE_PULL_BUSY", text)
        # #328 finding 7: without the lock, leave shared outage state alone (no race with a concurrent success).
        self.assertFalse(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-error")))

    def test_a_lock_permission_error_is_a_failure_not_busy(self):
        import errno
        import importlib.machinery
        import importlib.util
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_eacces_under_test", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_eacces_under_test", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        real_flock = module.fcntl.flock
        calls = {"n": 0}

        def eacces(fd, op):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_flock(fd, op)
            raise OSError(errno.EACCES, "Permission denied")

        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(module.fcntl, "flock", eacces),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 2, text)
        self.assertIn("HOME_WARDENETTE_PULL_LOCK_FAILED", text)
        self.assertNotIn("HOME_WARDENETTE_PULL_BUSY", text)

    def test_a_repo_lock_error_other_than_contention_is_a_failure(self):
        import errno
        import importlib.machinery
        import importlib.util
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_repo_lock_under_test", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_repo_lock_under_test", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        real_flock = module.fcntl.flock
        calls = {"n": 0}

        def enolck(fd, op):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError(errno.ENOLCK, "No locks available")
            return real_flock(fd, op)  # state lock must succeed so the outage can be recorded

        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(module.fcntl, "flock", enolck),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        # Persistent repo-lock failure records an outage under the state lock (staleness mail / --pull --status).
        self.assertEqual(code, 1, text)
        self.assertIn("HOME_WARDENETTE_REPO_LOCK_FAILED", text)
        self.assertNotIn("HOME_WARDENETTE_PULL_BUSY", text)
        self.assertTrue(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertTrue(os.path.exists(os.path.join(self.state, "last-error")))

    def test_an_unopenable_repo_lock_with_git_dir_records_an_outage(self):
        # Directory at the lock path: open_lock_file fails while git_dir exists → REPO_LOCK_UNWRITABLE via pull_fail.
        repo_lock = os.path.join(self.tmp, "repo-lock-as-dir")
        os.makedirs(repo_lock)
        result = self.run_pull(HOME_WARDENETTE_REPO_LOCK=repo_lock)
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 1, out)
        self.assertIn("HOME_WARDENETTE_REPO_LOCK_UNWRITABLE", out)
        self.assertTrue(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertTrue(os.path.exists(os.path.join(self.state, "last-error")))

    def test_a_repo_lock_failure_after_an_earlier_same_second_sync_is_recorded(self) -> None:
        # A sync at T+0.1 must not suppress a repo-lock failure observed at T+0.8 (same truncated second).
        import errno
        import importlib.machinery
        import importlib.util
        import io
        import time
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_repo_lock_earlier_sync", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_repo_lock_earlier_sync", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        os.makedirs(self.state, exist_ok=True)
        now = float(int(time.time()))
        with open(os.path.join(self.state, "last-sync"), "w") as handle:
            handle.write("%.6f\n" % (now + 0.1))

        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(module.time, "time", return_value=now + 0.8),
            mock.patch.object(module, "open_lock_file", side_effect=OSError(errno.EACCES, "Permission denied")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 1, text)
        self.assertIn("HOME_WARDENETTE_REPO_LOCK_UNWRITABLE", text)
        self.assertNotIn("HOME_WARDENETTE_PULL_REPO_LOCK_SUPERSEDED", text)
        self.assertTrue(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertTrue(os.path.exists(os.path.join(self.state, "last-error")))

    def test_a_repo_lock_failure_superseded_by_a_newer_sync_is_not_recorded(self) -> None:
        # Another pull can sync later in the same second and clear the outage before this run takes the state lock.
        import errno
        import importlib.machinery
        import importlib.util
        import io
        import time
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_repo_lock_superseded", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_repo_lock_superseded", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        os.makedirs(self.state, exist_ok=True)
        now = float(int(time.time()))
        with open(os.path.join(self.state, "last-sync"), "w") as handle:
            handle.write("%.6f\n" % (now + 0.8))

        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(module.time, "time", return_value=now + 0.1),
            mock.patch.object(module, "open_lock_file", side_effect=OSError(errno.EACCES, "Permission denied")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("HOME_WARDENETTE_PULL_REPO_LOCK_SUPERSEDED", text)
        self.assertFalse(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-error")))

    def test_a_git_dir_that_returns_while_waiting_retries_the_repo_lock_path(self) -> None:
        # missing_git must not record PULL_NO_GIT_DIR when the directory is back under the state lock.
        import importlib.machinery
        import importlib.util
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_git_dir_returned", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_git_dir_returned", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        git_dir = os.path.join(self.checkout, ".git")
        seen = {"n": 0}
        real_isdir = module.os.path.isdir

        def isdir(path: str) -> bool:
            if module.os.path.abspath(path) == module.os.path.abspath(git_dir):
                seen["n"] += 1
                # First check: missing. Under the state lock (second check from missing_git): present.
                return seen["n"] > 1
            return real_isdir(path)

        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": git_dir,
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(module.os.path, "isdir", isdir),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 0, text)
        self.assertNotIn("HOME_WARDENETTE_PULL_NO_GIT_DIR", text)
        self.assertTrue(
            "HOME_WARDENETTE_PULL_UNCHANGED" in text or "HOME_WARDENETTE_PULL_UPDATED" in text,
            text,
        )

    def test_a_busy_state_lock_after_repo_lock_failure_is_busy_not_an_outage(self):
        import errno
        import fcntl
        import importlib.machinery
        import importlib.util
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_repo_lock_busy_state", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_repo_lock_busy_state", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        real_flock = module.fcntl.flock
        calls = {"n": 0}

        def repo_enolck_then_real(fd, op):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError(errno.ENOLCK, "No locks available")
            return real_flock(fd, op)  # hits the held state lock → EAGAIN → BUSY

        os.makedirs(self.state, exist_ok=True)
        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with open(os.path.join(self.state, "lock"), "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(module.fcntl, "flock", repo_enolck_then_real),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("HOME_WARDENETTE_PULL_BUSY", text)
        self.assertFalse(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-error")))

    def test_a_state_lock_error_after_repo_lock_failure_writes_no_outage(self):
        import errno
        import importlib.machinery
        import importlib.util
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_repo_lock_state_enolck", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_repo_lock_state_enolck", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        def enolck(_fd, _op):
            raise OSError(errno.ENOLCK, "No locks available")

        env = {
            "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
            "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
            "HOME_WARDENETTE_PULL_STATE": self.state,
            "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            "HOME_WARDENETTE_MAIL_TO": "root",
            "HOME_WARDENETTE_REPO_LOCK": "",
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATH": PATH,
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(module.fcntl, "flock", enolck),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = module.main(["--pull"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 2, text)
        self.assertIn("HOME_WARDENETTE_REPO_LOCK_FAILED", text)
        self.assertIn("HOME_WARDENETTE_PULL_LOCK_FAILED", text)
        self.assertFalse(os.path.exists(os.path.join(self.state, "first-failure")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-error")))

    def test_status_changes_nothing_and_survives_a_missing_checkout(self):
        result = self.run_pull("--status")
        self.assertEqual(result.returncode, 0)
        self.assertIn("head:", result.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-sync")))
        missing = self.run_pull("--status", HOME_WARDENETTE_PULL_CHECKOUT=os.path.join(self.tmp, "nope"))
        self.assertEqual(missing.returncode, 0)  # --status reports "?" instead of failing

    def test_a_dirty_checkout_fails_only_when_the_local_change_overlaps_the_update(self):
        with open(os.path.join(self.checkout, "unrelated.txt"), "w") as handle:
            handle.write("scratch")  # untracked and not touched by the update: still fast-forwards
        self.push_upstream("b.txt", "two")
        self.assertEqual(self.run_pull().returncode, 0)
        with open(os.path.join(self.checkout, "a.txt"), "w") as handle:
            handle.write("edited locally")  # tracked, and the next upstream commit changes it
        self.push_upstream("a.txt", "changed upstream")
        result = self.run_pull()
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_NOT_FAST_FORWARD", result.stdout)
        with open(os.path.join(self.checkout, "a.txt")) as handle:
            self.assertEqual(handle.read(), "edited locally")

    def test_a_rewritten_dot_git_file_and_a_hook_are_never_followed(self):
        # A layout where the work tree has a `.git` FILE pointing at a git directory elsewhere. Anyone who can write
        # to the work tree (an NFS export) can rewrite that file; the script must use the pinned git directory instead.
        # The hostile directory is a working clone of the same origin, so following it would succeed and move IT, not
        # the pinned one: the assertions below tell the two apart.
        wt = os.path.join(self.tmp, "wt")
        real = os.path.join(self.tmp, "real.git")
        subprocess.run(
            ["git", "clone", "-q", "--separate-git-dir", real, self.origin, wt],
            env=GIT_ENV,
            check=True,
            capture_output=True,
        )
        evil = os.path.join(self.tmp, "evil.git")
        subprocess.run(
            ["git", "clone", "-q", "--separate-git-dir", evil, self.origin, os.path.join(self.tmp, "evil-wt")],
            env=GIT_ENV,
            check=True,
            capture_output=True,
        )
        marker = os.path.join(self.tmp, "HOOK-RAN")
        for repo in (evil, real):  # a hook in either directory must stay off
            os.makedirs(os.path.join(repo, "hooks"), exist_ok=True)
            path = os.path.join(repo, "hooks", "post-merge")
            with open(path, "w") as handle:
                handle.write('#!/bin/sh\ntouch "%s"\n' % marker)
            os.chmod(path, 0o755)
        with open(os.path.join(wt, ".git"), "w") as handle:
            handle.write("gitdir: %s\n" % evil)
        self.push_upstream("b.txt", "two")
        upstream = git(self.seed, "rev-parse", "HEAD")
        evil_before = git(evil, "rev-parse", "HEAD")
        result = self.run_pull(HOME_WARDENETTE_PULL_CHECKOUT=wt, HOME_WARDENETTE_GIT_DIR=real)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("NOTE: HOME_WARDENETTE_PULL_UPDATED", result.stdout)
        self.assertEqual(git(real, "rev-parse", "HEAD"), upstream, "the pinned git directory is the one that moved")
        self.assertEqual(
            git(evil, "rev-parse", "HEAD"), evil_before, "the git directory named by the .git file was left alone"
        )
        self.assertTrue(os.path.exists(os.path.join(wt, "b.txt")))
        self.assertFalse(os.path.exists(marker), "a post-merge hook ran")

    def test_a_truncated_first_failure_stamp_does_not_disable_the_alarm(self):
        git(self.checkout, "remote", "set-url", "origin", os.path.join(self.tmp, "does-not-exist.git"))
        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "first-failure"), "w") as handle:
            handle.write("")  # empty, as after a full disk
        result = self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="0")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("syntax error", result.stdout + result.stderr)
        self.assertEqual(self.mails(), 1)
        with open(os.path.join(self.state, "first-failure")) as handle:
            self.assertTrue(handle.read().strip().isdigit())

    def test_a_missing_checkout_counts_toward_the_alarm(self):
        result = self.run_pull(
            HOME_WARDENETTE_PULL_CHECKOUT=os.path.join(self.tmp, "gone"), HOME_WARDENETTE_PULL_STALE_AFTER="0"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_NO_CHECKOUT", result.stdout)
        self.assertEqual(self.mails(), 1)
        self.assertTrue(os.path.exists(os.path.join(self.state, "first-failure")))

    def test_a_missing_git_directory_counts_toward_the_alarm(self):
        result = self.run_pull(
            HOME_WARDENETTE_GIT_DIR=os.path.join(self.tmp, "no-such.git"), HOME_WARDENETTE_PULL_STALE_AFTER="0"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_NO_GIT_DIR", result.stdout)
        self.assertEqual(self.mails(), 1)

    def test_a_missing_git_directory_with_a_held_external_lock_still_records_an_outage(self):
        # An absolute override outside git_dir can open while git_dir is missing; do not treat that as BUSY.
        import fcntl

        repo_lock = os.path.join(self.tmp, "external-repo-lock")
        with open(repo_lock, "w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.run_pull(
                HOME_WARDENETTE_GIT_DIR=os.path.join(self.tmp, "no-such.git"),
                HOME_WARDENETTE_REPO_LOCK=repo_lock,
                HOME_WARDENETTE_PULL_STALE_AFTER="0",
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_NO_GIT_DIR", result.stdout)
        self.assertNotIn("HOME_WARDENETTE_PULL_BUSY", result.stdout)
        self.assertEqual(self.mails(), 1)

    def test_an_unopenable_lock_file_is_a_failure_not_a_busy_run(self):
        os.makedirs(os.path.join(self.state, "lock"))  # a directory where the lock file should be
        result = self.run_pull()
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR: HOME_WARDENETTE_PULL_STATE_UNWRITABLE", result.stdout)
        self.assertNotIn("HOME_WARDENETTE_PULL_BUSY", result.stdout)

    def test_a_failed_diff_or_count_is_a_question_mark_not_git_error_text(self):
        # git diff and git rev-list fail (a wrapper first on PATH): the counts must be "?", never git's error message.
        wrapper_dir = os.path.join(self.tmp, "wrap")
        os.makedirs(wrapper_dir)
        real_git = shutil.which("git", path=PATH)
        wrapper = os.path.join(wrapper_dir, "git")
        with open(wrapper, "w") as handle:
            handle.write(
                '#!/bin/sh\nfor a in "$@"; do case "$a" in diff|rev-list) echo "fatal: stub failure"; exit 128;; esac; done\nexec "%s" "$@"\n'
                % real_git
            )
        os.chmod(wrapper, 0o755)
        env = {"PATH": wrapper_dir + os.pathsep + PATH}
        self.push_upstream("b.txt", "two")
        result = self.run_pull(**env)
        self.assertIn("files=?", result.stdout)
        self.assertNotIn("fatal", result.stdout)
        self.commit(self.checkout, "local.txt", "local")
        self.push_upstream("c.txt", "three")
        diverged = self.run_pull(**env)
        self.assertIn("ahead/behind=?", diverged.stdout)
        self.assertNotIn("fatal: stub", diverged.stdout)

    def test_every_git_call_has_a_timeout(self):
        import importlib.machinery
        import importlib.util
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_under_test", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_under_test", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        seen = []
        real = subprocess.Popen

        class Spy(real):
            def communicate(self, input=None, timeout=None):
                seen.append(timeout)
                return super().communicate(input, timeout)

        cfg = {"checkout": self.checkout, "git_dir": os.path.join(self.checkout, ".git"), "git_timeout": 17}
        with mock.patch.object(module.subprocess, "Popen", Spy):
            module.pull_git(cfg, "rev-parse", "HEAD")
            module.pull_git(cfg, "fetch", "--prune", "origin", timeout=5)
        self.assertEqual(seen, [17, 5])

    def test_git_trace_output_does_not_turn_a_healthy_pull_into_a_failure(self) -> None:
        # GIT_TRACE writes a different line to stderr for each git call. The revisions read after the merge must come from
        # stdout alone, or two healthy reads would "differ" and the pull would report a fast-forward failure.
        self.push_upstream("b.txt", "two")
        result = self.run_pull(GIT_TRACE="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("NOT_FAST_FORWARD", result.stdout + result.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.state, "last-sync")))

    def test_git_trace_output_does_not_inflate_the_updated_file_count(self) -> None:
        self.run_pull()
        self.push_upstream("b.txt", "two")
        result = self.run_pull(GIT_TRACE="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("files=1", result.stdout)  # one changed file, not one per trace line

    def test_a_short_abbreviation_setting_does_not_hide_an_update(self) -> None:
        git(self.checkout, "config", "core.abbrev", "4")  # git allows as few as 4 characters
        self.run_pull()
        self.push_upstream("b.txt", "two")
        result = self.run_pull()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("HOME_WARDENETTE_PULL_UPDATED", result.stdout)
        self.assertNotIn("HOME_WARDENETTE_PULL_UNCHANGED", result.stdout)
        unchanged = self.run_pull()
        self.assertIn("HOME_WARDENETTE_PULL_UNCHANGED", unchanged.stdout)

    def test_a_head_that_cannot_be_read_after_the_merge_is_not_recorded_as_a_sync(self) -> None:
        import contextlib
        import importlib.machinery
        import importlib.util
        import io
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_pull_under_test", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_pull_under_test", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        env = dict(GIT_ENV)  # the isolated git environment the other tests use
        env.update(
            {
                "HOME_WARDENETTE_PULL_CHECKOUT": self.checkout,
                "HOME_WARDENETTE_GIT_DIR": os.path.join(self.checkout, ".git"),
                "HOME_WARDENETTE_PULL_STATE": self.state,
                "HOME_WARDENETTE_MAIL_CMD": self.mail_cmd,
            }
        )
        real_pull_git = module.pull_git
        merged = []

        def failing_rev_parse_after_the_merge(cfg: dict, *args: str, **kwargs: object) -> tuple[int, str]:
            # The fetch and the merge run for real. Only afterwards do the full-revision reads fail (a timeout, say):
            # pull_head turns a failure into "?", and "?" equals "?", which the check that HEAD is upstream must not
            # read as agreement.
            result = real_pull_git(cfg, *args, **kwargs)
            if args[:1] == ("merge",) and result[0] == 0:
                merged.append(True)
            if merged and args[:1] == ("rev-parse",) and args[-1] in ("HEAD", "@{upstream}"):
                return 1, "fatal: simulated failure"
            return result

        out = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),  # only what run_pull() would pass, nothing inherited
            mock.patch.object(module, "pull_git", failing_rev_parse_after_the_merge),
            contextlib.redirect_stdout(out),
        ):
            code = module.pull(module.pull_settings())

        self.assertTrue(merged, "the merge did not run")
        self.assertEqual(code, 1, out.getvalue())
        self.assertIn(
            "HOME_WARDENETTE_PULL_HEAD_UNREADABLE", out.getvalue()
        )  # reached the guard, not an earlier failure
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-sync")))
        self.assertTrue(os.path.exists(os.path.join(self.state, "first-failure")))

    def test_the_callers_repository_variables_do_not_redirect_the_pull(self) -> None:
        # --git-dir and --work-tree do not override these: the fast-forward would update some other index (or object
        # store) and leave the checkout's own index at the old commit.
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.makedirs(os.path.join(elsewhere, "objects"))
        self.push_upstream("b.txt", "two")
        proc = self.run_pull(
            GIT_INDEX_FILE=os.path.join(elsewhere, "index"),
            GIT_OBJECT_DIRECTORY=os.path.join(elsewhere, "objects"),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("HOME_WARDENETTE_PULL_UPDATED", proc.stdout)
        self.assertFalse(os.path.exists(os.path.join(elsewhere, "index")))
        status = subprocess.run(
            ["git", "-C", self.checkout, "status", "--porcelain"],
            env=GIT_ENV,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual((status.returncode, status.stdout), (0, ""), status.stderr)

    def test_a_timeout_kills_a_child_that_ignores_sigterm_and_holds_no_pipe(self) -> None:
        import importlib.machinery
        import importlib.util
        import signal
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("wardenette_group_under_test", SCRIPT)
        spec = importlib.util.spec_from_loader("wardenette_group_under_test", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        tools = os.path.join(self.tmp, "tools")
        os.makedirs(tools)
        pid_file = os.path.join(tools, "child.pid")
        # A stand-in git: it dies on SIGTERM, its child ignores it and has closed the output pipes.
        with open(os.path.join(tools, "git"), "w") as handle:
            handle.write(
                "#!/bin/sh\n"
                "( trap '' TERM; exec >/dev/null 2>&1; exec sleep 60 ) &\n"
                'echo $! > "%s"\n'
                "exec sleep 60\n" % pid_file
            )
        os.chmod(os.path.join(tools, "git"), 0o755)
        cfg = {"git_dir": "/nonexistent", "checkout": "/nonexistent", "git_timeout": 1}
        with mock.patch.dict(os.environ, {"PATH": tools + os.pathsep + PATH}):
            status, out = module.pull_git(cfg, "fetch")
        self.assertEqual(status, 124, out)
        with open(pid_file) as handle:
            child = int(handle.read())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            # Not kill(pid, 0): it also succeeds for a zombie, which an init that does not reap can keep around.
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(child)], capture_output=True, text=True, timeout=10)
            if state.stdout.strip()[:1] in ("", "Z"):
                return
            time.sleep(0.05)
        os.kill(child, signal.SIGKILL)  # do not leave it behind
        self.fail("the child outlived the timeout")

    def test_an_outage_clock_that_cannot_be_recorded_is_reported_and_not_invented(self) -> None:
        # write_state uses a unique temp then os.replace onto the final path: a directory there fails even as root
        # (chmod 0555 on the state dir would not, because root ignores directory write bits).
        os.makedirs(self.state, exist_ok=True)
        os.makedirs(os.path.join(self.state, "first-failure"))
        shutil.rmtree(self.origin)
        proc = self.run_pull(HOME_WARDENETTE_PULL_STALE_AFTER="0")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("HOME_WARDENETTE_PULL_FETCH_FAILED", proc.stdout)  # the failure itself is still said
        self.assertIn("HOME_WARDENETTE_PULL_STATE_UNWRITABLE", proc.stdout)
        self.assertEqual(self.mails(), 0, proc.stdout)  # no threshold against a made-up start time

    def test_an_unwritable_last_error_does_not_restart_the_outage_clock(self) -> None:
        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "first-failure"), "w") as handle:
            handle.write("1000")  # an outage that started long ago
        os.makedirs(os.path.join(self.state, "last-error"))  # only last-error's replace fails
        shutil.rmtree(self.origin)
        proc = self.run_pull()
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("HOME_WARDENETTE_PULL_ALERT_SENT", proc.stdout)

    def test_an_unknown_argument_is_a_usage_error(self):
        result = self.run_pull("--bogus")
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
