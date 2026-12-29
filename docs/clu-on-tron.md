# Updating clu on tron

[clu](https://github.com/the-hcma/repository-helpers/blob/main/docs/clu.md) is the repository-helpers timer fleet (`github-repo-lint`, `audit-log-digest`, `secret-audit`, `dep-updater`) run in a container. On tron it runs the `the-hcma` instance under rootless podman, as user units named `clu-the-hcma-<job>`, installed from a JSON configuration. The rollout is tracked in [#452](https://github.com/the-hcma/home-warden/issues/452) and the design in repository-helpers#1081. This page is the procedure for keeping it current. How the installer works, the image and the schedules are in repository-helpers' `docs/clu.md`; the instance's own notes, install steps and secrets are in `hosts/tron/clu/README.md` of the configuration repository.

## What lives where

- **The configuration**: `hosts/tron/clu/the-hcma.json` in the configuration repository. It holds identifiers and references to credentials by file and name, never a secret, and its keys are sorted as `clu-config` requires.
- **The code**: the repository-helpers checkout on tron, `~/work/ai/repository-helpers`. The installer and the per-run render read `scripts/clu-config` from it.
- **The image**: the container image the units run. It is published to GHCR by repository-helpers' `container.yml` on every merge to `main`, and the `the-hcma` packages are public, so tron pulls them without a registry login.
- **Secrets**: systemd credentials under `/var/lib/repository-helpers/creds/` on tron, encrypted with `systemd-creds encrypt --user`. They are created from a file or standard input and never from an argument, an env file, git or chat. The state directory is `/var/lib/repository-helpers/clu-state`, on host-local disk.

## Updating

Run as the service user on tron. Nothing here needs sudo.

1. Pull both checkouts: repository-helpers (`git -C ~/work/ai/repository-helpers pull --ff-only`) and the configuration repository (`git -C ~/home pull --ff-only`).
2. Validate the configuration with the pulled validator: `scripts/clu-config check ~/home/hosts/tron/clu/the-hcma.json` from the repository-helpers checkout. It reads no secret and touches no network.
3. If the change is one of those that need a reinstall (below), preview it with `scripts/setup-clu-podman --config FILE --print` and then install with `scripts/setup-clu-podman --config FILE`. The install runs the same check first.
4. Run one job by hand and read the result: `systemctl --user start clu-the-hcma-<job>.service`, then `systemctl --user show --property=Result clu-the-hcma-<job>.service` and `journalctl --user --unit=clu-the-hcma-<job>.service`. Look for `Result=success` and for any `ERROR:` line.

## What needs a reinstall

A pulled change to the scope, the mail settings or a job's arguments reaches the next run without a reinstall: every run starts with `scripts/clu-config render` (`ExecStartPre=`), which rewrites the `podman --env-file` atomically. A configuration that fails validation stops that run and leaves the last good file in place.

What is written into the unit at install time does not follow a pull, so run `scripts/setup-clu-podman --config FILE` again after changing any of these: the instance, the set of jobs, a schedule, the state directory, or a secret reference (which credential file is loaded). Schedules and the `timezone` they are read in (a job's `OnCalendar=` is local time in that zone) live in the served configuration, so changing either is a configuration pull plus this reinstall. A job with no explicit `schedule` runs on the installer's built-in schedule, which the `timezone` does not move, so give each job a `schedule` when you set a `timezone`.

Two cases are not a plain reinstall:

- **Renaming the instance**: the installer only cleans up the units of the instance named in the file, so uninstall with the old file first (`scripts/setup-clu-podman --config OLD.json --uninstall`), then install with the new one. Otherwise both instances keep running.
- **Disabling every job**: the installer refuses a configuration that enables nothing. Run `scripts/setup-clu-podman --config FILE --uninstall`, which removes the units. Disabling some jobs and reinstalling removes only the units of the jobs that are no longer enabled, and editing the file alone leaves the installed timer running.

## After a repository-helpers merge

The units run the published image, so tron runs the new code only after the image build for that commit has finished, about 8 to 10 minutes after the merge. Tron also pulls the image only when a unit next starts it, not at publish time. A run before that still uses the previous image. Check the revision before judging a run: the image's `version` line and the report footer name the commit it was built from (`CLU_VCS_REF`), and `unknown` means the source revision was not available to the build.

`start-development --refresh` is safe on tron since repository-helpers#1109: the clu units survive it, and the bare-metal lint timer stays off. This holds once the repository-helpers checkout is at or past commit `54368f3`; an older checkout can remove the clu units on a refresh.

## Moving a job from its bare-metal timer

Stop the bare-metal timer first (`systemctl --user disable --now <job>.timer`); the installer refuses to install a job whose bare-metal timer is enabled, so no job runs twice. Stopping the timer does not stop a run already in progress, so wait until `systemctl --user is-active <job>.service` no longer says `active` or `activating` before copying any state, such as the digest checkpoint; a run that is still going can advance the old checkpoint after the copy and the first clu run would send that window again. Then install, run one job by hand and confirm the result. The digest needs its saved checkpoint copied to the new state directory before the move, or the look-back window is sent once more (see "Cutting over the digest checkpoint" in repository-helpers' `docs/clu.md`). To roll back, uninstall (or stop the clu timer) and enable the bare-metal timer again.

`dep-updater` runs from the `full` image with a signing key credential, `git_user_name` and `git_user_email` in its configuration, and the public half of that key registered as a signing key on the account of the commit author. `secret-audit` and `audit-log-digest` have their own preconditions (an explicit `use_app: true` for the first, an org-owner `read:audit_log` token stored as the credential `audit-log-token` for the second); the instance README in the configuration repository says what is enabled today.

## Rotating a secret

Put the new value where the job reads it (replace the credential file atomically, from a file or standard input). A run that was already going loaded the old value when it started, so its success proves nothing about the new one: wait until `systemctl --user is-active clu-the-hcma-<job>.service` no longer says `active` or `activating` (starting a service that is already running does not start a second run), then start one run, check that its `ExecMainStartTimestamp` (`systemctl --user show --property=ExecMainStartTimestamp clu-the-hcma-<job>.service`) is later than the replacement and that it finished with `Result=success`, and only then delete the old key. No image rebuild is involved. A changed secret reference, as opposed to a changed value, needs a reinstall.
