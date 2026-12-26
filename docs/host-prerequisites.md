# Host prerequisites — Milestone 1 (socket-activated nginx)

Target: **Ubuntu 26**, **nginx 1.28.3**, systemd **259+** (machine-id `ConditionHost`).

> This doc covers install and day-2 ops. For how socket activation actually works and its security trade-offs, see [architecture-socket-activation.md](./architecture-socket-activation.md).

## One-shot install

`scripts/setup-service` owns the full bring-up: designated-host check, package/conf checks, scratch layout, nginx validation through the root-owned deploy helper, optional `scripts/on-deploy`, unit install, mask distro nginx, enable socket + certbot/healthcheck timers + conf watch, and start the service (refuses to start if validation fails). The first install is interactive: `./scripts/setup-service --install-sudoers` creates the service account, installs the helper outside the checkout, and writes a sudoers rule that grants exactly that no-argument helper. Later runs, including `scripts/deploy`, stage the units and call the helper with `sudo -n`. A missing helper or rule fails fast, names `--install-sudoers`, and changes nothing under `/etc`.

home-warden only ever acts on the one host it has been explicitly pinned to (see [Designated host](#designated-host) below). On the intended host, for the first install:

1. **Check prerequisites** (see [Optional preflight](#optional-preflight)):

   ```bash
   ./scripts/bootstrap
   ```

2. **Create the nginx service account.** nginx runs as its own locked `home-warden-nginx` system account, never as you. `setup-service --install-sudoers` creates it for you in the next step; read [nginx service account](#nginx-service-account) for why, and for the exact commands if you'd rather create and inspect it by hand first.

3. **Install and start:**

   ```bash
   # Optional: set conf path if not at ~/home/nginx/conf/nginx.conf
   # export HOME_NGINX_CONF=/path/to/nginx/conf/nginx.conf
   ./scripts/setup-service --confirm-host --install-sudoers   # or omit --confirm-host and answer the interactive prompt
   ```

4. **Verify** as in [nginx service account](#verify).

Subsequent runs on the same host need no flag and no password, once `--install-sudoers` has been done:

```bash
./scripts/setup-service
```

Upgrading the privileged helper, its libraries, or the sudoers rule is the same interactive step: re-run `./scripts/setup-service --install-sudoers`. An unattended deploy does not rewrite those root-owned files. Changing `SCRATCH_DIR`, `CONF_DIR`, `CLIENT_PKI_KEY_SECRET_FILE`, the checkout path, `SERVICE_USER`, or `SERVICE_GROUP` also needs that step again, because the helper trusts only the values recorded in the root-owned deploy marker. Those paths are stored canonical, and the helper refuses a `.` or `..` segment and refuses a symlink on the scratch directory, the conf directory, the nginx config, or the stage. A certificate symlink is allowed only when it resolves inside the certificate directory, which is how certbot's `live/` names point at `archive/`. The helper parses nginx statements, including two directives on one line, and accepts `load_module` only when the module resolves to a root-owned file under `/usr/lib/nginx/modules` that is not a Perl, Lua, or JavaScript module. A `pid`, log, lock, temp, or cache path outside the scratch directory is refused before `nginx -T` runs as the operator, including `proxy_cache_path`, `fastcgi_cache_path`, `scgi_cache_path`, and `uwsgi_cache_path`. `access_log off` disables that log; `pid off` and `error_log off` are filenames on nginx 1.28 and must stay under the scratch directory without a symlink. The certbot unit starts the root-owned `home-warden-reload.service` with `OnSuccess` after a successful renew, and the catalog-heal unit starts that same reload unit with both `OnSuccess` and `OnFailure`, because catalog-heal routinely exits 1. That reload unit has no operator `EnvironmentFile`, so it does not inherit loader variables from those units. An `Environment=` line must name exactly one variable. Apply validates every stage-list record before the first install or removal under `/etc`. The helper freezes nginx paths in the operator home and in the recorded `CONF_DIR` and `SCRATCH_DIR` trees, including a recorded tree under `/etc`, without freezing `/etc` itself, skips a path whose real location leaves those trees, and accepts the scratch `modules` alias only when it resolves to `/usr/lib/nginx/modules`. It clears only the immutable flags that run added, and it thaws the nginx scan immediately after `nginx -T`, before publishing results or changing permissions. Before `nginx -T` it refuses a symlink at the default temp directories `client_body_temp`, `fastcgi_temp`, `proxy_temp`, `scgi_temp`, and `uwsgi_temp`, and refuses `perl`, `lua`, `js`, and `ssl_engine` directives, and an `engine:` certificate URI on `ssl_certificate`, `ssl_certificate_key`, and every `*_ssl_certificate` and `*_ssl_certificate_key` directive, because a root-owned module can still run operator code. The scratch directory stays writable so health jobs can keep saving state. `nginx -T` runs as the operator, with only `CAP_NET_BIND_SERVICE` so the test can bind ports 80 and 443, in a private mount namespace whose scratch tree is a root-owned copy with those write paths replaced and made writable by the operator. Only the config files and certificates that scan recorded are copied, and only when the operator can already read them. A certificate path that still contains a runtime variable is left for nginx to expand. An include glob freezes only the directories that glob lists or enters. When a literal directory in that glob is missing, the helper freezes the nearest existing parent so a matching file cannot appear after the scan. The staged-unit check refuses an unquoted `;` command list when any command keeps privileges, and it still accepts a quoted semicolon such as nginx's `daemon off;`. If nginx fails to stay up, the helper prints the unit status and the recent journal lines while it still has root access. The nginx reload script refuses a config that executes operator code or loads a refused module before that operator test, and when it runs as root it validates a private snapshot of the scanned config instead of freezing the live checkout. The reload scripts repair the nginx pid file before that operator test, and they save the fingerprint as the operator so a replaced state path cannot be written or chowned by root. The client CA secret and every directory above it must be root-owned and not group- or world-writable. A `BindPaths` or `BindReadOnlyPaths` value that contains `:` is refused, because systemd treats that colon as a source and destination. The frozen-path ledger records the device, inode, and pathname of each frozen path, and recovery clears the immutable flag on that same inode. A ledger left by the previous helper is still read. The dump is published by writing through a directory descriptor opened without following a symlink, and the service-group ownership change uses the same kind of descriptor. The scratch directory itself is not made immutable. An unattended deploy treats the sudoers rule as present only when `sudo -l` lists the exact trimmed grant `(root) NOPASSWD: <helper> ""`. A relative `include`, including one written inside an included file, resolves from the directory of the main configuration file. A relative certificate or other configuration-input path resolves from that same directory. An IPv6 literal whose tail is a dotted IPv4 address is accepted. The deploy locks use the operator's primary group, and the checkout path is the physical directory. A regular include outside the operator home and the recorded conf and scratch trees, and a symlink include, is accepted only when it resolves to a root-owned file under `/etc/nginx` or `/usr/share/nginx`, which is how Ubuntu's `modules-enabled` links load the stream module. Apply copies each operator `EnvironmentFile` into `/usr/local/etc/home-warden/environment/` as mode 0600, root-owned, rewrites the unit to that copy, and installs the unit only after that rewrite, accepting whitespace around `=`. `--install-sudoers` also installs root-owned copies of the reload scripts and their libraries, including `nginx-conf-statements`, under `/usr/local/libexec/home-warden/`, and the reload units execute those copies. An unattended deploy fails fast and names `--install-sudoers` when a reload copy is missing. An optional file that is absent removes its copy so systemd skips it instead of loading a stale snapshot. Editing one of those files takes effect only after the next `./scripts/setup-service`, which refreshes the copy; restarting the unit alone keeps the previous snapshot. A checkout rollback does not remove the installed helper or the sudoers grant; re-run `./scripts/setup-service --install-sudoers` to replace them, or remove those root-owned files by hand. If a killed helper leaves `/usr/local/etc/home-warden-deploy-frozen`, the next deploy asks the helper to thaw those paths before it prepares the scratch directory. The one-time install takes the transaction lock before it rewrites the helper, its libraries, the marker, or the sudoers rule. The CRL unit may write the recorded client PKI store, including a store under `/etc`. The nginx unit records the deployed commit, using `DEPLOYED_COMMIT` when that is set and the checkout `HEAD` otherwise. A retry after a failed validation keeps a pending marker until apply succeeds. That marker records the interrupted apply's activation flags, including `resolved_dropin_changed` only when that flag was actually set; a legacy marker that records only `pending` falls back to the plan flags. Apply restarts nginx when that marker is still present or the root-owned activation stamp does not name the installed commit and the running InvocationID. The one-time install also creates two root-owned locks, mode 0660, group the operator: the stage lock and the transaction lock. An unattended deploy holds the transaction lock from before prepare through the last helper call, holds the stage lock while it writes the stage, releases the stage lock before each helper call, and fails fast when either lock is missing. Apply refuses to install when that dump no longer matches the dump setup used to render the socket and watch drop-ins. If a killed helper leaves the stage immutable, the next deploy asks the helper to clear that flag and then rewrites the stage.

## Designated host

`scripts/lib/host-guard` refuses every mutating action (setup-service, on-deploy, cert-renewer, healthcheck alerts, the conf-watch reload) unless the current host matches the one pinned in `~/.config/home-warden-host` / `~/.config/home-warden-machine-id`. These are host-local files, **never committed to the repo** (see `.cursor/rules/no-private-infra.mdc`) — nothing pins home-warden to a real hostname in tracked files.

- First run on the intended host: `./scripts/setup-service --confirm-host` (or answer `y` at the interactive prompt) records that host as the pin.
- Moving to different hardware: `./scripts/setup-service --repin-host` on the new host (the full procedure, with parity checks and rollback, is [host-migration.md](./host-migration.md)).
- Everywhere else (a dev laptop, a CI runner, a session-init hook that happens to run `scripts/on-deploy`), these scripts print a refusal and exit non-zero instead of touching live state.
- `./scripts/setup-service --status` reports the current pin and whether this host matches it, without mutating anything.
- `HOME_WARDEN_SKIP_HOST_GUARD=1` bypasses the check — manual testing only, never set it in a unit or timer.

## nginx service account

nginx (`home-warden-nginx.service`) runs as its own locked system account, `home-warden-nginx`, with a group of the same name. The certbot, healthcheck, dynamic-DNS, and catalog-heal units keep running as you, the operator.

### Why a dedicated account

- **A compromised nginx must not be a compromised operator.** nginx is the one process here that parses untrusted traffic from the internet. Running it as your own uid would hand a worker exploit your files, your SSH keys, and every sibling service running under your account ([#43](https://github.com/the-hcma/home-warden/issues/43)).
- **Locked, and owns nothing.** It's a system account with no home (`/nonexistent`), no login shell (`nologin`), and no files of its own. There is nothing to log in as, and nothing it can modify beyond its own scratch paths.
- **Named after its one job.** `home-warden-nginx`, not `home-warden`: other home-warden components (the web UI backend, catalog-heal, the pdns reload helper) that later want their own identity should get their own, rather than silently sharing nginx's cert and scratch access by reusing a project-wide name ([#132](https://github.com/the-hcma/home-warden/issues/132)).
- **You join its group.** `cert-renewer` runs as you and hands every renewed cert lineage back to the group. That `chgrp` only works if you're a member.
- **One group for now.** The same group covers cert read and scratch write. Split out a separate cert-read group only once a second TLS consumer actually exists.

### Create it

`setup-service` creates the account on its first run and explains why as it does. `./scripts/bootstrap` reports whether the account exists and is locked. To create it by hand first (same commands `setup-service` runs):

```bash
sudo groupadd --system home-warden-nginx
sudo useradd --system --gid home-warden-nginx --no-create-home \
  --home-dir /nonexistent --shell /usr/sbin/nologin home-warden-nginx
sudo usermod --append --groups home-warden-nginx "$(id -un)"
getent passwd home-warden-nginx   # …:/nonexistent:/usr/sbin/nologin
```

Your current login shell only picks up the new group after you log in again; systemd units pick it up immediately. `setup-service` refuses to run nginx as an existing account of that name that isn't locked this way.

### What it can reach

`setup-service` leaves every file owned by you and grants the group only what nginx needs, re-applying this on every run:

| Path | Access for `home-warden-nginx` | How |
| --- | --- | --- |
| `CONF_DIR`, `SCRATCH_DIR` | search only (no listing) | group `x` |
| `CONF_DIR/certs` | read + search | group `rx` |
| `CONF_DIR/certs/{live,archive}` | read | group `rX`, re-applied by `cert-renewer` |
| `CONF_DIR/certs/accounts` | none | never in the group (ACME account key) |
| `SCRATCH_DIR/logs`, `SCRATCH_DIR/*_temp` | write | group `rwx` + setgid |
| access/error logs, `nginx.pid` | write | group `rw` |
| served conf, its dir, static `root`/`alias` | read | world- or group-readable, bind-mounted read-only |

Everything else under your home is hidden by the unit's `ProtectHome=tmpfs`. The served conf must stay readable by that account; `setup-service` fails loudly if nginx can't start.

`setup-service` then renders `User=home-warden-nginx` / `Group=home-warden-nginx`, restarts nginx whenever the running master's uid or gid doesn't match that account (so an interrupted earlier run still converges), and fails unless nginx stays up as that account (see `confirm_running`: the invocation already confirmed returns at once when the master is that account, and a start or restart is accepted only after that invocation stays up for 10 seconds; confirm waits 30 seconds for that settle to start, and stops after 40 seconds even if replacements keep restarting the wait; a new start may report active before the master has dropped to that account, so confirm keeps polling through that window; if the invocation changes during that wait, the wait starts again for the replacement; and a crash that increments the restart count fails at once). `cert-renewer` run by hand (like `on-deploy` / `nginx-test-and-reload`) takes the group from the installed unit's `Group=` unless `SERVICE_GROUP` is set.

### Verify

```bash
ps -o user:20,pid,cmd -C nginx             # master + workers as home-warden-nginx
sudo systemctl start home-warden-certbot.service
sudo systemctl reload home-warden-nginx.service  # privileged reload across the uid boundary
./scripts/healthcheck --check-only
```

### Overrides and rollback

`SERVICE_USER` / `SERVICE_GROUP` override the account and group names. **Rollback** to your own uid (group permissions stay in place and are harmless):

```bash
SERVICE_USER="$(id -un)" ./scripts/setup-service --install-sudoers
```

### Upgrading from a #43 install

Hosts installed before #132 run nginx as a `home-warden` account. One `./scripts/setup-service --install-sudoers` run migrates them, because changing `SERVICE_USER` or `SERVICE_GROUP` rewrites the root-owned deploy marker:

1. It creates `home-warden-nginx`, moves the group grants over, and restarts nginx under the new account. The old master may log one harmless `unlink() … nginx.pid failed` alert on exit, since it has already lost write on `logs/`.
2. Once the restart is confirmed, it hands anything under `CONF_DIR`/`SCRATCH_DIR` still owned by `home-warden` to you, moves anything still in the `home-warden` group to `home-warden-nginx`, and deletes the `home-warden` account and group.

Removal is skipped, with a warning, while any process still runs as `home-warden`, while any installed unit still names it, or when that account isn't the locked system account #43 created. `SERVICE_USER=home-warden` (or `SERVICE_GROUP=home-warden`) keeps the old name and skips removal entirely.

## Optional preflight

```bash
./scripts/bootstrap                # report only
./scripts/bootstrap --fix          # create scratch, dhparam, staging certs, modules symlink
./scripts/bootstrap --fix-packages # confirm [y/N], then sudo apt-get install -y missing packages
```

## Logs

Generated units send stdout and stderr to the journal. nginx's own access and error logs stay under the scratch directory. A manual healthcheck, run without `INVOCATION_ID`, still writes `healthcheck.log`. `journalctl` for these system units needs membership in `systemd-journal` or `sudo`.

```bash
journalctl --unit=home-warden-nginx.service --follow
journalctl --unit=home-warden-certbot.service --follow
journalctl --unit=home-warden-reload.service --follow
journalctl --unit=home-warden-healthcheck.service --follow
tail --follow=name --retry ~/scratch/home-warden/logs/error.log
tail --follow=name --retry ~/scratch/home-warden/logs/access.log
tail --follow=name --retry ~/scratch/home-warden/healthcheck.log
```

`setup-service` installs `/etc/logrotate.d/home-warden` (from `etc/logrotate/home-warden`): daily, capped at 100M, 14 rotations kept, `copytruncate` (no reopen signal needed — see [docs/architecture-socket-activation.md](./architecture-socket-activation.md) for why). That rotation covers the remaining scratch files, including nginx `logs/` and a manual `healthcheck.log`. Runs via the distro's standard `logrotate.timer`/cron, no home-warden-specific timer needed.

## Layout on the host

| Path | Role |
| --- | --- |
| Clone of this repository | Units, scripts, local `conf/` |
| Nginx config path | Pointed at by `HOME_NGINX_CONF` (default `~/home/nginx/conf/nginx.conf`) |

## Service catalog (design in progress — not yet consumed by anything)

[#45](https://github.com/the-hcma/home-warden/issues/45) is designing a structured (JSON) catalog of the services home-warden fronts, so the nginx vhost list can eventually be generated instead of hand-maintained. Schema reference: [`services.json.example`](../services.json.example) at this repo's root. The **operator's real catalog** follows the same private, XDG-backed pattern already used for domesti-bot's local rules:

```text
~/.config/home-warden  ──symlink──►  ~/.local/share/config/home-warden
                                      (private the-hcma/config clone)
```

See `thehcma/config`'s own README for the full first-time-setup steps (clone to `~/.local/share/config`, symlink `~/.config/home-warden` into it). Nothing in home-warden reads this file yet — no renderer exists until #45's open design questions (where it renders from/to, commit- vs. deploy-time) are settled.

## Packages (pre-install)

```bash
sudo apt-get install -y nginx nginx-common libnginx-mod-stream openssl \
  certbot python3-certbot-dns-cloudflare logrotate
```

The package list lives in one place, `scripts/bootstrap`'s `apt_packages` array — this table mirrors it:

| Package | Why |
| --- | --- |
| `nginx` | binary + unit we mask in favor of home-warden |
| `nginx-common` | shared bits / modules layout |
| `libnginx-mod-stream` | `stream { }` (e.g. MQTT) |
| `openssl` | dhparam / staging certs (`bootstrap --fix`) |
| `certbot` | `scripts/cert-renewer` |
| `python3-certbot-dns-cloudflare` | DNS-01 plugin used by the renewer |
| `logrotate` | rotates `SCRATCH_DIR`'s logs (`etc/logrotate/home-warden`) |

`./scripts/bootstrap --fix-packages` checks and, after a `[y/N]` confirm, installs any that are missing. `setup-service` also verifies nginx/certbot packages are present and aborts with an install hint if not — `--fix-packages` is the faster path to close that gap.

## Scratch runtime (`nginx -p`)

Default: `~/scratch/home-warden/` (pid, logs, temp dirs, modules symlink). Created by `setup-service` / `on-deploy`. Safe to wipe — durable TLS material lives under `CONF_DIR`.

## Certificates

Durable certbot state and nginx TLS files live under `~/conf/home-warden/` (override with `CONF_DIR` / `CERTBOT_CONFIG_DIR`):

```text
~/conf/home-warden/certs/live/<server_name>/{fullchain.pem,privkey.pem}
~/conf/home-warden/dhparam.pem
```

Local (gitignored) configuration — copy from examples under `conf/` **in the primary clone** (first path from `git worktree list`):

| Example | Runtime file |
| --- | --- |
| `conf/certbot-domains.example` | `conf/certbot-domains` |
| `conf/cloudflare.ini.example` | `conf/cloudflare.ini` |

### Cloudflare API token

`conf/cloudflare.ini` should hold a **scoped API token**, not the account email and global API key. The global key can do anything on the whole Cloudflare account, `certbot-dns-cloudflare` warns about it on every run (`PendingDeprecationWarning`), and `cert-renewer`, `catalog-dns-sync`, `catalog-heal` and the health checks all read this file.

Create the token in the Cloudflare dashboard (My Profile, API Tokens, Create Token) with:

| Permission | Why |
| --- | --- |
| `Zone` / `DNS` / `Edit` | the certbot DNS-01 challenge writes TXT records, and the DNS sync writes A, AAAA and CNAME records |
| `Zone` / `Zone` / `Read` | the DNS lookups resolve a name to its zone |

Under Zone Resources choose **Include, Specific zone** for each zone in use, not "All zones". Put it in the file and remove the email and key lines:

```ini
dns_cloudflare_api_token = REPLACE_WITH_CLOUDFLARE_API_TOKEN
```

Keep the file at mode `0600`, and do not leave the email or key lines next to the token: `certbot-dns-cloudflare` refuses that mix, so certificate issuance would fail, and `scripts/cutover-preflight` fails it. `cutover-preflight` only reports that an API token is configured (and warns while the file still uses the global key): it never checks the token's zones or permissions.

Roll the token out to every consumer and prove it where it will be used before the global key is regenerated, because regenerating it breaks certificate renewal and DNS sync on any host or unit that still uses it. The scheduled units are system units that run as the owner and load their own env files (`home-warden-certbot.service` and the web service use `~/.config/home-warden-certbot.env`, the catalog healer uses `~/.config/home-warden-catalog-heal.env`), and an env file can set `CLOUDFLARE_CREDENTIALS` to a different file, so a dry run from your shell can pass while a scheduled unit still uses the old key. Read each unit with `systemctl cat <unit>`, make sure the file it actually reads holds the token, and run the checks as that unit would (same user, working directory and environment). For every zone you manage, including the catalog's and any named in declared public records or DNS-only records, confirm that the token's Zone Resources include it, that `cert-renewer --dry-run` succeeded and ran a DNS-01 challenge for each certificate domain (both are needed: the exit status does not show that a challenge ran, and certbot logs the challenge before the DNS plugin runs, so a log entry alone does not show that it worked), and that `dns-sync --dry-run` reads the zone. `sudo scripts/cloudflare-token-verify --unit <each unit>` runs this check as each scheduled unit would ([#317](https://github.com/the-hcma/home-warden/issues/317)); run `uv sync` once as the repo owner first. It reads the unit through `systemctl` and its env files, and refuses a unit whose environment or command line points the credentials, catalog or domains file somewhere other than what it checked. A unit passes only when its credentials file holds a scoped token alone, the token is active, the zones it covers are readable, and a dns-01 challenge ran for every certificate domain. The zones it covers come from the certificate domains, plus the catalog for a unit that runs `catalog-heal` (or for every listed unit when you pass `--catalog PATH`), so list the `catalog-heal` unit or pass `--catalog` for a catalog-only zone; zones used only by declared public records or DNS-only records are checked only by a `dns-sync` dry run, which you ask for with `--dns-declared FILE` or with `--dns-target IP` (plus `--dns-only NAME[=IP,...]` for a name with no vhost). The two modes are exclusive, so run the command once per mode. A pass proves those probes, not that the unit is identical (its sandbox is not reproduced). It also reads a unit's configured environment, which for the scheduled units and the web service is a root-owned snapshot of the `~/.config/*.env` files made by `./scripts/setup-service`: after you change any of those files (for example to move `CLOUDFLARE_CREDENTIALS`), run `./scripts/setup-service` before verifying, or every unit keeps the old value. A running process keeps the environment it started with, so confirm `home-warden.service` restarted with the refreshed snapshot before counting it as verified (a restart against the old snapshot is not enough). Once every consumer on every host has been verified, regenerate the global key in the Cloudflare dashboard, so that the old key is dead and a copy left in a backup or a log can no longer be used.

In a linked worktree, symlink those files from primary (also auto-run by `cert-renewer`):

```bash
./scripts/link-runtime-conf
```

Optional env overrides: copy [`etc/home-warden-certbot.env.example`](../etc/home-warden-certbot.env.example) to `~/.config/home-warden-certbot.env` (`chmod 600`) and set `CERTBOT_EMAIL` to a real Let's Encrypt contact.

```bash
# Manual / first issuance (after conf/ is filled):
CERTBOT_EMAIL=you@example.com ./scripts/cert-renewer --dry-run
CERTBOT_EMAIL=you@example.com ./scripts/cert-renewer
./scripts/cert-checker --verbose

# Timer (enabled by setup-service):
systemctl list-timers home-warden-certbot.timer
sudo systemctl start home-warden-certbot.service   # oneshot trial
```

### Retire a certificate

`conf/certbot-domains` decides what the certbot timer renews, and `certs/live` is what nginx can serve. A name that is on one and not the other is reported by the Certificates panel (`GET /health/certificates`): a lineage not in the list as `on disk but not in certbot-domains` (it keeps its key and expires), and a listed name nothing serves as `in certbot-domains but no catalog service serves it`. When a name is gone for good, remove it from both places, in this order:

1. Take the name out of the catalog and the served nginx config first, and reload nginx, so nothing still loads `live/<name>/fullchain.pem`. Check the config repository's DNS as well, because a leftover record keeps pointing clients at a name that no longer answers.
2. Delete the line from the domains list: `conf/certbot-domains`, or the file `CERTBOT_DOMAINS_FILE` names if the timer's environment sets it (`systemctl cat home-warden-certbot.service`, `~/.config/home-warden-certbot.env`). Keep a copy of the file first: it is local and untracked, so git cannot restore it. In a linked worktree the file can be a symlink to the primary clone's copy, and an in-place edit (`sed -i`) replaces the symlink instead of changing its target, leaving the timer reading the old list: edit the file `readlink -f` names for that path.
3. Set the directories the timer uses (load the env file and any non-default `CERTBOT_CONFIG_DIR` as in [cert-key-type.md](cert-key-type.md)); every certbot call below runs under a time limit like the one `cert-renewer` uses:

   ```bash
   scratch="${SCRATCH_DIR:-$HOME/scratch/home-warden}"
   certs="${CERTBOT_CONFIG_DIR:-${CONF_DIR:-$HOME/conf/home-warden}/certs}"
   dirs=(--config-dir "$certs" --work-dir "$scratch/certbot-work" --logs-dir "$scratch/logs/certbot")
   ```

4. Only if the private key may have been exposed, revoke before deleting, while the files are still on disk. The previous certificate is usually still valid (certbot renews about 30 days early) and its key sits in the same `archive` directory, so revoke every certificate there that has not expired, not only the current one. `--no-delete-after-revoke` stops certbot from offering to delete the lineage, which would make step 5 fail. The loop remembers any failure, because a later success must not hide it:

   ```bash
   failed=0
   for cert in "$certs"/archive/app.example.com/cert*.pem; do
     openssl x509 -in "$cert" -noout -enddate >/dev/null || { echo "unreadable: $cert" >&2; failed=1; continue; }
     openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || continue   # already expired: nothing to revoke
     out="$(timeout --kill-after=30s 600 certbot revoke --cert-path "$cert" --no-delete-after-revoke "${dirs[@]}" 2>&1)" ||
       grep -qi 'already revoked' <<<"$out" || { echo "revoke failed: $cert" >&2; echo "$out" >&2; failed=1; }
   done
   [[ "$failed" == 0 ]] || echo "do not delete yet: fix the failure above and run the loop again (a certificate revoked on an earlier run is reported as already revoked and counts as done)" >&2
   ```

   Do not go on to step 5 while that last line has printed. Revoking by `--cert-path` also works after the delete if you kept a copy of the certificate, with the same `"${dirs[@]}"` so certbot finds the account that issued it.
5. Delete the lineage (after step 4 finished without a failure, or when you skipped it). This removes the `live`, `archive` and `renewal` files and revokes nothing:

   ```bash
   timeout --kill-after=30s 600 certbot delete --cert-name app.example.com "${dirs[@]}"
   ```

6. Check that the panel no longer lists the name and that `systemctl is-active home-warden-nginx` is still `active`.

`cert-renewer --only` refuses a name that is not in `certbot-domains`, so retire the lineage with the steps above and do not force a renewal for it.

## Healthcheck email alarms

Minute timer probes `home-warden-nginx.service` and a local HTTPS request (`curl` to `127.0.0.1:443` with `HEALTHCHECK_HOST` as SNI/Host). Emails on first failure, re-alerts at most every `HEALTHCHECK_RESEND_SEC` (default 1800) while still down, and sends a recovery message when healthy again.

The service is socket-activated, so right after a boot it can be inactive while `home-warden-nginx.socket` listens: that is not a failure, and the probe is the first connection that starts it (the log says so). `setup-service` also enables `home-warden-nginx.service`, so nginx normally starts with the host instead of at the first connection. An alert says why it failed, when the failure began (local time with UTC in parentheses) and for how long, and names the commands to run; the recovery message says when the outage started and how long it lasted. Log lines carry the local time after the UTC stamp.

Copy [`etc/home-warden-healthcheck.env.example`](../etc/home-warden-healthcheck.env.example) to `~/.config/home-warden-healthcheck.env` (`chmod 600`). Set a real `HEALTHCHECK_EMAIL_TO` and `HEALTHCHECK_HOST` **only in that local file** (never in the repo). Without `HEALTHCHECK_EMAIL_TO`, the probe still runs and logs; mail is skipped.

```bash
# Manual probe:
./scripts/healthcheck --verbose
./scripts/healthcheck --check-only   # exit 1 when unhealthy

# Timer (enabled by setup-service):
systemctl list-timers home-warden-healthcheck.timer
sudo systemctl start home-warden-healthcheck.service
```

Requires local MTA (`sendmail` or `mail`). Install if needed:

```bash
# e.g. postfix or mailutils — host-specific; not installed by setup-service
```

```bash
openssl dhparam -out ~/conf/home-warden/dhparam.pem 2048
```

## Web UI backend

The admin web UI is a FastAPI backend (`scripts/catalog-health-server`) on loopback `127.0.0.1:8090`, with a PAM login, a per-source-IP rate limiter, and an allowlist: only the accounts named in `admin_users` in `~/.config/home-warden/config.toml` may use it, and only after they clear PAM (for example `admin_users = ["example-operator"]`; with none set, nobody can log in, so add yours before relying on the UI). It is on when `fqdn` is set in `~/.config/home-warden/config.toml`. Settings also saves the infrastructure alert recipient (`[infra_health] alert_to`). The scheduled infrastructure pass mails that address through the saved SMTP settings when a check fails or recovers. A non-empty `INFRA_HEALTH_ALERT_TO` in `~/.config/home-warden-infra-health.env` overrides the saved recipient, and Settings reports that one key even though the web unit does not load the rest of the file. `setup-service` then installs `home-warden.service`, a system unit run as the owner, and restarts it when the unit, a protected EnvironmentFile it loads, or the deployed commit changed, when the service is not already active, when an earlier apply has not finished, or when the web activation stamp does not name the running invocation of the deployed commit. A shared EnvironmentFile counts even when an earlier unit refreshes that copy first; with `fqdn` empty it stops and disables it. The synthetic catalog entry for that vhost is named `home-warden` (reserved): before enabling `fqdn`, rename any existing `services.json` entry that already uses `name: "home-warden"` or the same `server_name` as `fqdn`, or render/health/heal will refuse the collision. The unit deliberately sets no `NoNewPrivileges=`: the PAM login runs the setgid `unix_chkpwd` helper, which a no-new-privileges unit would block. The backend binds loopback only and nginx is its only public entrance. On a host whose nginx config is rendered from the catalog, setting `fqdn` makes `render-catalog` include the vhost (proxying to `127.0.0.1:8090` with `X-Forwarded-For` and the `Host` header passed, which the rate limiter and the cookie domain depend on), but neither `setup-service` nor `on-deploy` runs `render-catalog`: render it, write the output to the file `HOME_NGINX_CONF` names, and let the config watch run `nginx -t` and reload (or run `scripts/nginx-test-and-reload`). The certificate and the DNS record are separate steps. A host that serves a hand-written config needs its own vhost for the name with the same proxying. The page's JavaScript bundle (`app/api/static/dist/main.js`) is built, not checked in. `scripts/on-deploy`, which `setup-service` runs, builds it when the web UI is enabled and the bundle is missing, older than `web/`, or stamped (`dist/commit-sha`) with a commit other than the checkout's `HEAD`, so a backend-only deploy still refreshes the About panel's commit (a frozen `pnpm install` and `pnpm run build`, through the shared helpers of repository-helpers, which must be installed as a sibling clone, at `~/work/ai/repository-helpers`, or named by `REPOSITORY_HELPERS_DIR`); a host without the web UI needs neither node nor repository-helpers. After the hook, `setup-service` refuses to install the unit if the bundle is still missing or stale, and prints the build command to run by hand: `cd web && pnpm install --frozen-lockfile && pnpm run build`. `setup-service` refuses to install the unit when a path it writes into it (the repository, home, scratch, conf and config directories, `services.json`, the zones file, the PKI store) contains anything but letters, digits, space and `. _ / @ : + , = ~ -`: `sed` and systemd read characters such as `&`, `|`, a backslash and `%` differently, so such a path would reach the unit changed. Log: `journalctl --unit=home-warden.service`.

## Operating units (status, start, stop)

All units are **system** units installed by `setup-service` (need `sudo` for start/stop/reload where noted). Quick status:

```bash
./scripts/setup-service --status
systemctl status home-warden-nginx.socket home-warden-nginx.service \
  home-warden-certbot.timer home-warden-reload.path \
  home-warden-healthcheck.timer home-warden-dynamic-dns.timer --no-pager
# Add home-warden.service when the admin UI fqdn is set in ~/.config/home-warden/config.toml.
```


| Unit | Role | Typical ops |
| --- | --- | --- |
| `home-warden-nginx.socket` | Binds 80/443; passes fds to the service | `systemctl status home-warden-nginx.socket`; `sudo systemctl restart home-warden-nginx.socket` |
| `home-warden-nginx.service` | nginx (`-p` scratch, `-c` home conf) | `sudo systemctl reload\|restart home-warden-nginx.service` |
| `home-warden.service` | Admin web UI backend (loopback `:8090`; installed when `fqdn` is set) | `systemctl status home-warden.service`; `sudo systemctl restart home-warden.service` |
| `home-warden-certbot.timer` | Daily 04:30 → cert renewer | `systemctl list-timers home-warden-certbot.timer`; `sudo systemctl start home-warden-certbot.service` for a one-shot run |
| `home-warden-certbot.service` | Oneshot renewer (no `[Install]`) | Activated by the timer or manual `start` |
| `home-warden-reload.path` | Watches nginx conf file + directory, plus CRL / client CA directories (drop-in) | Enabled by setup-service; `systemctl status home-warden-reload.path` |
| `home-warden-reload.service` | Oneshot: `nginx -t` then reload (no `[Install]`) | Activated only by the path unit |
| `home-warden-healthcheck.timer` | Every minute → healthcheck | `systemctl list-timers home-warden-healthcheck.timer`; `sudo systemctl start home-warden-healthcheck.service` |
| `home-warden-healthcheck.service` | Oneshot probe + optional email (no `[Install]`) | Activated by the timer or manual `start` |
| `home-warden-dynamic-dns.timer` | Every 2 minutes → publish this host's addresses for names enabled in Settings ([docs/dynamic-dns.md](./dynamic-dns.md)) | `systemctl list-timers home-warden-dynamic-dns.timer`; `sudo systemctl start home-warden-dynamic-dns.service` |
| `home-warden-dynamic-dns.service` | Oneshot publisher (no `[Install]`; does nothing until enabled with a name) | Activated by the timer or manual `start` |
| `home-warden-infra-health.timer` | Every 5 minutes → infrastructure check; mails the Settings recipient on a failure or recovery | `systemctl list-timers home-warden-infra-health.timer`; `sudo systemctl start home-warden-infra-health.service` |
| `home-warden-infra-health.service` | Oneshot `infra-health-check --alert` (no `[Install]`) | Activated by the timer or manual `start` |
| `home-warden-client-pki-crl.timer` | Daily 04:45 → re-sign the client CA's CRL; installed once the store has a CA ([docs/client-pki.md](./client-pki.md)) | `systemctl list-timers home-warden-client-pki-crl.timer`; `sudo systemctl start home-warden-client-pki-crl.service` |
| `home-warden-client-pki-crl.service` | Oneshot `scripts/client-pki crl` (no `[Install]`) | Activated by the timer or manual `start` |

`setup-service --install-sudoers` also installs a root-owned `/usr/local/sbin/home-warden-nginx-test-candidate` helper, `/usr/local/libexec/home-warden/host-guard`, the matching `/etc/sudoers.d/home-warden-nginx-test` rule, the deploy helper `/usr/local/libexec/home-warden/setup-service-apply`, `/etc/sudoers.d/home-warden-deploy`, and the root-owned `/usr/local/etc/home-warden-preview-conf-path` marker that records the one preview candidate path the helper is allowed to test. The helper refuses a missing or symlinked preview file, requires that file to sit in `web-ui-preview`, and hands it to the installed `/usr/local/libexec/home-warden/nginx-test-and-reload` validator with validate-only set. That validator snapshots the preview config, runs `nginx -t` as the operator, and exits without reloading the live service. The web UI backend may only run that exact command via `sudo -n`; both the backend and the helper read the candidate path from the same marker file, so changing `SCRATCH_DIR` means re-running `setup-service --install-sudoers` to refresh that single source of truth. Until `setup-service` installs or refreshes those files on the designated host, the UI can still render diffs but `nginx -t` remains unavailable and Apply stays blocked.

Logs (also listed above):

| Unit / script | Log |
| --- | --- |
| `home-warden-nginx.service` | `journalctl --unit=home-warden-nginx.service` (+ nginx `logs/`) |
| `home-warden.service` | `journalctl --unit=home-warden.service` |
| cert renewer | `journalctl --unit=home-warden-certbot.service` |
| config reload oneshot | `journalctl --unit=home-warden-reload.service` |
| healthcheck | `journalctl --unit=home-warden-healthcheck.service`; a manual run also writes `~/scratch/home-warden/healthcheck.log` |
| dynamic DNS | `journalctl --unit=home-warden-dynamic-dns.service` |
| infrastructure check | `journalctl --unit=home-warden-infra-health.service` |

## Config watch → nginx -t → reload

**Why:** so edits to the home nginx conf are applied without a manual `systemctl reload`, and bad syntax never takes workers down.

**How it triggers (automatic):** `home-warden-reload.path` watches both `HOME_NGINX_CONF` and its parent directory (`PathModified=`). Typical editor saves (rename into place) and in-place edits (`sed -i`) both fire the path unit. Systemd debounces bursts into one activation.

nginx rereads a CRL or client CA bundle only on reload, so a revoke has to trigger one too. `setup-service` finds the directory of every `ssl_crl` and `ssl_client_certificate` path in the served conf (via `nginx -T`) and watches each one through a generated drop-in, `/etc/systemd/system/home-warden-reload.path.d/home-warden-client-pki.conf`. The drop-in is removed once the conf names none ([#151](https://github.com/the-hcma/home-warden/issues/151)). Watching the directory, not the file, catches a CRL republished by atomic rename. Re-run `./scripts/setup-service` after adding such a directive, just as for a new sandbox path (see the sandbox caveat below).

**What runs:** `home-warden-reload.service` executes the root-owned `/usr/local/libexec/home-warden/nginx-test-and-reload` copy. The service itself is root. The reload unit waits for `home-warden-nginx.service` and does not require the nginx socket, so a certificate or catalog reload cannot start a socket that maintenance stopped. Before `nginx -t`, the script refuses a config that executes operator code or loads a refused module. When it runs as root it copies the scanned operator config into a private root-owned snapshot, grants only the operator read and search access with a named ACL, always copies the main configuration file, rewrites includes and relative certificate paths so validation opens the snapshot copies, and rewrites a live include symlink to its root-owned snapshot alias, pins each `load_module` to the verified module path, scans and tests the snapshot, and refuses the reload if the live files changed during validation. A quote starts a quoted token only at a token boundary. A distro include symlink whose target stays live keeps a snapshot alias to that live target. A copied distro alias becomes the rewritten target file. A distro file stays on its live path only when that file and every directory above it are root-owned and not group- or world-writable, every `load_module` in it already names that verified path, every include and configuration-input path in it is absolute, and every include it names can stay live. A distro include glob stays live only when every directory it traverses, including an empty match, is root-controlled and every current match can stay live. A closing brace ends a statement only at the start of a token. Statement delimiters are tokens, so a later include is still scanned. Comparison copies are taken from the snapshot bytes and stay outside the include tree so a glob cannot load them. `nginx -t` and `nginx -T` then run as the operator:

1. `nginx -t` against the conf + scratch prefix, as the operator
2. On success → `systemctl reload home-warden-nginx.service` (restart fallback)  
3. On `-t` failure → **no reload** (fail closed; last good workers keep serving)

```bash
systemctl status home-warden-reload.path
# Edit the file HOME_NGINX_CONF selects (~/home/nginx/conf/nginx.conf, or ~/home/nginx/server/nginx.conf on a
# checkout that has not been renamed) with a valid change → expect an entry in:
journalctl --unit=home-warden-reload.service --follow
# Break syntax on purpose → log shows FAIL; live traffic keeps the last good conf
# Manual dry-run of the helper (no path unit):
HOME_NGINX_CONF=/path/to/nginx.conf ./scripts/nginx-test-and-reload
```

Editor save storms / temp files in the conf directory may trigger extra runs; `-t` still prevents applying a broken conf.

**Sandbox caveat:** `home-warden-nginx.service` only sees the parts of `/home` it was bound at install time — the conf's own directory, `CONF_DIR`, `SCRATCH_DIR`, and any `root`/`alias`/`include`/`ssl_*` path under a home directory that `setup-service` found via `nginx -T`. If an edit adds a new such path (e.g. a new static `root`), re-run `./scripts/setup-service`; the reload alone passes `nginx -t` (run as the operator, outside the sandbox) but the live workers will get `403`/`404` or fail to load the file. Discovery binds single files for most file directives, but binds the containing directory for `ssl_crl`, `ssl_client_certificate`, and `ssl_trusted_certificate`: those files are typically republished by atomic rename (a CRL refresh, a rotated CA bundle), and a single-file bind pins the old inode, so nginx would keep reading the stale file across reloads ([#148](https://github.com/the-hcma/home-warden/issues/148)). Keep such a file in a dedicated, key-free directory, since that whole directory becomes readable to the sandbox; if the directory holds a private key (`*.key`, `*.p12`, `*.pfx`, or a PEM `PRIVATE KEY` block), discovery falls back to a single-file bind and warns, trading freshness for keeping the key out of the sandbox. Discovery never exposes `/root`, a bare home directory, a hidden path (`~/.ssh`, `~/.config`, …), or a path with characters outside `[A-Za-z0-9._@+-]` — keep served files under a dedicated directory; `setup-service` warns about any it refused.

## Notes

- Units are **system** (not user linger): systemd binds 80/443 and passes fds via `Environment=NGINX=3:4;`.
- `ConditionHost` pins the units to the designated host (machine-id **or** hostname); see [Designated host](#designated-host) for the same guard applied inside the scripts themselves.
- IPv6: each `listen [::]:80` / `listen [::]:443` in the served conf gets a matching IPv6-only socket, via generated `home-warden-ipv6.conf` drop-ins for `home-warden-nginx.socket` and `home-warden-nginx.service` (which also extend `NGINX=`). Add the IPv6 listens to every vhost that should answer over IPv6, then rerun `setup-service`; see [Dual-stack IPv6](./architecture-socket-activation.md#dual-stack-ipv6).
- Certbot runs as the operator (not the `home-warden-nginx` account nginx uses); the oneshot starts the root-owned `home-warden-reload.service` with `OnSuccess` after a successful renew (no passwordless sudo required for the timer).
