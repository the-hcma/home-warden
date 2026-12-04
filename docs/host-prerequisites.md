# Host prerequisites — Milestone 1 (socket-activated nginx)

Target: **Ubuntu 26**, **nginx 1.28.3**, systemd **259+** (machine-id `ConditionHost`).

> This doc covers install and day-2 ops. For how socket activation actually works and its security trade-offs, see [architecture-socket-activation.md](./architecture-socket-activation.md).

## One-shot install

`scripts/setup-service` owns the full bring-up: designated-host check, sudo prompt, package/conf checks, scratch layout, **`sudo nginx -t`**, optional `scripts/on-deploy`, unit install, mask distro nginx, enable socket + certbot/healthcheck timers + conf watch, and start the service (refuses to start if validation fails).

home-warden only ever acts on the one host it has been explicitly pinned to (see [Designated host](#designated-host) below). On the intended host, for the first install:

1. **Check prerequisites** (see [Optional preflight](#optional-preflight)):

   ```bash
   ./scripts/bootstrap
   ```

2. **Create the nginx service account.** nginx runs as its own locked `home-warden-nginx` system account, never as you. `setup-service` creates it for you in the next step; read [nginx service account](#nginx-service-account) for why, and for the exact commands if you'd rather create and inspect it by hand first.

3. **Install and start:**

   ```bash
   # Optional: set conf path if not at ~/home/nginx/conf/nginx.conf
   # export HOME_NGINX_CONF=/path/to/nginx/conf/nginx.conf
   ./scripts/setup-service --confirm-host   # or omit and answer the interactive prompt
   ```

4. **Verify** as in [nginx service account](#verify).

Subsequent runs on the same host need no flag:

```bash
./scripts/setup-service
```

## Designated host

`scripts/lib/host-guard` refuses every mutating action (setup-service, on-deploy, cert-renewer, healthcheck alerts, the conf-watch reload) unless the current host matches the one pinned in `~/.config/home-warden-host` / `~/.config/home-warden-machine-id`. These are host-local files, **never committed to the repo** (see `.cursor/rules/no-private-infra.mdc`) — nothing pins home-warden to a real hostname in tracked files.

- First run on the intended host: `./scripts/setup-service --confirm-host` (or answer `y` at the interactive prompt) records that host as the pin.
- Moving to different hardware: `./scripts/setup-service --repin-host` on the new host (the full procedure, with parity checks and rollback, is [host-migration.md](./host-migration.md)).
- Everywhere else (a dev laptop, a CI runner, a session-init hook that happens to run `scripts/on-deploy`), these scripts print a refusal and exit non-zero instead of touching live state.
- `./scripts/setup-service --status` reports the current pin and whether this host matches it, without mutating anything.
- `HOME_WARDEN_SKIP_HOST_GUARD=1` bypasses the check — manual testing only, never set it in a unit or timer.

## nginx service account

nginx (`home-warden-nginx.service`) runs as its own locked system account, `home-warden-nginx`, with a group of the same name. The certbot, healthcheck, and catalog-heal units keep running as you, the operator.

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

`setup-service` then renders `User=home-warden-nginx` / `Group=home-warden-nginx`, restarts nginx whenever the running master's uid or gid doesn't match that account (so an interrupted earlier run still converges), and fails unless nginx stays up as that account (see `confirm_running`). `cert-renewer` run by hand (like `on-deploy` / `nginx-test-and-reload`) takes the group from the installed unit's `Group=` unless `SERVICE_GROUP` is set.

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
SERVICE_USER="$(id -un)" ./scripts/setup-service
```

### Upgrading from a #43 install

Hosts installed before #132 run nginx as a `home-warden` account. One plain `./scripts/setup-service` run migrates them with no manual steps:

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

```bash
tail --follow=name --retry ~/scratch/home-warden/home-warden.log
tail --follow=name --retry ~/scratch/home-warden/logs/error.log
tail --follow=name --retry ~/scratch/home-warden/logs/access.log
tail --follow=name --retry ~/scratch/home-warden/cert-renewer.log
tail --follow=name --retry ~/scratch/home-warden/nginx-test-and-reload.log
tail --follow=name --retry ~/scratch/home-warden/healthcheck.log
```

`setup-service` installs `/etc/logrotate.d/home-warden` (from `etc/logrotate/home-warden`): daily, capped at 100M, 14 rotations kept, `copytruncate` (no reopen signal needed — see [docs/architecture-socket-activation.md](./architecture-socket-activation.md) for why). Runs via the distro's standard `logrotate.timer`/cron, no home-warden-specific timer needed.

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

Keep the file at mode `0600`, and do not leave the email or key lines next to the token: `certbot-dns-cloudflare` refuses that mix, so certificate issuance would fail, and `scripts/cutover-preflight` fails it. Prove the token before retiring the key. `scripts/cert-renewer --dry-run` is the check that exercises `Zone:DNS:Edit`: certbot's staging DNS-01 challenge writes and removes a TXT record, so read its output and require a simulated renewal for each lineage, with certbot actually running the DNS challenge in each certificate's zone: certbot can reuse a cached authorization, and a dry run that does so succeeds without testing write access. A lineage reported as `incomplete lineage (no renewal config)` is skipped without touching DNS and proves nothing for that name, so a clean exit alone is not enough. `scripts/dns-sync --target <ip> --dry-run` only reads, so it proves `Zone:Read` and the zone lookup, not an edit. `scripts/cutover-preflight` reports `cloudflare-credentials` as `ok` (it warns while the file still uses the global key). Put the token on every host that carries a copy of the file first (a replacement host gets one through docs/host-migration.md) and verify each of them the same way, because regenerating the global key breaks certificate renewal and DNS sync on any host that still uses it. Only then regenerate the global key in the dashboard, so a copy left in a backup or a log is dead. Never paste the token or the key into an issue, a log or a pull request.

Migrate the file that each consumer actually reads, which is not always `conf/cloudflare.ini`. `scripts/cert-renewer` and the Python tools read `CLOUDFLARE_CREDENTIALS` (default `conf/cloudflare.ini` in the checkout), and each scheduled unit loads its own env file, which can set `CLOUDFLARE_CREDENTIALS` to another path: `~/.config/home-warden-certbot.env` for `home-warden-certbot.service` and the web service, and `~/.config/home-warden-catalog-heal.env` for the catalog healer (`etc/home-warden-certbot.env.example`, `etc/home-warden-catalog-heal.env.example`). A dry run from a shell loads none of them, so it can pass against the new file while a scheduled unit still uses the old key. Read each unit's `EnvironmentFile=` path from `systemctl cat home-warden-certbot.service home-warden-catalog-heal.service` (it is the owner's home, which `$HOME` is not when you work from another account), list the overrides with `sudo grep -H CLOUDFLARE_CREDENTIALS <each EnvironmentFile path>`, migrate each distinct path they name, and verify each unit with its own env file loaded by systemd, so that every override it sets applies together (the credentials path, and the domains file and certbot directory the renewal unit can also override). Do not load the file by sourcing it in your shell: a shell reads quotes, `$` and `;` differently from systemd and would run parts of a value. The units are system units (`setup-service` installs them under `/etc/systemd/system` and they run as the owner), and a transient unit does not inherit the installed one's user, working directory or `Environment=` lines, so read them with `systemctl cat home-warden-certbot.service` and mirror them: `--uid=<owner> --gid=<owner>`, `--working-directory=<checkout>` (a relative `CLOUDFLARE_CREDENTIALS` resolves from it) and one `--setenv=NAME=value` per `Environment=` line, such as the `CONF_DIR` that `setup-service` was run with and the `CERTBOT_CONFIG_DIR` derived from it. Then run `sudo systemd-run --pipe --wait --collect --uid=<owner> --gid=<owner> --working-directory=<checkout> --property=EnvironmentFile=-<the EnvironmentFile path from systemctl cat> <checkout>/scripts/cert-renewer --dry-run` (the leading `-` keeps the env file optional, as in the installed unit, and the path is the exact one the unit names, never `$HOME`, which your shell would expand to your own home) and `<checkout>/scripts/cutover-preflight` the same way, and, if the unit's `PATH` does not include `uv`, pass `--setenv=PATH=<directory holding uv>:<the unit's complete PATH from systemctl cat>` (prepend the directory: `--setenv=PATH=` replaces the whole value, and a `PATH` without `bash` and the system tools cannot start these scripts). Do both again for `home-warden-catalog-heal.service` with the `EnvironmentFile=` path and the mirrored lines of that unit, because the healer is started with `--apply-cert` and so also runs `cert-renewer` with that file's credentials, and because it works on every vhost of the served catalog, which can include zones that are not in the domains file the renewal unit reads. Under the healer's environment run `scripts/catalog-health-check --cloudflare-credentials <path>` and confirm the `dns` check is `ok` for every service, then run the same transient `cert-renewer --dry-run` as `/usr/bin/env CERTBOT_DOMAINS_FILE=<temporary file> <checkout>/scripts/cert-renewer --dry-run`, with the temporary file listing each catalog `server_name` the real domains file lacks, and confirm its `dns-01 challenge` lines the same way. Set the override on the launched command like this and not with `--setenv`: a value in the unit's `EnvironmentFile=` takes precedence over `--setenv`, so a healer env file that already sets `CERTBOT_DOMAINS_FILE` would silently retest the regular domains instead of the extra zones. Only a `cert-renewer --dry-run` that ran the DNS challenge proves a token can edit DNS, so the `cutover-preflight` result alone is not enough for either file: it only reports that an API token is configured, never its zones or permissions. A clean exit does not show that a challenge ran in every zone, because certbot logs it below its console level, and `cert-renewer` starts one certbot per domain, which rotates the log on every run and keeps 14 backups (`--max-log-backups 14`), so read `letsencrypt.log` and the numbered `letsencrypt.log.N` files under `<SCRATCH_DIR>/logs/certbot` that this dry run wrote (go by their timestamps: older ones can show challenges made with the global key) for a `dns-01 challenge for <domain>` line for each domain in the file the unit reads, and verify at most 14 domains at a time (a temporary `CERTBOT_DOMAINS_FILE` per batch) so that no result is rotated out, and for the DNS reads check that `scripts/dns-sync --target <ip> --dry-run` prints a result line for every service you expect and that none is `skipped` or failed. Do this before regenerating the global key.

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

The admin web UI is a FastAPI backend (`scripts/catalog-health-server`) on loopback `127.0.0.1:8090`, with a PAM login and a per-source-IP rate limiter. It is on when `fqdn` is set in `~/.config/home-warden/config.toml`. `setup-service` then installs and restarts `home-warden.service`, a system unit run as the owner; with `fqdn` empty it stops and disables it. The synthetic catalog entry for that vhost is named `home-warden` (reserved): before enabling `fqdn`, rename any existing `services.json` entry that already uses `name: "home-warden"` or the same `server_name` as `fqdn`, or render/health/heal will refuse the collision. The unit deliberately sets no `NoNewPrivileges=`: the PAM login runs the setgid `unix_chkpwd` helper, which a no-new-privileges unit would block. The backend binds loopback only and nginx is its only public entrance. On a host whose nginx config is rendered from the catalog, setting `fqdn` makes `render-catalog` include the vhost (proxying to `127.0.0.1:8090` with `X-Forwarded-For` and the `Host` header passed, which the rate limiter and the cookie domain depend on), but neither `setup-service` nor `on-deploy` runs `render-catalog`: render it, write the output to the file `HOME_NGINX_CONF` names, and let the config watch run `nginx -t` and reload (or run `scripts/nginx-test-and-reload`). The certificate and the DNS record are separate steps. A host that serves a hand-written config needs its own vhost for the name with the same proxying. The page's JavaScript bundle (`app/api/static/dist/main.js`) is built, not checked in. `scripts/on-deploy`, which `setup-service` runs, builds it when the web UI is enabled and the bundle is missing, older than `web/`, or stamped (`dist/commit-sha`) with a commit other than the checkout's `HEAD`, so a backend-only deploy still refreshes the About panel's commit (a frozen `pnpm install` and `pnpm run build`, through the shared helpers of repository-helpers, which must be installed as a sibling clone, at `~/work/ai/repository-helpers`, or named by `REPOSITORY_HELPERS_DIR`); a host without the web UI needs neither node nor repository-helpers. After the hook, `setup-service` refuses to install the unit if the bundle is still missing or stale, and prints the build command to run by hand: `cd web && pnpm install --frozen-lockfile && pnpm run build`. `setup-service` refuses to install the unit when a path it writes into it (the repository, home, scratch, conf and config directories, `services.json`, the zones file, the PKI store) contains anything but letters, digits, space and `. _ / @ : + , = ~ -`: `sed` and systemd read characters such as `&`, `|`, a backslash and `%` differently, so such a path would reach the unit changed. Log: `~/scratch/home-warden/web.log`.

## Operating units (status, start, stop)

All units are **system** units installed by `setup-service` (need `sudo` for start/stop/reload where noted). Quick status:

```bash
./scripts/setup-service --status
systemctl status home-warden-nginx.socket home-warden-nginx.service \
  home-warden-certbot.timer home-warden-reload.path \
  home-warden-healthcheck.timer --no-pager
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
| `home-warden-client-pki-crl.timer` | Daily 04:45 → re-sign the client CA's CRL; installed once the store has a CA ([docs/client-pki.md](./client-pki.md)) | `systemctl list-timers home-warden-client-pki-crl.timer`; `sudo systemctl start home-warden-client-pki-crl.service` |
| `home-warden-client-pki-crl.service` | Oneshot `scripts/client-pki crl` (no `[Install]`) | Activated by the timer or manual `start` |

`setup-service` also installs a root-owned `/usr/local/sbin/home-warden-nginx-test-candidate` helper, `/usr/local/libexec/home-warden/host-guard`, the matching `/etc/sudoers.d/home-warden-nginx-test` rule, and the root-owned `/usr/local/etc/home-warden-preview-conf-path` marker that records the one preview candidate path the helper is allowed to test. The web UI backend may only run that exact command via `sudo -n`; both the backend and the helper read the candidate path from the same marker file, so changing `SCRATCH_DIR` means re-running `setup-service` to refresh that single source of truth. Until `setup-service` installs or refreshes those files on the designated host, the UI can still render diffs but `nginx -t` remains unavailable and Apply stays blocked.

Logs (also listed above):

| Unit / script | Log |
| --- | --- |
| `home-warden-nginx.service` | `~/scratch/home-warden/home-warden.log` (+ nginx `logs/`) |
| `home-warden.service` | `~/scratch/home-warden/web.log` |
| cert renewer | `~/scratch/home-warden/cert-renewer.log` |
| config reload oneshot | `~/scratch/home-warden/nginx-test-and-reload.log` |
| healthcheck | `~/scratch/home-warden/healthcheck.log` |

## Config watch → nginx -t → reload

**Why:** so edits to the home nginx conf are applied without a manual `systemctl reload`, and bad syntax never takes workers down.

**How it triggers (automatic):** `home-warden-reload.path` watches both `HOME_NGINX_CONF` and its parent directory (`PathModified=`). Typical editor saves (rename into place) and in-place edits (`sed -i`) both fire the path unit. Systemd debounces bursts into one activation.

nginx rereads a CRL or client CA bundle only on reload, so a revoke has to trigger one too. `setup-service` finds the directory of every `ssl_crl` and `ssl_client_certificate` path in the served conf (via `nginx -T`) and watches each one through a generated drop-in, `/etc/systemd/system/home-warden-reload.path.d/home-warden-client-pki.conf`. The drop-in is removed once the conf names none ([#151](https://github.com/the-hcma/home-warden/issues/151)). Watching the directory, not the file, catches a CRL republished by atomic rename. Re-run `./scripts/setup-service` after adding such a directive, just as for a new sandbox path (see the sandbox caveat below).

**What runs:** `home-warden-reload.service` executes `scripts/nginx-test-and-reload` as root:

1. `nginx -t` against the conf + scratch prefix  
2. On success → `systemctl reload home-warden-nginx.service` (restart fallback)  
3. On `-t` failure → **no reload** (fail closed; last good workers keep serving)

```bash
systemctl status home-warden-reload.path
# Edit the file HOME_NGINX_CONF selects (~/home/nginx/conf/nginx.conf, or ~/home/nginx/server/nginx.conf on a
# checkout that has not been renamed) with a valid change → expect an entry in:
tail --follow=name --retry ~/scratch/home-warden/nginx-test-and-reload.log
# Break syntax on purpose → log shows FAIL; live traffic keeps the last good conf
# Manual dry-run of the helper (no path unit):
HOME_NGINX_CONF=/path/to/nginx.conf ./scripts/nginx-test-and-reload
```

Editor save storms / temp files in the conf directory may trigger extra runs; `-t` still prevents applying a broken conf.

**Sandbox caveat:** `home-warden-nginx.service` only sees the parts of `/home` it was bound at install time — the conf's own directory, `CONF_DIR`, `SCRATCH_DIR`, and any `root`/`alias`/`include`/`ssl_*` path under a home directory that `setup-service` found via `nginx -T`. If an edit adds a new such path (e.g. a new static `root`), re-run `./scripts/setup-service`; the reload alone passes `nginx -t` (run as root, outside the sandbox) but the live workers will get `403`/`404` or fail to load the file. Discovery binds single files for most file directives, but binds the containing directory for `ssl_crl`, `ssl_client_certificate`, and `ssl_trusted_certificate`: those files are typically republished by atomic rename (a CRL refresh, a rotated CA bundle), and a single-file bind pins the old inode, so nginx would keep reading the stale file across reloads ([#148](https://github.com/the-hcma/home-warden/issues/148)). Keep such a file in a dedicated, key-free directory, since that whole directory becomes readable to the sandbox; if the directory holds a private key (`*.key`, `*.p12`, `*.pfx`, or a PEM `PRIVATE KEY` block), discovery falls back to a single-file bind and warns, trading freshness for keeping the key out of the sandbox. Discovery never exposes `/root`, a bare home directory, a hidden path (`~/.ssh`, `~/.config`, …), or a path with characters outside `[A-Za-z0-9._@+-]` — keep served files under a dedicated directory; `setup-service` warns about any it refused.

## Notes

- Units are **system** (not user linger): systemd binds 80/443 and passes fds via `Environment=NGINX=3:4;`.
- `ConditionHost` pins the units to the designated host (machine-id **or** hostname); see [Designated host](#designated-host) for the same guard applied inside the scripts themselves.
- IPv6: each `listen [::]:80` / `listen [::]:443` in the served conf gets a matching IPv6-only socket, via generated `home-warden-ipv6.conf` drop-ins for `home-warden-nginx.socket` and `home-warden-nginx.service` (which also extend `NGINX=`). Add the IPv6 listens to every vhost that should answer over IPv6, then rerun `setup-service`; see [Dual-stack IPv6](./architecture-socket-activation.md#dual-stack-ipv6).
- Certbot runs as the operator (not the `home-warden-nginx` account nginx uses); reload of `home-warden-nginx.service` is done via a privileged `ExecStartPost` on the oneshot unit (no passwordless sudo required for the timer).
