# Host reports from home-wardenette

home-wardenette runs the checks that only a host can see (disk space, failed units, the UPS, whether a job produced fresh output) and reports them to home-warden, which judges them with the other infrastructure checks. The design and the split between local and remote checks is [#383](https://github.com/the-hcma/home-warden/issues/383); the per-host check lists live in the served-config repository (`hosts/<host>/home-wardenette/checks.yml`).

This page covers the endpoint that receives reports, how they are stored and judged, and how a host sends them with `home-wardenette --report`.

## The endpoint

`POST /api/v1/wardenette/report` takes one JSON document, at most 256 KiB:

```json
{
  "schema": 1,
  "host": "alpha",
  "sent_at": "2026-12-16T22:40:00Z",
  "interval_s": 300,
  "checks": [
    {"id": "disk:/data", "status": "fail", "detail": "11 GB free of 4.6 TB (0.2%)"}
  ]
}
```

- A report is the host's **whole** set. The newest one replaces the old, and a check that is no longer in it is no longer reported.
- `status` is `ok`, `fail` or `skip`. A `skip` means the check could not run and keeps whatever state was recorded, so it is never read as a recovery.
- `id` is a short name (letters, digits and `._:/@=+-`) that is unique on the host. `detail` is plain text of at most 500 characters. At most 500 checks, and `interval_s` between 30 and 86400 seconds.
- The answer is `204`. `403` means the request names no host, `413` the body is too large, `422` the report is invalid (the message says why), `500` it could not be stored.

## Who is reporting

The host is the one named by the **client certificate**: its common name must be `wardenette-<host>`, and a body that names another host is refused. A header, a query or a field in the body never names a host.

The app learns the certificate's subject through `create_app(wardenette_identity=...)`, a function from the request to a host name or `None`. The default reads `X-SSL-Client-Verify` and `X-SSL-Client-DN` only when `WARDENETTE_TRUST_PROXY_HEADERS=1`, `X-Warden-Proxy-Token` matches the non-empty `WARDENETTE_PROXY_TOKEN`, the raw TCP peer (recorded before uvicorn rewrites the client address from `X-Forwarded-For`) is loopback, and verify is `SUCCESS`, then turns the DN into the host with `host_from_client_dn`. A missing recorded peer is refused: the rewritten client address is not used. Until the trust variable and the token are set, every report is refused, so an upgrade cannot trust headers that a not-yet-reloaded vhost still passes through, and a local process that connects to the loopback backend cannot forge them. Every rendered proxy vhost clears `X-Warden-Proxy-Token`. A catalog entry with `forward_client_cert: true` makes nginx overwrite the two certificate headers from `$ssl_client_verify` and `$ssl_client_s_dn`, and that vhost returns `421` unless the TLS handshake's SNI matches its own `server_name`, ignoring case, because `$ssl_client_verify` describes the handshake and another vhost may be the one that asked for a certificate. Only the generated `home-warden` vhost, and only when it proxies to loopback port 8090 and requests a client certificate (`client_cert.mode` `optional` or `required`), then includes `/etc/home-warden/wardenette-proxy-token*.conf`. A catalog file cannot mark a vhost as the report vhost; only the generated `home-warden` entry carries that mark. The backend compares the raw `X-Warden-Proxy-Token` bytes with the configured token. That snippet is one line, `proxy_set_header X-Warden-Proxy-Token "<token>";`, root-owned mode 0640, readable by the nginx account and by the operator who validates the configuration, and not by other accounts. A wildcard that matches nothing still passes `nginx -t`, and reports stay refused until the snippet is installed. Forwarding a client certificate on any other vhost does not send the report token. Every other rendered proxy vhost clears both certificate headers, so a client cannot supply them. The generated web-UI vhost requests client certificates, and forwards those headers, only when `config.toml` sets both `wardenette_client_ca` and `wardenette_client_crl`; the mode is `optional`, so the UI stays reachable without a certificate. Without that client-CA policy the vhost does not forward certificate headers, because `$ssl_client_verify` describes the TLS connection and another vhost may be the one that asked for a certificate. A hand-maintained report vhost must overwrite or clear the same headers, return `421` unless the TLS handshake's SNI matches its own `server_name`, ignoring case, and set the token. Set `WARDENETTE_TRUST_PROXY_HEADERS=1` and `WARDENETTE_PROXY_TOKEN` on the web service only after that nginx configuration is loaded. Load `WARDENETTE_PROXY_TOKEN` from an `EnvironmentFile` that only the service account can read. Do not put the token in a unit `Environment=` line, which other local accounts can read from the unit.

## Storage

Writers take a lock on the directory and an older report never replaces a newer one, so two requests in flight at once leave the newest stored. The newest report of each host is `$WARDENETTE_REPORTS_DIR/<host>.json` (default `$SCRATCH_DIR/wardenette-reports`), written atomically with mode `0600`. Freshness is the time home-warden **received** the report; the sender's `sent_at` is kept for display only, so a host with a wrong clock cannot look fresh or stale.

## How reports are judged

`infra-health-check` and `GET /health/infrastructure` read the stored reports and the declared check lists, and return rows with the role `wardenette`. The alert state, the mail on a new failure and on recovery, and the web page are the existing ones. That mail goes to the infrastructure alert recipient saved in Settings, through the saved SMTP settings. A non-empty `INFRA_HEALTH_ALERT_TO` in the process environment or in `~/.config/home-warden-infra-health.env` is mailed instead of that saved recipient, and a blank value is not.

| Row | Meaning |
| --- | --- |
| `<host> reporting` | Fails when the newest report is older than three of the host's own intervals, is stamped more than five minutes in the future, or when a host that declares checks has never reported. |
| `<host>: <check id>` | The check's own status (its own namespace, so a check named `reporting` cannot collide with the host's rows). A check declared in `checks.yml` but missing from a fresh report fails. |
| `<host> checks.yml` | Whether the declared list could be read (and how many checks it declares). |
| `declarations` | Whether the hosts' check lists could be found. A directory that cannot be listed fails here instead of silently becoming an empty list. |
| `reports` | Whether the reports directory could be read. A corrupt report of one host fails that host's `reporting` row (its declared checks are held as skips), not this one. |
| `report files` | Fails for a stored file that is no host's report (a name that is not a host). |

- While the reports directory or the hosts directory cannot be read, the alert state keeps every `wardenette` row missing from the run; while one host's check list cannot be read it keeps only that host's rows, its `reporting` row included. A failure is then not repeated, and its recovery is still mailed once the inventory reads again. Other roles' state is never held by this.
- A declared check id follows the same rule as a reported one: letters, digits and `._:/@=+-`, starting with a letter or digit, at most 128 characters. A list holding an id outside it (a space, say) is an unreadable list for that host, and its `<host> checks.yml` row names the id.
- Only directories under `hosts/` that are valid host names (lowercase letters, digits and hyphens) are read; any other is ignored.
- When a host's report is not fresh, its checks are **skips**, not their last status: the single `reporting` row carries the failure, and an old `ok` is never taken for a recovery.
- A host that declares checks but has not reported, and a check newly declared but not yet reported, wait for `WARDENETTE_GRACE_SEC` (default 3600) counted from when the list file last changed on this host, so a host that has not pulled the new list yet is not blamed.
- A host that reports but has no `checks.yml` is shown and never failed for it.
- Silence is only noticed where the timer runs: `infra-health-check` is every 5 minutes, so a host is called silent after its three intervals plus up to five minutes.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDENETTE_REPORTS_DIR` | `$SCRATCH_DIR/wardenette-reports` | Where the newest report of each host is kept. The web service writes it and `infra-health-check` reads it, so both must see the same path. |
| `WARDENETTE_GRACE_SEC` | `3600` | How long a newly declared host or check may be missing. |
| `WARDENETTE_PROXY_TOKEN` | empty | Shared with the nginx snippet. Empty refuses every report. Load it from an `EnvironmentFile` readable only by the service account, not from a unit `Environment=` line. |
| `WARDENETTE_TRUST_PROXY_HEADERS` | unset | Must be `1` before certificate headers from the loopback proxy are trusted. |

## Sending a report

`home-wardenette --report` reads `hosts/<host>/home-wardenette/checks.yml` (or `HOME_WARDENETTE_CHECKS`), runs each declared check once, and POSTs the whole set to `HOME_WARDENETTE_REPORT_URL` with the client certificate in `HOME_WARDENETTE_REPORT_CERT` and `HOME_WARDENETTE_REPORT_KEY`. `HOME_WARDENETTE_REPORT_CA` is optional. The URL must be `https`, and its host must be the report vhost's DNS name: an IP literal sends no matching SNI, and that vhost returns 421 unless the handshake name matches. The send has one 15-second deadline covering name lookup, connect, TLS, and the response. Each of those steps gets only the time left. The status line must be `HTTP/1.0` or `HTTP/1.1` with a three-digit code, an informational status is not the answer, a redirect is refused, and the send is not retried. The request target keeps any semicolon parameters from the configured URL. A declared check list that exists but is not a regular file is a configuration error, and so is a present `hosts`, host, or `home-wardenette` path that is not a directory. Discovery does not fall through to a lower-priority checkout in those cases. `--dry-run` prints the JSON and sends nothing. A failing check is in the report; a successful send still exits 0. Exit 2 is a configuration error, exit 1 a send failure.

`HOME_WARDENETTE_HOST` names the host (the short hostname otherwise). `HOME_WARDENETTE_REPORT_INTERVAL` is the interval written into the report (default 300). The certificate common name must be `wardenette-<host>`.

Built-in kinds, each with explicit thresholds: `disk` (`path` and `min_free_bytes` or `min_free_percent`), `file-fresh` (`path`, `max_age_sec`, `min_size_bytes`, optional `glob` when `path` is a directory, and optional `when_stale: skip` so a file older than `max_age_sec` reads as a skip instead of a failure, for a source that legitimately has nothing new, such as an rsync pull with no new files; a missing file, a too-small file and a future stamp still fail; a file or timer stamp more than five minutes in the future fails), `unit` (`unit`, `scope`, and `max_age_sec` for a `.timer`), `units-failed` (`scope`, optional `ignore`), `ups` (`name`, `min_charge`; `OB`, `LB`, `OFF` and `FSD` fail), `raid-scrub` (`path` of mdstat; array names are the kernel names in that file, including `md_d0` and a name created through `new_array`; a `check` or `repair` scrub skips only that array, because its mismatch count is cleared when the scrub starts, and a mismatch on another array still fails; mdstat is read again after the counters, and an array that starts a scrub between those reads is skipped), `cert-file` (`path`, `days`). `checks-valid` fails when `hosts` itself is a dangling symlink or is not a directory, when a host directory under `hosts/` cannot be examined, when that host or its `home-wardenette` directory is a dangling symlink, and when `checks.yml` exists but is not a regular file. Jobs may be declared beside the checks; `--report` validates them and does not run them. `install-timers` is a later step. `infra-agreement-check` validates every `checks.yml` offline (`checks-valid`).

A cron job proves it ran with `home-wardenette --heartbeat PATH -- COMMAND [ARG...]`: it runs the command, touches `PATH` only when the command exits 0, and returns the command's exit code unchanged, so cron mail and exit handling stay as they were; there are three exceptions: a command that cannot be started returns 127, a command killed by a signal returns 128 plus the signal number, as a shell reports it (143 for SIGTERM), and a command that succeeded but whose heartbeat file cannot be written returns 2 with an error line. SIGHUP, SIGINT and SIGTERM sent to the wrapper are forwarded to the command itself, not to processes the command starts: a supervisor that stops a whole unit or process group (systemd, a terminal's Ctrl-C) reaches them, one that signals only the wrapper's PID does not. Pair `PATH` with a `file-fresh` check whose `max_age_sec` is a little over the job's period, and the job's silence becomes a failing row; once that row reads ok, the old cron-side check can be commented out.

Three cautions when retiring a cron-side check this way. First, a row reading ok proves only recent evidence: before the old check goes, confirm the scheduled `infra-health-check --alert` pass runs and that its mail reaches the intended recipient, because the web view can show a failing row without sending a notice. Second, `when_stale: skip` turns silence into a skip, so a producer that stopped and left a valid old file looks the same as one with nothing new: keep a separate liveness check (a `--heartbeat` file on the job itself) wherever silence must stay detectable. Third, `when_stale` is an unknown key to an older `home-wardenette --report` and `infra-agreement-check`, and an unknown key rejects the whole `checks.yml`, including its unrelated checks: roll the new reader out to a host before its `checks.yml` uses the key, and remove the key before rolling that host back. The same goes for a cron line changed to `--heartbeat`: an older `home-wardenette` rejects the mode and never runs the job, so put the direct command back in the crontab before downgrading the executable. Rolling back also ends the heartbeat updates, and the row can look healthy until the last stamp expires, so restore and verify the old cron-side check first, and only then remove the heartbeat declaration from `checks.yml`.
