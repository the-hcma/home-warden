# Host reports from home-wardenette

home-wardenette runs the checks that only a host can see (disk space, failed units, the UPS, whether a job produced fresh output) and reports them to home-warden, which judges them with the other infrastructure checks. The design and the split between local and remote checks is [#383](https://github.com/the-hcma/home-warden/issues/383); the per-host check lists live in the served-config repository (`hosts/<host>/home-wardenette/checks.yml`).

This page covers the **server side**: the endpoint that receives reports, how they are stored and how they are judged. The sender (`home-wardenette --report`) and the nginx forwarding of the client certificate are separate steps.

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

The app learns the certificate's subject through `create_app(wardenette_identity=...)`, a function from the request to a host name or `None`. The default names nobody, so **until nginx forwards a verified certificate subject every report is refused with 403**. `host_from_client_dn` turns nginx's `$ssl_client_s_dn` into the host. That forwarding (a catalog option that sets the header from `$ssl_client_s_dn` only when `$ssl_client_verify` is `SUCCESS`, overwriting anything a client sent) is the next step; do not trust a client-supplied header for this.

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
