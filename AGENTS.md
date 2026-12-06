# AGENTS.md — Ground Rules for home-warden

This file defines the standards for all contributors (human or AI) working on this codebase. Every change must comply with these rules before it is considered complete.

Bash / shell conventions below are adapted from [repository-helpers AGENTS.md](https://github.com/the-hcma/repository-helpers/blob/main/AGENTS.md) (Language & Runtime, Formatting & Style, Linting, Shell Script Conventions).

---

## Project

Systemd-managed **nginx** reverse proxy + certbot runner for home services.

- Config and unit templates live in this repo; the nginx process runs as an unprivileged user with sockets inherited from systemd (`NGINX=`).
- Target runtime: Ubuntu 26, nginx 1.28.3.
- Do not commit private keys, live certs, or host-specific secrets.
- Design details: [PLAN.md](./PLAN.md).

---

## Session Startup

- At the **start of every agent session**, before acting from assumed conventions, read this `AGENTS.md` in full, then read every `alwaysApply: true` rule under `.agents/rules/*.md` (plus any whose `globs` match files you will touch) — `AGENTS.md` and `.agents/rules/` together are the contract. Each `.cursor/rules/*.mdc` is a thin Cursor shim pointing at its `.agents/rules/` file. `CLAUDE.md` (a `@AGENTS.md` import), `.github/copilot-instructions.md` and `.github/instructions/agents-rules.instructions.md` are thin shims so Claude Code and Copilot reach the same guidance. Before creating any branch or writing code, initialize the session from the repository root using [repository-helpers](https://github.com/the-hcma/repository-helpers):
- Markdown files you commit, this one included, use one physical line per paragraph, list item and blockquote, with no hard line breaks (see `.agents/rules/github-content-formatting.md`).

```bash
~/work/ai/repository-helpers/scripts/dev/start-development --refresh
~/work/ai/repository-helpers/scripts/dev/start-development --worktree <stack-name> --no-interactive
```

- **`--refresh`** (first): syncs `main` (marker-aware; this repo is `gh-stack`), prunes merged worktrees and branches, pulls latest `main`, then exits.
- **plain / `--worktree`** (second): repeats sync/cleanup, then creates or resumes a worktree under `.worktrees/<stack-name>-wt`.
- AI agents must always pass **`--no-interactive`** and an explicit **`--worktree`** name.
- Do not manually create worktrees — `start-development` is the single entry point for new work.

---

## Language & Runtime

- Primary artifacts: nginx config, systemd units, Bash install/ops scripts under `scripts/`.
- Target **bash ≥ 5.x** (every script declares `#!/usr/bin/env bash` and uses `set -euo pipefail`).
- **No `.sh` extension.** The shebang declares the interpreter.
- **Language policy**: Bash stays the default for install/ops scripts under `scripts/` — prefer it unless a task genuinely needs something Bash can't do well. **Python is allowed** (e.g. the service-catalog renderer work in [#45](https://github.com/the-hcma/home-warden/issues/45), the private-CA tooling in [#49](https://github.com/the-hcma/home-warden/issues/49), the Gixy-Next security lint in [#50](https://github.com/the-hcma/home-warden/issues/50)) — this supersedes the earlier "Milestone 1 stays pure Bash" restriction. **TypeScript** is reserved for a future web UI, not install/ops paths. The first Python code landing in this repo must also add its own linting/formatting conventions here (mirroring the Bash section below), plus any CI wiring (`scripts/ci-shellcheck` is Bash-only today) — not assumed to inherit the Bash rules as-is.
- External tools as needed: `nginx`, `systemctl`, `git`, `gh`, `openssl`, `certbot`.
- **Remote timeouts and bounded retries:** `.cursor/rules/remote-timeouts-retries.mdc` (`alwaysApply`, org rule — template sync [repository-helpers#570](https://github.com/the-hcma/repository-helpers/issues/570)). Every `curl` **must** set `--max-time` *and* `--connect-timeout` (`scripts/healthcheck`: `HEALTHCHECK_TIMEOUT_SEC` / `HEALTHCHECK_CONNECT_TIMEOUT_SEC`); `certbot` calls **must** run under a bounded wrapper (`scripts/cert-renewer`'s `run_certbot`, capped per run by `CERTBOT_TIMEOUT_SEC`, default 600s, and never retried); any retry is capped/budgeted, backed off with jitter, transient-only, and never blindly re-issues a certificate.

---

## Formatting & Style

- **No automated formatter.** Consistency is enforced by conventions below and by `shellcheck`.
- Indentation: **2 spaces**. Never tabs.
- Line length: soft limit of **100 characters**; hard limit of **120**. Comments may exceed only when a long URL would otherwise be broken.
- **Markdown** (`*.md`): no hard wraps. Each paragraph, list item, or blockquote is a single line, and line breaks only separate blocks (a blank line between paragraphs, one line per list item). The line-length limits above apply to code, not Markdown prose; code fences and tables keep their own line structure. The rule files under `.agents/rules/` and `.cursor/rules/` follow their repository-helpers templates instead.
- **Timestamps**: every human-facing timestamp (log lines, check details, mail and CLI text, web UI) is the local time zone with UTC in parentheses, e.g. `2026-11-30 09:17:42 EST (2026-11-30T14:17:42Z)` ([#290](https://github.com/the-hcma/home-warden/issues/290)). Use the one formatter per language: `app.timefmt.format_timestamp`, `hw_format_timestamp` in `scripts/lib/timestamp`, `formatTimestamp` in `web/src/main.ts`. Machine-readable values (API JSON fields such as `not_after`, state files, snapshot and backup file names) stay UTC ISO-8601 and are not display text.
- Function definitions use the `name() {` form (no `function` keyword).
- Opening `{` stays on the same line as the function name or control keyword.
- Always quote variable expansions: `"$var"`, `"${array[@]}"`.
- Prefer `[[` over `[` for conditionals.
- Use `$(...)` for command substitution, never backticks.
- Prefer **long-form flags** (e.g. `--follow=name` not `-f`) when a long form exists.

---

## Linting

- **`shellcheck`** is mandatory for scripts under `scripts/` (and tests when present).
- Zero findings at the `info` level (`shellcheck -S info`) is the bar.
- No `# shellcheck disable=` suppressions unless unavoidable; every suppression needs a comment explaining why.
- Key rules that are always errors:
  - **SC2155** — never combine `local`/`readonly` with a command substitution assignment; declare separately to preserve the exit code.
  - **SC2015** — never use `A && B || C` as a substitute for `if/then/else`.
  - **SC2086** — always double-quote expansions unless word-splitting is intentional.

---

## Shell Script Conventions

- **`readonly`** for every script-level variable assigned once. Declare and assign on separate lines to avoid SC2155:

  ```bash
  var="$(some_command)"
  readonly var
  ```

- **Non-exported variables must be lowercase.** Uppercase is reserved for exported environment variables. Script-level constants, loop variables, and function locals use `snake_case`.
- **Use `local` for all function-scoped variables.** Prefer `local -r` for parameters or literal assignments that will not change. For command substitutions, declare separately:

  ```bash
  my_func() {
    local -r mode="${1:-default}"
    local result
    result="$(some_command)"
  }
  ```

- Prefer `readonly` for **script-level** constants and `local -r` for **function-local** constants (`readonly` inside a function leaks globally).
- **Never declare `local` / `local -r` inside a loop body.** Hoist declarations to the top of the function.
- Do not use `A && B || C` as an if-then-else substitute (SC2015).

---

## Python Conventions

Python is allowed per the Language & Runtime policy above (service-catalog tooling in [#45](https://github.com/the-hcma/home-warden/issues/45)/[#54](https://github.com/the-hcma/home-warden/issues/54)/[#57](https://github.com/the-hcma/home-warden/issues/57), private-CA tooling in [#49](https://github.com/the-hcma/home-warden/issues/49), the Gixy-Next security lint in [#50](https://github.com/the-hcma/home-warden/issues/50)). These conventions are established here as required by that policy's "first Python code" clause.

Follows [the-hcma/domesti-bot](https://github.com/the-hcma/domesti-bot)'s established Python conventions rather than inventing a second, divergent set for the org — this repo's needs are a small subset of domesti-bot's, so adopt the shape, not its full scale (no browser-launching, LAN-banner, or device-manager machinery here).

- **Package layout**: importable code lives under `app/` (plus `config/` for the server entrypoint), matching domesti-bot — not loose scripts under `scripts/`. `scripts/` keeps its existing role (thin, no-extension Bash entry points) but a Python one now just shells out via `uv run` (e.g. `exec uv run catalog-health-check "$@"`) rather than being the implementation itself.
- **`uv`** is the dependency manager — `pyproject.toml` + `uv.lock`, both committed. Target **Python ≥ 3.12** (`.python-version` pins the exact dev version). `uv sync --group dev` installs everything, including test and lint tooling.
- **FastAPI + uvicorn** for any HTTP surface (e.g. the-hcma/home-warden#57's catalog-health endpoint) — `app/api/app.py`'s `create_app()` factory, routes as `APIRouter`s under `app/api/*_routes.py`, one process serving all of them rather than a service per endpoint.
- **Type hints** on function signatures, enforced via **`pyright`** (`basic` mode, `pyrightconfig.json`) in CI — matching domesti-bot.
- **`ruff`** (`[tool.ruff]` in `pyproject.toml`: `line-length = 120`, `target-version = "py312"`, `format.quote-style = "double"`, `lint.select = ["E", "F", "I"]`) is mandatory for both linting and formatting — mirrors domesti-bot's config verbatim. Zero findings is the bar, matching shellcheck's `-S info` bar for Bash. A `# noqa: <code>` suppression needs a comment explaining why, same rule as Bash's `# shellcheck disable=`.
- **`pytest`** (`tests/python/`, `test_*.py`) — not stdlib `unittest`, matching domesti-bot. **`httpx2`** (not `httpx`) + FastAPI's `TestClient` for route tests — Starlette's `testclient` does `import httpx2 as httpx` internally and prefers it (using plain `httpx` there is the deprecated path); `httpx2` is the only HTTP-client package actually in `uv.lock`. Mock/stub any real network or subprocess call (Cloudflare API, `openssl`, `certbot`); tests must not depend on live infrastructure or credentials.
- **Remote timeouts and bounded retries** apply identically to Python as to Bash — see the rule cited in Language & Runtime above. Every `urllib.request`/`socket` call sets an explicit timeout; no unbounded retry loop.
- CI wiring lives under `.github/ci/` (`setup-python`, `ruff`, `pytest`), mirroring both domesti-bot's own `.github/ci/*` scripts and this repo's existing `.github/ci/secret-scan` — see [`.github/workflows/ci.yml`](./.github/workflows/ci.yml).

---

## Nginx Security Lint (Gixy-Next)

[Gixy-Next](https://gixy.io) (PyPI: `Gixy-Next`, the maintained fork of Yandex's unmaintained `gixy`) statically analyzes nginx config for security misconfigurations (SSRF via unescaped `proxy_pass` variables, `server_tokens` version disclosure, ReDoS-prone regexes, `add_header`/`Content-Type` footguns, …) that `nginx -t` does not catch — `nginx -t` only validates syntax. See [#50](https://github.com/the-hcma/home-warden/issues/50).

- **Dependency**: pinned in a dedicated `lint` uv dependency group (not `dev`) — it's an nginx-specific static analyzer, not part of this repo's general Python lint/format/type-check chain. `uv sync --group lint` installs it (in addition to the default `dev` group).
- **Entry point**: `scripts/nginx-security-lint` — shells out to `uv run --group lint gixy`, defaulting to this repo's own `nginx/nginx.conf` (the CI-only syntax fixture). Point `HOME_NGINX_CONF` at the configuration repository's `nginx/conf/nginx.conf` to lint the actually-served config on the service host.
- **Severity handling: fail-closed.** Unlike an advisory-only lint, a Gixy-Next finding at or above `GIXY_LEVEL` (default `LOW`, i.e. every finding) **blocks** — the same way a failed `nginx -t` blocks `scripts/setup-service`/`scripts/nginx-test-and-reload` and CI. This was a deliberate choice made once the ruleset's false-positive rate against this repo's actual conf was known to be zero (the two findings it did raise here — `server_tokens` disclosure, `add_header Content-Type` instead of `default_type` — were real, fixed outright, not suppressed). Revisit to advisory-only if a future finding on the real served config turns out to be a persistent false positive with no clean fix.
- **CI wiring**: `.github/ci/nginx-security-lint`, run as its own `nginx-security-lint` job in `.github/workflows/ci.yml` (parallel to `python-static`/`python-test`, not folded into either — it has its own uv dependency group and a materially different failure mode).
- **`GIXY_SKIPS`**: comma-separated Gixy-Next test names to pass through to `--skips`, for a narrow, *documented* exception only — not a way to silence a finding without a reason. Empty by default (this repo's own `nginx/nginx.conf` fixture runs with zero skips, zero findings). The one place this repo does set it is `.github/ci/catalog-render-validate` (see the Service Catalog Renderer section below), which accepts exactly two findings against the renderer's realistic output: `proxy_buffering_off` (inherent to websocket support — a persistent connection can't be buffered) and `proxy_pass_normalized` (every `proxy_pass` the renderer emits has a fixed, catalog-declared path behind a whole-vhost `location /` — the schema's documented behavior, not an accident).

---

## Service Catalog Renderer

`app/catalog_render.py` (CLI: `render-catalog`, wrapper: `scripts/render-catalog`) renders a `services.json` catalog into nginx config via [crossplane](https://github.com/nginxinc/crossplane), so the catalog — not hand-edited nginx — is the source of truth for served vhosts. See [#54](https://github.com/the-hcma/home-warden/issues/54).

- **Scope**: emits only `http {}` (maps + one `server` per proxy/static service) and, when the catalog has any, `stream {}` — not a full standalone `nginx.conf`. `worker_processes`/`events`/`pid`/`error_log` live in the served config's own skeleton (outside this repo), which `include`s the rendered output.
- **Shared template settings** (`RenderContext`: `client_max_body_size`, `server_tokens_off`, `ssl_protocols`) are deliberately *not* part of the catalog schema — a catalog entry describes what to serve, `RenderContext` describes how every vhost is secured/tuned. `server_tokens_off` defaults to `True` (the Gixy-Next `version_disclosure` fix from the Nginx Security Lint section above, applied once at the `http` level here).
- **Dual-stack**: every vhost gets `listen 443 ssl;` and `listen [::]:443 ssl;` (`RenderContext.listen_ipv6`, default `True`). `scripts/setup-service` hands nginx an IPv6 socket only for the `listen [::]:80|443` directives the served conf actually declares, via generated `home-warden-nginx.socket`/`home-warden-nginx.service` drop-ins (`scripts/lib/nginx-socket-listens`) — see [#156](https://github.com/the-hcma/home-warden/issues/156) and docs/architecture-socket-activation.md's "Dual-stack IPv6".
- **`default_server`**: the first service in the catalog gets `listen 443 ssl default_server;` (and the same flag on its IPv6 listen) — with multiple https vhosts and no explicit default, nginx silently falls back to definition order anyway; this makes that choice an explicit, documented renderer property instead of an accident of catalog ordering (also resolves Gixy-Next's `default_server_flag`).
- **Validation**: `.github/ci/catalog-render-validate` renders a dedicated CI-only fixture catalog (not `services.json.example`, whose paths are intentionally fake per `.cursor/rules/no-private-infra.mdc`) with real generated self-signed certs/CA/CRL, wraps it in a minimal skeleton, and runs both `nginx -t` and `scripts/nginx-security-lint` (with the two `GIXY_SKIPS` above) against the assembled config. Wired as its own `catalog-render-validate` CI job.

---

## Local DNS (PowerDNS)

home-warden runs the local authoritative PowerDNS tooling (`pdns-server` + `pdns-recursor`, per PLAN.md's "Vision beyond v1") that the configuration repository previously hand-rolled — this repo owns the converter/runtime tooling, not the served zone data (which stays in the configuration repository under `dns/`, the same split this repo already uses for nginx's own served config). See [#108](https://github.com/the-hcma/home-warden/issues/108) and the design work in an earlier design issue in the configuration repository (private repo) it relocates.

- **Converter**: `app/dns_tinydns_convert.py` (CLI: `dns-tinydns-convert`, wrapper: `scripts/dns-tinydns-convert`) is a migration tool — rerun on every `data` edit while tinydns `data` is still the source of truth, import-only once `zones.yml` is (the generated header stays neutral about which; see docs/dns-tinydns-migration.md's two phases, [#169](https://github.com/the-hcma/home-warden/issues/169), and the multi-server rollout in [#175](https://github.com/the-hcma/home-warden/issues/175)) — parses tinydns-format zone data (exactly the record types SOA `Z`, NS `&` with optional glue A, A+PTR `=`, A-only `+`, TXT `'`, CNAME `C`, and SRV via the generic `:` record type `33`; fails loudly on anything else) and renders PowerDNS's GeoIP-backend `zones.yml` + a matching `pdns.conf`. TXT record `content` always includes literal surrounding quotes — confirmed by actually running a converted record through a real `pdns_server` (see Validation below), not assumed from docs.
- **Design ported from an earlier design issue in the configuration repository**: `launch=geoip` backend, no MaxMind/geo expansions (plain `records:` only), and the authoritative server listens on **loopback:853 only** — the (separately maintained) recursor is what answers the real `:53`, forwarding queries for these zones to loopback:853. DNSSEC and geo-routing are explicitly out of scope, as in that design issue.
- **Validation — two tiers**, per this repo's "validate by actually running it" standard (mirrors Service Catalog Renderer's `nginx -t`, not just schema checks):
  - `app/dns_zone_validate.py`'s `validate_via_sqlite_backend` is backend-independent: it loads parsed records into an ephemeral `pdns_server` (gsqlite3 backend, via `pdnsutil zone load`) and dig-verifies every record. Runs anywhere `pdns_server`/`pdnsutil`/ `sqlite3`/`dig` are installed, including local dev on macOS via `brew install pdns` — proves the *record data* is DNS-correct, not the exact GeoIP-YAML shape (Homebrew's `pdns` bottle doesn't ship the `geoip` module).
  - `.github/ci/dns-catalog-validate` is the real acceptance test for the GeoIP YAML shape itself: installs the actual `pdns-server` + `pdns-backend-geoip` Ubuntu packages, converts a CI-only tinydns fixture, runs the genuinely-generated `zones.yml`/`pdns.conf` through a real `pdns_server`, and `dig`-verifies every record type. Wired as its own `dns-catalog-validate` CI job.
- **Dedicated account**: already handled by the distro. Debian/Ubuntu's `pdns-server` package creates its own `pdns` system account (via `adduser` in its postinst) and runs `pdns.service` as that account by default — home-warden does not author a privilege-separation unit for pdns the way it did for nginx (whose socket-activation trick solves a problem the distro packaging already solves here).
- **Reload-on-edit**: `scripts/pdns-test-and-reload` (triggered by `etc/systemd/home-warden-pdns-reload.path`) runs an offline `dns-zones-yaml-check` gate before `pdns_control reload`: a syntax/shape check (`app.dns_tinydns_convert.validate_zones_yaml_syntax` — catches a typo), then the record lint `app.dns_zones_lint` ([#169](https://github.com/the-hcma/home-warden/issues/169)). The lint reports each finding with what to change: duplicate records, an A without a PTR (or a PTR without its A) when both zones are served here, owners outside their zone, a missing or short SOA, and, with `--previous`, a zone changed without an SOA serial bump. Only a CNAME sharing its name with other records (RFC 1034 section 3.6.2) blocks the reload; the rest are warnings. `dns-tinydns-convert` runs the same lint on what it imports, and is best effort: it skips (rather than failing on) lines and records it can't place, and a CNAME sharing its name with other records (keeping those records), so what it writes passes the gate, listing everything it skipped or found in one warning block at the end — not `systemctl reload pdns.service`, which the distro-packaged unit doesn't implement at all. Reload is followed by `pdns_control rediscover` (reload alone leaves pdns's zone cache stale, so a new zone apex stays `REFUSED` for up to `zone-cache-refresh-interval`, default 300s — [#145](https://github.com/the-hcma/home-warden/issues/145)) and `pdns_control purge`. When `pdns-recursor` is installed, it then runs `rec_control reload-zones`, wipes the recursor cache per zone, and probes each zone apex's SOA through the recursor — which must match the authoritative server's, or a public split-horizon zone resolved upstream would pass — exiting 3 with the exact `forward_zones` entry (or negative trust anchor) to add for any zone that doesn't answer — the recursor config itself stays hand-maintained ([#127](https://github.com/the-hcma/home-warden/issues/127)). This ordering (syntax gate before reload, never the reverse, with an unknown `PDNS_SERVICE` unit failing loudly rather than silently skipping) is pinned by the `pdns-reload-gate-test` CI job against stub `systemctl`/`pdns_control` binaries. `scripts/setup-service` installs and enables these reload units automatically, opt-in via `PDNS_ZONES_YAML` (skipped, not an error, when unset and the default `~/home/dns/zones.yml` doesn't exist either) — see docs/dns-tinydns-migration.md.
- **Host resolver**: `app.catalog_checks.check_local_dns` also resolves `upstream.host` via `getent ahosts` once the authoritative server has it, failing when this host's own resolver can't — nginx's `proxy_pass` goes through that resolver, not PowerDNS ([#139](https://github.com/the-hcma/home-warden/issues/139)). The fix is routing the local zones to the recursor: `PDNS_HOST_RESOLVER=1 ./scripts/setup-service` writes a `systemd-resolved` drop-in (`/etc/systemd/resolved.conf.d/home-warden-local-zones.conf`) with one `~` routing domain per `zones.yml` zone, `PDNS_HOST_RESOLVER=0` removes it, and unset leaves an existing one untouched — host-wide DNS routing is not something a forgotten variable should silently undo.
- Full usage, packages, install/reload steps, the record-mapping reference table, and the validation workflow: [docs/dns-tinydns-migration.md](./docs/dns-tinydns-migration.md).

---

## Service Registration Orchestration

`app/catalog_register.py` (CLI: `catalog-register`, wrapper: `scripts/catalog-register --service <name>`) drives one already-catalogued service's local DNS, external DNS, cert, and final nginx-render validation in the order a new service actually needs, wiring together [#108](https://github.com/the-hcma/home-warden/issues/108)'s local DNS, [#109](https://github.com/the-hcma/home-warden/issues/109)'s Cloudflare sync, `scripts/cert-renewer`, and `app.catalog_crud`'s existing validate/preview pipeline. See [#110](https://github.com/the-hcma/home-warden/issues/110).

- **Staging order — internal name, then upstream, then external name**:
  1. `local_dns` — **verify only** that `upstream.host` (the private/local name nginx's own `proxy_pass` depends on — distinct from `server_name`, the public name) already resolves via the local PowerDNS zone (#108). A missing record fails with "add it by hand and reload first" — this module never creates one; whatever stands up the backend owns registering its own local name. Skipped for `static`-kind services (no upstream) and for a literal IP `upstream.host` (no DNS needed). Also skipped, not failed, when this host has no local PowerDNS reachable at all (mirrors `#108`'s own opt-in design).
  2. `upstream` — verify the backend itself is actually reachable (`app.catalog_checks.check_upstream`, reused as-is) before touching anything public.
  3. `external_dns` — create/update the public Cloudflare record for `server_name` (`app.catalog_checks.sync_dns_record`, reused as-is).
  4. `cert` — ensure `server_name` is listed in `conf/certbot-domains` (appended if missing), then invokes `scripts/cert-renewer` **unchanged** — that script already handles DNS-01 propagation wait (`DNS_CLOUDFLARE_PROPAGATION_SECONDS`) internally, so this step adds no propagation-wait logic of its own.
  5. `nginx` — final `nginx -t` + Gixy-Next validation against the full catalog via `app.catalog_crud.render_preview` — the **same** validate/preview pipeline the web UI's own catalog edits already use (`#69`), not a separate implementation. This module stops at `services.json`/preview validation; it does not deploy the rendered config to the live served nginx.conf or trigger a reload — that gap exists for every catalog edit today, not something specific to this flow, and stays out of scope here.
- **Fail-fast, not auto-healing**: each step is a precondition check for the next. A failure stops the pipeline immediately and reports what to fix by hand — this is provisioning, matching this repo's established "fail loud and stop" posture (`scripts/cert-renewer`, `scripts/pdns-test-and-reload`), not a retry-until-it-works loop.
- **Confirm-first**: `apply=False` (the CLI default, no `--apply` flag) is a full dry-run preview of every step — nothing changes. Re-run with `--apply` once the plan looks right. Mirrors `app.catalog_checks.sync_dns_record`'s own `dry_run` parameter rather than an interactive y/n prompt, consistent with every other Python CLI in this repo.
- `app.catalog_checks.check_local_dns` (the `local_dns` step's check) is also wired into `run_all`/`catalog-health-check`/`GET /health/catalog` as a read-only dimension alongside `cert`/`dns`/`upstream` (and `client_cert`, #160) — the same function this module uses as a precondition also gives #57's ongoing health checks local-DNS coverage for internal-only services, per #108's own "depended on by #57" note.

---

## Host Cutover Tooling

Moving the front door to a replacement host follows [docs/host-migration.md](./docs/host-migration.md) ([#191](https://github.com/the-hcma/home-warden/issues/191)).

- `scripts/cutover-preflight` (`app/cutover_preflight.py`, [#187](https://github.com/the-hcma/home-warden/issues/187)), `scripts/cutover-verify` (`app/cutover_verify.py`, [#188](https://github.com/the-hcma/home-warden/issues/188)) and `scripts/dns-parity` (`app/dns_parity.py`, [#189](https://github.com/the-hcma/home-warden/issues/189)) are **read-only** and need no host guard: they only read config and ask servers questions (`cutover-preflight` also runs `nginx -T` under `sudo`). Keep them that way; a change that writes belongs in a different tool. `cutover-preflight --certbot-dry-run` additionally runs the host-guarded `cert-renewer --dry-run` (opt-in: it needs a pinned host and talks to Let's Encrypt staging); that dry run changes nothing, including a copied-in lineage with no renewal config ([#199](https://github.com/the-hcma/home-warden/issues/199)).
- `catalog-dns-sync` snapshots the records it is about to change to `$SCRATCH_DIR/dns-sync-snapshots/` and refuses to write if it can't ([#190](https://github.com/the-hcma/home-warden/issues/190)). `--restore` puts them back; a record the sync created is reported, not deleted.
- `scripts/cutover-assess` is **temporary** (removed after the cutover, tracked in #191).

---

## Web UI

home-warden's first-party admin web UI ([#55](https://github.com/the-hcma/home-warden/issues/55), scaffolded in [#67](https://github.com/the-hcma/home-warden/issues/67)) follows [the-hcma/domesti-bot](https://github.com/the-hcma/domesti-bot)'s `web/` conventions as its structural/governance model — this repo's needs are a small subset of domesti-bot's, so adopt the shape, not its full scale.

- **Layout**: TypeScript sources live under `web/src/`, bundled by a single `web/build.mjs` esbuild call — no Vite/Webpack/Rollup, and **no frontend framework** (React/Vue/Svelte/etc.). The first concrete proposal to add one must call this out explicitly and update this section as part of the same PR, matching domesti-bot's own rule. Output goes to `app/api/static/dist/main.js` (stable filename; no content-hashing yet), next to `commit-sha`, the short commit the build baked into the About panel. `scripts/lib/web-ui-config`'s `hw_web_ui_bundle_stale` treats the bundle as stale when that file differs from the checkout's `HEAD` (a checkout with no readable `HEAD` skips the comparison), so a deploy that changes only the backend still rebuilds and the About panel shows the commit that is live ([#307](https://github.com/the-hcma/home-warden/issues/307)) — served by the existing FastAPI app (`app/api/app.py`) via a `StaticFiles` mount at `/static/`, with `GET /` reading `app/api/static/index.html` from disk on every request (so local edits show up without a restart). `app/api/static/dist/` is gitignored (build output only); `app/api/static/` itself (HTML, future icons) is tracked.
- **Toolchain**: `pnpm` (pinned via `web/package.json`'s `packageManager` field, currently `pnpm@10.33.4`) + `esbuild` (bundling) + `typescript` (`tsc --noEmit` only — esbuild does the actual emit). `engines.node` requires `>=20`; Node is a **build-time-only** dependency, never a runtime one — the FastAPI/uvicorn server has zero Node dependency. `web/tsconfig.json` is strict: `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`, `isolatedModules`, `noImplicitOverride`, `noFallthroughCasesInSwitch`, `forceConsistentCasingInFileNames`.
- **Day to day** (from `web/`): `pnpm install`, `pnpm run typecheck`, `pnpm run build` (one-shot) / `pnpm run watch` (rebuild on change, dev only), `pnpm run check` (typecheck + build, mirrors CI).
- **CI**: `.github/ci/web-build` runs `pnpm install --frozen-lockfile` + `pnpm run typecheck` + `pnpm run build`, then asserts `app/api/static/dist/main.js` exists (catches a silent esbuild misconfiguration in CI instead of a mysterious 404 in production). Wired as its own `web-build` job in `.github/workflows/ci.yml`, using `actions/setup-node` + the shared `the-hcma/repository-helpers/actions/setup-pnpm-corepack` action (same as domesti-bot's own `web-build` job).
- **Dependabot**: a dedicated `npm` / `/web` entry in `.github/dependabot.yml`, grouped by package (`typescript`, `esbuild`) to reduce PR noise — separate from the existing `github-actions` entry.
- **Auth and transport**: PAM-backed login lands in #68 via the `python-pam` dependency (plus a direct `six` pin because that package's published metadata omits it), a short-lived signed session cookie (`HttpOnly`, `Secure`, `SameSite=Strict`) stored by FastAPI/Starlette, and a persistent signing secret in `$XDG_CONFIG_HOME/home-warden/session-secret` (default `~/.config/home-warden/session-secret`). The backend stays loopback-only; nginx remains the only supported TLS/public entrypoint.
- **Operator config**: the web UI is opt-in through `$XDG_CONFIG_HOME/home-warden/config.toml` (default `~/.config/home-warden/config.toml`), read with stdlib `tomllib`. Today this file carries only `fqdn = "warden.example.com"`; missing, empty, or malformed TOML disables the self-catalog web-ui vhost instead of crashing startup. Existing env-var settings in `app/catalog_health_settings.py` are intentionally still env-driven until a later migration issue lands.
- **DNS records view** (`GET /dns/records`, `app/api/dns_view_routes.py`; "DNS records" nav tab, `mountDnsView` in `web/src/main.ts`) — read-only, per #111. Shows, for every catalog service: the local PowerDNS record (#108, read via `app.dns_zones_view.load_zones_yaml` against `PDNS_ZONES_YAML`) for its `upstream.host`, and the external Cloudflare record (#109, via `app.catalog_checks.list_cloudflare_records`) for its `server_name`. Each side reports one of four statuses — `not_applicable` (no host/server_name to check, e.g. a `static`-kind service has no `upstream.host`), `not_configured` (this host has no local `zones.yml` or no Cloudflare credentials at all — #108/#109's own opt-in designs), `missing` (configured, but no matching record found — the same gap #57's health check already flags, shown here as data instead of a pass/fail), or `ok` (records found). Write access (create/update/delete from the UI) is explicitly deferred — this issue is read-only first, matching #69/#70's own incremental landing pattern.
- **Certificates view** (`GET /health/certificates`, `app/api/catalog_health_routes.py` over `app/cert_inventory.py`; the Certificates panel of the health dashboard, [#291](https://github.com/the-hcma/home-warden/issues/291)) — read-only. Lists every certificate home-warden manages: the union of `certbot-domains`, the served catalog's `server_name`s (the web UI vhost included) and the lineages in the live directory, one row per name with which of the three know it, expiry, days left, and findings for what is out of step (in `certbot-domains` but never issued, on disk but not renewed here, served but not in `certbot-domains`). A name is `fail` when it has no certificate, one that does not cover it, or one inside `ALERT_DAYS`; a finding alone is not a failure. A wildcard SAN covers one label. A name is answered only by its own `live/<name>/` lineage, as nginx loads it, never by another lineage whose SANs happen to cover it. A lineage only on disk is not required to be named after a domain it covers. An unreadable live directory is an error (HTTP 500), not an empty inventory, and a negative `ALERT_DAYS` is rejected. Without a `certbot-domains` file the membership findings are left out rather than flagging every row. The web unit loads the same optional `~/.config/home-warden-certbot.env` as `home-warden-certbot.service`, so a moved `CERTBOT_DOMAINS_FILE` or `CERTBOT_CONFIG_DIR` reaches the inventory too. The live directory is `CERTS_LIVE_DIR`, else `$CERTBOT_CONFIG_DIR/live`, else `$CONF_DIR/certs/live`, and the panel stays on screen when the catalog check itself fails.
- **SMTP settings** (`/settings/smtp`, `app/api/smtp_routes.py`; Settings tab): the page states what is in effect — the saved relay, and whether it is enough to send (`send_ready`) — or, with nothing saved, that alerts are not emailed. With nothing saved it also offers `smtp.<domain>` ([#292](https://github.com/the-hcma/home-warden/issues/292)): `GET /settings/smtp/suggestion` (`app/smtp_suggestion.py`) takes the domain from `fqdn` (`warden.example.com` gives `example.com`, a longer name also tries each parent down to the registrable domain, at most three: the nearest ones, then the last parent), resolves the name once through `getent ahosts` and connects to those addresses directly (so no second, unbounded lookup), and tries ports 25, 587, 465 for a `220` greeting, each lookup and connect-and-greet bounded to 3 seconds and the whole search to 10 (it reports when it stopped early), with no retry. A parent that is a Public Suffix List entry (`co.uk`, `me.uk`, `com.au`, … — from tldextract's bundled snapshot only, never fetched at runtime) is never offered ([#298](https://github.com/the-hcma/home-warden/issues/298)). The form is not overwritten if the operator starts typing while the probe runs. It only connects and reads the greeting: it never authenticates, never sends mail and never saves, so the form is filled in as a suggestion and the successful-test-before-Save rule is unchanged. `catalog-heal` alerting keeps using only saved settings. A `config.toml` that exists but cannot be read makes `GET /settings/smtp` an error (500) and withholds the suggestion, because saved settings may still be in effect behind it; `catalog-heal` and the other consumers keep the lenient read that treats it as nothing saved.
- **Client CA status** (`GET /pki/status`, `app/api/pki_view_routes.py` over `app/client_pki_view.py`; "Client certificates" nav tab, `mountPkiView` in `web/src/main.ts`) — read-only, per [#161](https://github.com/the-hcma/home-warden/issues/161). Reports the client CA (expiry), its CRL (last refresh = `thisUpdate`, `nextUpdate`), every certificate the store has issued (CN, state, health, expiry), and the catalog vhosts that set `client_cert`. It reads the store (`HOME_WARDEN_PKI_STORE`, default `conf/pki`, the same as `scripts/client-pki`) only through `tiny-pki list … --json` and `check --json`, none of which reads the CA key, and drops every file path from the response. `status` is `not_configured` before `client-pki init`, `error` when tiny-pki can't read the store, else the worst check status of the CA, the CRL and the certificates still active (tiny-pki's own overall status with `--include-revoked` would read `revoked` forever after the first revocation). Issuing and revoking stay with `scripts/client-pki` on the host. They're deferred as web actions until a privileged helper under its own account owns the CA key (the API runs as the operator, who owns the store today), PAM re-auth per action, an audit log, and a shell path for first enrollment (docs/client-pki.md "Web UI"). The catalog editor sets `client_cert` (mode, `ca_bundle`, `crl`, `allow_cn`, `verify_depth`) through the normal validate/preview pipeline.

---

## Catalog Auto-Healing

`app/catalog_heal.py` (CLI: `catalog-heal`, wrapper: `scripts/catalog-heal [--apply-cert] [--apply-dns]`) detects and repairs drift across the catalog's cert/DNS/upstream health, reusing `app.catalog_checks.run_all`'s existing dimensions as the trigger. See [#57](https://github.com/the-hcma/home-warden/issues/57).

- **What gets checked**: every vhost nginx serves — the catalog's `services` plus, when `fqdn` is set in `config.toml`, the home-warden web UI's own `home-warden` entry (`app.catalog_checks.load_served_catalog`, shared by `catalog-health-check`, `GET /health/catalog` and `catalog-heal`, [#289](https://github.com/the-hcma/home-warden/issues/289)) — and each `streams[]` entry as `stream:<name>`, which gets only the `local_dns` and `upstream` dimensions (a plain TCP connect, since a stream is passthrough with no `server_name` or TLS of its own).
- **What actually gets healed, and what only gets alerted**:
  - `cert` — repaired via `app.catalog_register.ensure_cert` (shared unchanged with #110's registration flow: add `server_name` to `conf/certbot-domains`, then invoke `scripts/cert-renewer`).
  - `dns` (external, Cloudflare) — repaired via `app.catalog_checks.sync_dns_record` (#109's write path, reused as-is).
  - `local_dns`, `upstream`, and `client_cert` are **alert-only, never healed**: #108 never grew a live "add a record to zones.yml" primitive (only converter + verify + reload-on-edit), an internal upstream's health is a sibling service's own lifecycle home-warden doesn't control, and the client CRL has its own refresh timer (#160), so a `client_cert` failure needs a human (matching this issue's own non-goal and the Service Registration Orchestration section's "never created here" stance for local DNS above).
- **Confirm-first, per dimension**: `--apply-cert`/`--apply-dns` gate cert and DNS independently — neither one flag applying the other. With neither flag, every dimension previews without writing anything, touching flap-protection state, or sending mail (a dry run is a manual look, not the scheduled pass). Cert renewal is safe unattended (same posture as the existing `cert-renewer` daily timer — a bad attempt just fails, it can't point anything anywhere), so the systemd timer always passes `--apply-cert`. External-DNS repair can silently point a live domain at the wrong place if the drift-detection logic itself has a bug, so the timer never passes `--apply-dns` — only an operator running `catalog-heal --apply-cert --apply-dns` by hand — after reading the alert that `--apply-cert` alone already sent — performs a real DNS write. In any real run (either flag set), a dimension whose own apply flag isn't set reports `alert-only`, not a silent no-op.
- **Flap protection**: `app.catalog_health_settings.heal_state_path()` (default `$SCRATCH_DIR/catalog-heal.state.json`) tracks, per service+dimension, a rolling attempt count and last-attempt time — mirroring `scripts/healthcheck`'s own state-file concept, JSON here since this side is already Python. A real heal attempt is blocked by either a cooldown (`CATALOG_HEAL_COOLDOWN_SEC`, default 1h, since the last attempt) or a hard cap (`CATALOG_HEAL_MAX_ATTEMPTS`, default 3 per `CATALOG_HEAL_WINDOW_SEC`, default 24h) — the budget backstop against burning Let's Encrypt's issuance rate limit or hammering the Cloudflare API on a persistently broken check, per `.cursor/rules/remote-timeouts-retries.mdc`.
- **Alerting**: on any dimension needing attention (a failed heal attempt, a cooldown/attempt-cap block, or an alert-only `local_dns`/`upstream` failure), sends via the existing `app.smtp_service.send_email` + operator-saved `[smtp]` config (#84) to `CATALOG_HEAL_ALERT_TO` (no default — a wrong guess would silently alert nobody or the wrong person). Alerts once per fail→ok transition, then resend at most every `CATALOG_HEAL_RESEND_SEC` (default 6h) while still failing, plus one recovery notice on ok→fail→ok — the same transition/resend shape as `scripts/healthcheck`'s existing mail semantics. SMTP not configured, or no recipient set, degrades to a loud stderr line — never silent.
- Exit codes mirror `catalog-register`: 0 nothing needs attention, 1 something failed/alert-only/cooling down, 2 usage/config error.
- **Cadence**: `scripts/setup-service` installs and enables `home-warden-catalog-heal.timer`/`.service` (every 15 minutes, always `--apply-cert`, never `--apply-dns`) automatically, opt-in via `SERVICES_JSON_PATH` — skipped, not an error, when unset and the default `~/.config/home-warden/services.json` doesn't exist either, mirroring `PDNS_ZONES_YAML`'s opt-in shape above. `HOME_WARDEN_RELOAD=0` disables `scripts/cert-renewer`'s own reload (same as `home-warden-certbot.service`), but the reload trigger itself is `ExecStopPost` rather than that unit's `ExecStartPost`: unlike cert-renewer (which only runs one command and fails only on a real error), `catalog-heal --apply-cert` routinely exits 1 on an unrelated alert-only/cooldown dimension even when it also healed a cert — `ExecStartPost` only fires after a oneshot's `ExecStart` exits 0, so it would skip the reload in exactly that case; `ExecStopPost` always runs. External-DNS *detection/alerting* needs only Cloudflare credentials (`conf/cloudflare.ini`) — same as #57's own `dns` dimension — and runs on every timer pass regardless of `DNS_SYNC_TARGET`. `DNS_SYNC_TARGET`, set in `~/.config/home-warden-catalog-heal.env` (see `etc/home-warden-catalog-heal.env.example`), is needed only to *repair* a flagged record, and only once a human runs `catalog-heal --apply-cert --apply-dns` by hand — the timer itself never passes `--apply-dns`.

---

## Infrastructure Services

`app/infra_catalog.py` reads the house's infrastructure services from the served-config repository (`HOME_REPO_DIR`, default `~/home`) and `app/infra_probes.py` probes each address once ([#276](https://github.com/the-hcma/home-warden/issues/276), phase 1: know and watch). The served-config repository stays the single source of truth: home-warden reads it and never writes it, and there is no second list.

- **Where each role comes from**: `dns-auth` is the names in the `ns` records of `dns/zones.yml` that the zones also give an `a` record (a delegation to a name outside them is not a server the house runs); `dns-recursor` is DHCP's `domain-name-servers`; `ntp` is DHCP's `ntp-servers` together with the `a` records of `ntp.<domain-name>`; `smtp-relay` is the `a` records of `smtp.<domain-name>`; `dhcp4` and `dhcp6` are listed when `dhcp/dhcpd.conf` and `dhcp/dhcpd6.conf` exist. `<domain-name>` is each `option domain-name` DHCP declares (they can differ per subnet), and every statement of a repeated option is read wherever it sits, since DHCP statements end at `;` and not at a line end. A file that is missing or does not parse, a zones file of the wrong shape, a DHCP option statement without its `;` and a DHCP option that lists a name instead of an IPv4 address are each a problem (role `catalog`, a failing result of its own); only what depends on the bad part is left out.
- **Probes** (read-only, explicit timeout, one attempt each): DNS sends one `dig` query (`+tries=1`, recursion left on as a client's query has it) on port 53 of the address for the A record of a name the zones declare for a nameserver, and any A answer passes. The two DNS roles differ in where the address is declared, not in the listener: an authoritative server that listens on loopback only is not reachable from here, so what answers on port 53 is whatever the host runs there, usually the recursor in front of it. NTP sends one SNTP request on a UDP socket connected to the address, so a reply from any other address is never seen, and fails an unsynchronised server or an offset past one second (computed from the server's receive and transmit times, as RFC 4330 does). Only an IPv4 address counts as an A answer. SMTP reads the port 25 greeting and never authenticates or sends mail. An address that does not answer is a `fail`, not a `skip`: it is declared, so silence is the signal. A DNS address is a `skip` when the zones declare no nameserver name to ask it for (unreadable zones are reported as their own problem, not charged to the resolvers). DHCP is a `skip` that says why, because where the daemon runs is not declared and a lease probe needs a client on the segment.
- **Entry points**: `scripts/infra-health-check` (`app/infra_health_cli.py`; exit 1 on any failure) reports only. `--alert` is the scheduled pass: it mails `INFRA_HEALTH_ALERT_TO` once when an address starts failing, again every `INFRA_HEALTH_RESEND_SEC` (default 6 hours) while it keeps failing, and once on recovery, with the state in `INFRA_HEALTH_STATE_FILE` (which moves only once a notice was delivered or, with no relay or recipient configured, written to stderr: a failed send is tried again on the next run, a logged-only notice is not) (default `$SCRATCH_DIR/infra-health.state.json`); a catalog problem that goes away is mailed as resolved, and while a catalog problem exists the state of the services it may be hiding is kept. SMTP not configured or no recipient is a loud stderr line, never silent. `GET /health/infrastructure` returns the same checks and problems, read-only.
- **Scheduled pass**: `scripts/setup-service` installs and enables `home-warden-infra-health.timer`/`.service` (every 5 minutes, `infra-health-check --alert`) automatically, opt-in like the pdns and catalog-heal wiring: skipped, not an error, unless `HOME_REPO_DIR` (default `~/home`) holds `dns/zones.yml` or `dhcp/dhcpd.conf`. The unit does not set `SuccessExitStatus`: a failed probe (exit 1) makes the unit fail after that pass has mailed or logged it, like `catalog-heal`, so `systemctl --failed` shows a check that found a problem and no other exit can pass for a clean run. `TimeoutStartSec` is 30 minutes because the probes run in sequence (a pass can take addresses x `CATALOG_HEALTH_TIMEOUT_SEC`) and alerts come only after the last one; a drop-in raises it for a larger catalog. Mail needs `INFRA_HEALTH_ALERT_TO` in `~/.config/home-warden-infra-health.env` (see `etc/home-warden-infra-health.env.example`) plus the operator-saved SMTP settings; without them the pass logs to `infra-health.log` under `SCRATCH_DIR`.
- **Web view**: the admin UI's menu has an "Infrastructure" entry (`mountInfrastructureView` in `web/src/main.ts`) that reads `GET /health/infrastructure` and shows one row per role and address (an address that serves several roles has a row for each, and a DHCP service, which has no address to probe, has one row of its own), plus the catalog problems, and above them the result of each agreement check (`GET /health/infrastructure/agreement`, which only reads files, so it shows at once and a failure of either request does not hide the other). A row is SKIP when it is listed but not probed: DHCP services, and a DNS address when the zones declare no nameserver name to ask it for. It probes when the page loads and on "Check now" (the endpoint probes the services concurrently, so a full outage costs about the longest service's addresses x `CATALOG_HEALTH_TIMEOUT_SEC` and stays under nginx's default 60 s `proxy_read_timeout`; the page gives up at 55 s), and does not poll: each load asks the live hosts, and the scheduled pass already does that every five minutes.
- **Agreement checks (phase 2, first part)**: `app/infra_agreement.py` checks that the facts of `dns/zones.yml` and `dhcp/dhcpd.conf` agree with each other, naming no host: the NTP servers DHCP hands out are the `a` records of `ntp.<domain>` (and neither exists without the other), every DHCP resolver is a nameserver the zones declare, every nameserver, resolver, NTP and SMTP address is a DHCP `fixed-address` reservation, and `ntp.<domain>` and `smtp.<domain>` have no CNAME and no AAAA record (either would reach a host that may refuse the port; a TXT for SPF or an MX is left alone). DHCP options are scoped, so the NTP check pairs each `domain-name` with the `ntp-servers` in effect in the same subnet, wherever in the block they are written (the real file declares `ntp-servers` globally and `domain-name` in the subnet), and fails a subnet that gets a `domain-name` but no `ntp-servers`, even when another subnet of the domain has them (the clients live in the `subnet` blocks; the file itself stands in when it has none). A block that sets `domain-name` or `ntp-servers` and is not a subnet, a shared-network or an enclosure of a subnet (a `host`, `pool`, `class`, `group` of hosts or `if`) is reported as a failure and not guessed at (what it hands out depends on dhcpd's lookup order, which the check does not model). Every check works from the values in effect in the subnets, so a global value every subnet overrides adds no requirement, and a reserved service address that also lies inside a dynamic `range` fails (dhcpd does not keep a reserved address out of a range). Unbalanced blocks and a `fixed-address` with no `;` are `catalog-readable` failures. Resolvers with no declared nameserver fail. Each check is `ok`, `fail` or `skip` (the files declare nothing for it to compare, or a file it needs could not be read); a missing or unreadable file, or an `a` record that is not an IPv4 address, is a `catalog-readable` failure, so a checkout without a file never passes, and the checks that need that file skip. Read-only and offline, so it runs in the `home` repository's own CI: `scripts/infra-agreement-check [--home-dir PATH]` (exit 0 no check failed, 1 a check failed, 2 any other error; a relative `--home-dir` keeps meaning the caller's directory) and `GET /health/infrastructure/agreement`. It replaces the `home` tests that pin the same facts to named hosts (`dhcp/tests/test_ntp_servers.py`, `dns/tests/test_ntp_name.py`, `dns/tests/test_smtp_name.py` and the address part of `dns/tests/test_nameservers.py`) once `home` runs it; `app/infra_hosts.py` adds four checks over the per-host files, found by directory convention so none names a host: `chrony-serves-the-house-lan-only` (every `hosts/*/chrony/*.conf` allows every network DHCP's `subnet` and `subnet6` blocks declare and no other, and defines no `server`, `pool`, `peer`, `refclock`, `sourcedir`, `local`, `orphan`, `include`, `confdir`, `deny` or `cmddeny`; `cmdallow` is held to the same networks as `allow`), `relays-agree` (the `postfix/<host>/etc/postfix/main.cf` of every host that has a `hosts/<host>/` directory agree on the relay and delivery settings and `mynetworks`, which holds only private, loopback or link-local networks, or a network (or part of one) that DHCP serves (a relay for a globally routed DHCP network has to trust it), and a relay that may use IPv6 (`inet_protocols` `all`, the default, or `ipv6`) has entries in it that together cover every `subnet6` DHCP serves (any non-loopback, non-link-local IPv6 network, when DHCP declares none); a retired host's `postfix/` directory is left alone), `vpn-pushes-dhcp-settings` (every OpenVPN server configuration pushes the resolvers and search list DHCP hands out, in order, and its VPN network is in the recursor's `allow_from`) and `search-domains-match-dhcp` (every `search:` list in `hosts/*/network/*.y*ml` equals DHCP's `option domain-search`; a client with no such option falls back to `domain-name`, which is not read). Each skips when no file of its kind exists. A host whose search list is still prose in a README is not seen by that check until it becomes a file; checking that DHCP routes the VPN subnets to the VPN host (option 121) is not done yet. `include` statements, a statement with no `;` and a malformed `range` are `catalog-readable` failures too, since the checks cannot see past them.
- **Not yet**: the rest of phase 2 (above) and actions (phase 3).

---

## Private Client CA

home-warden's private CA issues mTLS client certificates only, never server certificates, which stay with Let's Encrypt. The certificate is the **first gate**: a gated vhost (`client_cert.mode: required`, the admin web UI first) rejects any device without one in nginx, before the request reaches the service, whose own login is the second gate. Purpose, threat model, scale, lifecycle, and non-goals: [docs/client-pki.md](./docs/client-pki.md). Epic: [#49](https://github.com/the-hcma/home-warden/issues/49).

Client certificates for mTLS (the catalog's `client_cert` fields) come from a CA built on [the-hcma/tiny-pki](https://github.com/the-hcma/tiny-pki), pinned to its PyPI release in `pyproject.toml` (`tiny-pki[cli]==1.0.0`); bump the pin deliberately and rerun the validation below.

- **Wrapper**: `scripts/client-pki` runs the `tiny-pki` CLI against home-warden's store (`HOME_WARDEN_PKI_STORE`, default `conf/pki`, gitignored like `conf/cloudflare.ini`); every verb passes through.
- **What nginx reads**: the store's key-free `public/ca.crt` and `public/crl.pem` (`public/` is `0755`, its files `0644`; `ca/`, which holds the key, stays `0700`). `setup-service` binds `public/` as a directory into the nginx sandbox and watches it for reloads, so a revoke takes effect without a restart. Never point `client_cert` at `ca/`.
- **Where the CA lives**: on the designated host (#158). `scripts/client-pki` refuses a store whose permissions are looser than tiny-pki's layout (`scripts/lib/client-pki-store`), and its `backup`/`restore` verbs write and read a `gpg --symmetric` archive with the passphrase from a `0600` file, under a shared lock on `ca/.lock`. The CA key is encrypted at rest (#184): `scripts/client-pki init` passes `--encrypt-key` unless given `--plaintext-key`, signing verbs need the secret (`--key-secret-file`, `TINY_PKI_KEY_SECRET_FILE`, or a prompt), and reads (`list`/`show`/`check`/`inspect`, so the status and health paths) don't. The CRL timer gets it through `LoadCredential=tiny-pki-key:` from a root-only `/etc/home-warden/client-pki-key-secret` (`CLIENT_PKI_KEY_SECRET_FILE`) that `setup-service` wires when the file exists; `restore` decrypts an encrypted key with the secret (`--key-secret-file`, env, or credential) to check it against the certificate, and refuses without one. CA rotation (a transition bundle and both CAs' CRLs, replaced atomically because nginx caches CA/CRL files across reloads by inode and mtime) is documented in docs/client-pki.md.
- **Devices** (#159): `scripts/client-pki enroll <cn> --password-file PATH [--legacy]` issues and exports a `.p12` (refusing a CN that already has an active cert), and `rotate <cn> --password-file PATH` issues a replacement with `--keep-previous`, exports it, and prints the `revoke 0x<serial>` commands for the old certs (`scripts/lib/client-pki-devices`). Laptops and YubiKeys use `--csr PATH [--fingerprint HEX] [--out PATH]` instead (tiny-pki#154's `sign client`): the device keeps its key, the store records none, and the wrapper signs only once the CSR's public-key SHA-256 matches `--fingerprint` or is confirmed at a terminal. Every verb that changes the store is host-guarded (`scripts/lib/host-guard`); `list`/`show`/`inspect`/`check` run anywhere. The per-platform import runbook is in docs/client-pki.md.
- **Keeping the CRL fresh** (#160): `scripts/setup-service` installs `home-warden-client-pki-crl.timer`/`.service` (daily `scripts/client-pki crl`) once the store has a CA (`HOME_WARDEN_PKI_STORE`, default `conf/pki`); the reload watch on `public/` reloads nginx. `app.catalog_checks.check_client_cert` is a fifth `run_all` dimension, `client_cert`: every CA in `ca_bundle` and every CRL in `crl` must parse, match (each CRL signed by a bundle CA, each bundle CA with a CRL), and outlast `CLIENT_CA_ALERT_DAYS` (60) / `CLIENT_CRL_ALERT_DAYS` (3). Alert-only in `catalog-heal`, like `local_dns` and `upstream`.
- **Validation**: `tests/python/test_client_pki.py` drives the CLI (and the public `tiny_pki.store.CertificateStore` API) against a throwaway store. Store-level tests check the key-free `public/` directory, that concurrent `revoke`/`crl` runs never drop a revocation, the persisted CRL lifetime, strict flags, and CN validation. End-to-end tests run a throwaway unprivileged nginx with `ssl_verify_client on` + `ssl_crl` and check accept → revoke → reload → reject, rotation, and a catalog vhost's `allow_cn`. The end-to-end tests skip without nginx, but the `catalog-render-validate` CI job runs the file with `HOME_WARDEN_REQUIRE_NGINX=1` so a skip there fails.
- **Gaps go upstream**: something `tiny-pki` should provide gets an issue in `the-hcma/tiny-pki` rather than a local workaround; gaps in home-warden itself get an issue here, under #49.

---

## Development

```bash
# Config syntax (when nginx is installed):
nginx -t -c "$PWD/nginx/nginx.conf"

# Host install (prompts for sudo; validates nginx -t before start):
./scripts/setup-service

# Org practices:
~/work/ai/repository-helpers/scripts/github-repo-lint --repo the-hcma/home-warden --suggest
```

---

## Commits, Stacking & Pull Requests

- This project uses **GitHub Stacked PRs (`gh stack`)** (`.github/stacking-tool` = `gh-stack`). Canonical skill: [repository-helpers gh-stack](https://github.com/the-hcma/repository-helpers/blob/main/.cursor/skills/gh-stack/SKILL.md).
- **Worktree-per-stack.** Every new stack is created via `start-development --worktree <name> --no-interactive`.
- Never work directly on `main`. Prefer `~/work/ai/repository-helpers/scripts/dev/submit-stack` (dispatches via the stacking marker), or `gh stack init` / `gh stack add` / `gh stack submit`.
- Keep each branch focused on one logical change.
- **Do not** use Graphite (`gt`) or the `merge-it` label in this repo.
- Merge only after the user explicitly confirms, and only with `${REPOSITORY_HELPERS_DIR:-$HOME/work/ai/repository-helpers}/scripts/dev/merge-stack --pr <n>` from the PR's worktree: it picks the right command for the repository's merge setup (`gh stack merge` for a stacked PR, the merge queue or auto-merge otherwise) and confirms the enqueue. For a PR in a gh stack, pass the top PR's number and run it from that stack's worktree: it refuses a lower layer, and it lands the top PR and every open PR below it, so name those PRs and get confirmation for the whole stack first. Do not call `gh pr merge` or `gh stack merge` by hand, do not add the `merge-it` label, and do not pipe the command through `tail` or `head`: read its exit status and output.
- Follow **Conventional Commits**: `feat:`, `fix:`, `chore:`, `docs:`, `test:`, `refactor:`.
- PR descriptions must include **Summary** and **Test plan** at minimum.

---

## Repository Practices

Run from [repository-helpers](https://github.com/the-hcma/repository-helpers):

```bash
scripts/github-repo-lint --repo the-hcma/home-warden --suggest
```

---

## CI Checks (all must pass)

CI lives in `.github/workflows/ci.yml`:

- Guard (gtmq / CodeRabbit / push-dedup)
- Secret scan (`.github/ci/secret-scan`)
- Validate (required files + optional `nginx -t`)
- Python (`.github/ci/python-static` [ruff + pyright] + `.github/ci/pytest`, via `uv`)
- Nginx security lint (`.github/ci/nginx-security-lint` — Gixy-Next, see above)
- Catalog render validate (`.github/ci/catalog-render-validate` — renders a fixture catalog, runs `nginx -t` + Gixy-Next against it, see above)
- DNS catalog validate (`.github/ci/dns-catalog-validate` — converts a tinydns fixture, runs the real `pdns-backend-geoip` + `dig` against it, see Local DNS above)
- pdns reload gate test (`.github/ci/pdns-reload-gate-test` — runs `scripts/pdns-test-and-reload` against stub `systemctl`/`pdns_control` binaries to pin its fail-closed ordering, see Local DNS above)
- Web (`.github/ci/web-build` — pnpm typecheck + esbuild build, see Web UI above)

Package installs in workflows go through `.github/ci/apt-install`, never a bare `apt-get`: it retries a timeout or a mirror fetch error with doubling, jittered pauses inside a total budget (default 300s, so the jobs that install packages have `timeout-minutes` above it), fails a permanent apt error at once, and prints `NOTE: APT_INSTALL_RETRY`, `ERROR: APT_INSTALL_FAILED` and `ERROR: WAIT_TIMEOUT` lines. A mirror stall had failed the merge queue and PR checks more than once (#201), and `tests/python/test_apt_install.py` pins both the helper and that the workflow uses it.

No PR may be merged with a failing CI check.

---

## Pre-Commit Checklist

- [ ] `bash -n` / `shellcheck -S info` on changed Bash scripts under `scripts/`
- [ ] `uv run ruff check app config tests scripts` / `uv run ruff format --check app config tests scripts`, `uv run pytest`, and `uv run pyright` pass on changed Python
- [ ] `nginx -t` when config changed (local nginx 1.28.x preferred)
- [ ] `./scripts/nginx-security-lint` clean when `nginx/nginx.conf` (or `HOME_NGINX_CONF`) changed
- [ ] `uv run render-catalog` output still round-trips through `crossplane.parse()` clean when `app/catalog_render.py` changed
- [ ] `uv run pytest tests/python/test_dns_zone_validate.py -v` shows the real-`pdns_server` tests actually ran (not skipped) when `app/dns_tinydns_convert.py` or `app/dns_zone_validate.py` changed (install PowerDNS locally — `brew install pdns` on macOS — if they show as skipped)
- [ ] `pnpm run check` (typecheck + build) clean from `web/` when `web/` changed
- [ ] No certs, keys, or secrets in the diff
- [ ] Commit message follows Conventional Commits
- [ ] Unit templates keep `@@REPO_DIR@@` / `@@OWNER@@` placeholders until setup expands them
