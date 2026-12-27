# Remote probes

home-warden probes what a client sees from the designated host: a host answering a ping, a TCP or UDP port, a page and its certificate, a resolver answering a query. The list is declared in the served-config repository, not in home-warden (#383, phase 4), so adding a probe is a reviewed change there and the host reads it on the next pass.

## The file

`hosts/<short host name>/home-warden/probes.yml` under `HOME_REPO_DIR` (for a host named `probe-host`, `hosts/probe-host/home-warden/probes.yml`). A host without the file declares nothing.

```yaml
probes:
  - {id: ping:nas, kind: ping, host: nas.example.com}
  - {id: tcp:gateway-ssh, kind: tcp, host: gateway.example.com, port: 22}
  - {id: udp:vpn, kind: udp, host: vpn.example.com, port: 1194}
  - {id: http:app, kind: http, url: "https://app.example.com", expect_status: 200, cert_days: 14}
  - {id: dns:resolver-1, kind: dns, server: 192.0.2.9, name: google.com, type: A, tcp: false}
```

Every entry has a unique `id` (the alert address: a failure is mailed as `remote <id>`), a `kind` and an optional `timeout` in seconds (above 0, at most 60; the run's default is `CATALOG_HEALTH_TIMEOUT_SEC`). An unknown setting is an error, so a typo is not silently ignored.

| Kind | Settings | Passes when |
| --- | --- | --- |
| `ping` | `host` | one ICMP echo is answered (an unprivileged datagram socket: needs `net.ipv4.ping_group_range` to include the service's group, no subprocess) |
| `tcp` | `host`, `port` | a connection is accepted |
| `udp` | `host`, `port`, `payload_hex` (a quoted string, default `"00"`), `expect_reply` (default false) | the datagram is not refused; with `expect_reply`, something answers. A silent UDP service cannot be told from a filtered port, so without a reply this catches a closed port and a down host with a refusal, not a firewall that drops packets |
| `http` | `url` (http or https, no credentials, no query string or fragment: the URL is shown in alerts), `expect_status` (default 200), `cert_days` (default 14, `null` to skip; read from the connection that answered, at the final address, so an http URL that redirects to https is checked too) | the final status after redirects is the expected one and the verified certificate of the final https address outlasts `cert_days` |
| `http` with `auth` | `auth: {basic_file: /absolute/path}` or `auth: {digest_file: /absolute/path}` besides the settings above | the same, with an HTTP basic or digest login read from that file on the probing host; see "A probe with a login" |
| `dns` | `server`, `name`, `type` (default `A`), `tcp` | the server returns any answer (a CNAME chain counts) for that name and type; `tcp: true` asks over TCP |

## Results and alerts

Each probe is one `remote` row in the infrastructure check, through the same alert state, mail, recovery and web page as the catalog roles. A list that exists and is valid, even an empty one, also has a `probes.yml` row ("read N probes"), so a list that stops parsing is mailed and its fix is mailed as a recovery. While the list cannot be read the state of every `remote` row is held: an unreadable list is never taken for every probe recovering. A malformed entry is a failing row of its own and does not stop the others. A probe that raises is that probe's failure.

The scheduled pass mails the recipient saved on Settings (`[infra_health] alert_to` in `config.toml`) through the saved SMTP settings, on the same five-minute period as the check. Change that recipient on the Settings page; editing the unit environment is not required. A non-empty `INFRA_HEALTH_ALERT_TO` in the process environment, or that one key in `~/.config/home-warden-infra-health.env`, overrides the saved recipient, and a blank value does not. Settings reports the same override. Recovery uses the same recipient and the same SMTP settings. With no recipient, or with SMTP that cannot send, the pass writes the failure to the journal (`journalctl --unit=home-warden-infra-health.service`) and does not claim the notice was sent. The infrastructure page shows the same result the mail describes.

Probes run up to eight at a time. Every connection a probe opens has the probe's timeout (an http probe opens one per redirect hop, two per hop with a `digest_file` login), but a host name is looked up by the system resolver, which has no limit of its own here. The whole pass has a budget (for the scheduled pass at most 10 minutes and at most what is left of 25 minutes after the other probes, and nothing at all (the probes are skipped, keeping their recorded state) once the allowance is gone, since the scheduled unit stops at 30 minutes (a host that raises `TimeoutStartSec` sets `INFRA_HEALTH_RUN_TIMEOUT_SECONDS` to the same number of seconds, and the pass keeps back 5 minutes of it for alerting); 40 seconds for the web page, which gives up at 55): a probe still running when it ends is reported as a failure and its thread is abandoned, and a probe that never started (the budget ran out first, or no thread was free) is a skip that keeps its recorded state; each pass starts from a different probe so the same ones are not always left for last (it is a daemon thread, so it never holds the process open). At most 64 probe threads are alive across passes, so a hung resolver cannot pile threads up over repeated page loads; probes that cannot get a thread are skipped (they keep their recorded alert state), and when none of them could be started the `probes.yml` row fails, so the check does not read as healthy.

## Pairing a ping with a TCP probe

A `ping` probe alone cannot tell a host that is down from one that answers echoes while traffic to a service on it is broken (a tunnel that is up but misrouted, an address another machine now holds). When a `ping` and a `tcp` probe in the same list name the same `host` (compared as written, ignoring case), each failing one adds what the probes of the other kind saw. The row reports the two observations side by side and what they may point to, and does not claim they reached the same machine:

- neither the ping nor the TCP probe got an answer: the host, or the path to it, may be down;
- ping was answered but the TCP connection was refused: the service may be stopped, or another machine may have the address;
- ping was answered but the TCP probe got no response within the timeout: traffic may be broken or filtered (a timeout does not say in which direction);
- ping got no reply while a TCP probe got one (accepted or refused): ICMP may be filtered.

```yaml
  - {id: ping:site, kind: ping, host: site.example.com}
  - {id: tcp:site-ssh, kind: tcp, host: site.example.com, port: 22}
```

Each failing row is read by its own result against the probes of the other kind only (a ping row against the TCP probes, a TCP row against the pings), and the row lists up to three of those probes (then "and N more"), so a host with many probes does not make an alert mail grow with them. Only what a probe saw on the wire counts. A probe that failed on the probing machine (no ICMP socket, a name that does not resolve, an unrelated socket error), a configuration error, a probe stopped by the pass budget, a probe that crashed and a skip are neither explained nor listed nor used to explain another row, so no line is added. Two probes naming the same host are taken to ask about the same machine, which a name with several addresses, or a resolver search suffix, does not guarantee; that is why the text says what each probe saw and what it may mean.

Nothing is declared for this: there is no new setting, and a list without such a pair is read as before. Only the detail text of a row that already fails changes. Statuses, the alert addresses and the passing rows are the same, and a skipped probe is not counted as an observation.

## A probe with a login

A device that answers its status page only behind HTTP basic or digest authentication (a phone adapter, say) is probed with `auth`, `basic_file` for basic and `digest_file` for digest (exactly one of them):

```yaml
  - {id: http:phone, kind: http, url: "http://phone.example.com/status", expect_status: 200, auth: {basic_file: /home/probe/.config/home-warden/phone-login}}
```

The credential lives only on the host that runs the probes, never in the served-config repository, and the list holds only the path.

- The file holds one line, `user:password`, belongs to the account that runs the probe, and is mode `0600`. A missing, empty, malformed, oversized, symlinked or group- or world-readable file fails that probe's row, naming the file and what is wrong with it. The file is read on every probe, so a changed password takes effect on the next pass.
- The path is absolute and in plain form: no `..`, `.`, doubled or trailing slash. `auth` takes exactly one of `basic_file` and `digest_file`: any other key (a literal `password`, say) is refused by `probes-valid`, as is a `user:pass@` URL.
- The credential file is the grant for the device it belongs to: the list in the served-config repository, which is reviewed like the rest of that repository, decides which URL a file is used for, so keep one file per device and name only that device's probe in it. Only the file itself is refused when it is a symlink; the operator keeps every directory above it writable by the probing account alone, since a path that other accounts can rewrite can point the probe at another file.
- With `digest_file` the probe first asks without a credential, reads the 401's digest challenge and answers it once, on a second connection to the same host and port, with a hash, so the password itself never crosses. MD5 and SHA-256 with `qop=auth` (or no `qop`), and their `-sess` forms with `qop=auth`, are answered; a challenge that needs anything else (`auth-int` only, a hashed user name, `-sess` without `qop`, another algorithm) fails the row and says what the device asked for. A device that lists several challenges (strongest first) is answered with the first one this probe supports. A 401 with no digest challenge says so, and a page that answers the expected status without ever asking for the login fails the row, since the login was not checked.
- The login goes only to the probe's own URL. A redirect is followed only to the same host and port (or the usual http to https upgrade of the same host), so it never reaches another host.
- Over `https` it is sent as is. Over plain `http` it is sent only when every address the host resolves to is private, loopback or link-local, and the probe connects to those addresses (each connection resolves the name once and tries each address in turn). `probes-valid` also refuses an `http` URL whose literal IP address is public.
- A row never contains the login: a refused login reads `answered 401; the login was refused`. It is not in a log line, an alert mail or the web view either.

## Checking the file offline

`infra-agreement-check` (which the served-config repository's CI runs) includes a `probes-valid` check: every `hosts/*/home-warden/probes.yml` must parse and every entry must be well formed, with a unique `id`. Nothing is probed.

## Not here

No credential is accepted in a URL or anywhere else in the list: an `http` probe that needs a login uses `auth` (see "A probe with a login"). Checks of a host's own state (units, disks, UPS) are home-wardenette's (`docs/wardenette-reports.md`).


A redirect is followed only within the declared host and port (the default ports of http and https count as one, so an upgrade to https is fine): a response that sends the probe to another host or port fails it, so an endpoint cannot make home-warden fetch another service. Mail for a pass is bounded as well: no notice is started in the last minute of the unit's time, each delivered notice is saved at once, and what was not sent is sent by the next run. The alert state lives in the shared infra-health state file, so rolling the scheduled runner back to a version before remote probes drops the recorded `remote:` history on its next pass (a probe still failing is then announced as new, and one that recovered meanwhile has no recovery notice); redeploy forward rather than leaving the older runner in place.
