# Remote probes

home-warden probes what a client sees from tron: a host answering a ping, a TCP or UDP port, a page and its certificate, a resolver answering a query. The list is declared in the served-config repository, not in home-warden (#383, phase 4), so adding a probe is a reviewed change there and tron reads it on the next pass.

## The file

`hosts/<short host name>/home-warden/probes.yml` under `HOME_REPO_DIR` (for tron, `hosts/tron/home-warden/probes.yml`). A host without the file declares nothing.

```yaml
probes:
  - {id: ping:keylime, kind: ping, host: keylime.house.hcma}
  - {id: tcp:ny-ssh, kind: tcp, host: ny.hcma.info, port: 22}
  - {id: udp:vpn, kind: udp, host: vpn.hcma.info, port: 1194}
  - {id: http:stash, kind: http, url: "https://stash.house.hcma.info", expect_status: 200, cert_days: 14}
  - {id: dns:resolver-1, kind: dns, server: 192.168.86.9, name: google.com, type: A, tcp: false}
```

Every entry has a unique `id` (the alert address: a failure is mailed as `remote <id>`), a `kind` and an optional `timeout` in seconds (above 0, at most 60; the run's default is `CATALOG_HEALTH_TIMEOUT_SEC`). An unknown setting is an error, so a typo is not silently ignored.

| Kind | Settings | Passes when |
| --- | --- | --- |
| `ping` | `host` | one ICMP echo is answered (an unprivileged datagram socket: needs `net.ipv4.ping_group_range` to include the service's group, no subprocess) |
| `tcp` | `host`, `port` | a connection is accepted |
| `udp` | `host`, `port`, `payload_hex` (default `00`), `expect_reply` (default false) | the datagram is not refused; with `expect_reply`, something answers. A silent UDP service cannot be told from a filtered port, so without a reply this catches a closed port and a down host with a refusal, not a firewall that drops packets |
| `http` | `url` (http or https, no credentials), `expect_status` (default 200), `cert_days` (https only, default 14, `null` to skip) | the final status after redirects is the expected one and the verified certificate outlasts `cert_days` |
| `dns` | `server`, `name`, `type` (default `A`), `tcp` | the server returns at least one record of that type; `tcp: true` asks over TCP |

## Results and alerts

Each probe is one `remote` row in the infrastructure check, through the same alert state, mail, recovery and web page as the catalog roles. A valid list also has a `probes.yml` row ("read N probes"), so a list that stops parsing is mailed and its fix is mailed as a recovery. While the list cannot be read the state of every `remote` row is held: an unreadable list is never taken for every probe recovering. A malformed entry is a failing row of its own and does not stop the others. A probe that raises is that probe's failure.

Probes run up to eight at a time, so a list does not stretch the pass by the sum of its timeouts.

## Not here

A probe that needs a credential (the phone adapter) waits for a secret store; no credential is accepted in a URL. Checks of a host's own state (units, disks, UPS) are home-wardenette's (`docs/wardenette-reports.md`).
