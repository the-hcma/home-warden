# Dynamic public DNS

home-warden can keep a list of Cloudflare names pointed at this host, the job [cloudflare-dns-updater](https://github.com/the-hcma/cloudflare-dns-updater) does from a user crontab. Settings are the `[dynamic_dns]` table in `config.toml`, edited from the admin UI's Settings page. The last check is on the DNS records page.

The timer is `home-warden-dynamic-dns.timer`, every 2 minutes, installed by `scripts/setup-service`. Until the job is enabled and has at least one name, a run logs that it has nothing to do and does not call Cloudflare.

It publishes the WAN IPv4 (an optional router status URL, then `https://checkip.amazonaws.com`; when both answer they must agree) and, when IPv6 is on, one stable global address from this host. Temporary, deprecated and tentative addresses are not published, and an AAAA record is not removed when none is stable. A and AAAA are updated independently, and only when the address or the settings changed since the last successful check. Records are DNS-only. Nothing is deleted.

Credentials are `conf/cloudflare.ini`, the same file certbot and `dns-sync` use. The timer loads `~/.config/home-warden-certbot.env` (so a moved `CLOUDFLARE_CREDENTIALS` matches cert-renewer) and then `~/.config/home-warden-dynamic-dns.env`. A new failure emails `DYNAMIC_DNS_ALERT_TO` from the dynamic-dns env file (see `etc/home-warden-dynamic-dns.env.example`), or `CATALOG_HEAL_ALERT_TO` when that is unset — from the environment, or by reading `~/.config/home-warden-catalog-heal.env` in Python (the unit does not `EnvironmentFile` that file, so a `SCRATCH_DIR` there cannot move the state file away from the web UI). Mail goes through the saved SMTP settings. The same failure emails again after `DYNAMIC_DNS_RESEND_SEC` (default 6 hours), and one email goes out when the check succeeds again. An unchanged check does not send mail. A snapshot of the current records is taken before a write, and again only when the addresses or the settings to publish have changed, so retrying one failure does not fill the snapshot directory.

## Per-name options

By default every name gets an A and an AAAA from this host. Two options change that, set per name under `[dynamic_dns.records."<name>"]` in `config.toml` (the name must also be in `names`):

```toml
[dynamic_dns]
enabled = true
names = ["home.example.com", "vpn.example.com"]

[dynamic_dns.records."home.example.com"]
ipv6_peer = "192.0.2.32"
ipv6_peer_port = 22

[dynamic_dns.records."vpn.example.com"]
families = "a"
```

- `families` is `"both"` (the default), `"a"` or `"aaaa"`. A name set to `"a"` publishes no AAAA and one set to `"aaaa"` publishes no A. Records the job does not publish are never created or removed, so a leftover record of the other type stays until you delete it by hand. A CNAME that is replaced by an A has to be deleted first, because Cloudflare does not allow both, and the job never deletes anything.
- `ipv6_peer` makes the AAAA follow another host on the same link instead of this one, for example the host people SSH into from outside while the job runs elsewhere. It is the peer's IPv4 address (read from the kernel's neighbor table, with one datagram sent to provoke the lookup when the entry is missing) or its MAC.
- `ipv6_peer_port` is optional. When set, the peer must also accept a TCP connection on that port before its address is published, so the record only follows a peer whose service is up.

The peer's address is built, not read from a neighbor table: this host's current stable global /64 prefix plus the peer's EUI-64 interface identifier, which comes from its MAC and never changes. A deprecated prefix after an ISP renumbering is not used, and temporary or stable-privacy addresses are never published, so the address follows a prefix change on its own. It is published only when the peer answers an ICMPv6 echo at exactly that address, sent from an unprivileged ICMPv6 socket (this needs the user's group inside `net.ipv4.ping_group_range`, which Ubuntu sets by default). Because the identifier is derived from the MAC, duplicate address detection makes it unique on the link, so an answer means the peer. The peer is trusted by its place on the link, not authenticated: an echo or a TCP connection shows that something answers at the address, not which device it is, and an IPv4 peer's MAC comes from the neighbor table, which a device on the same link can influence. Use a peer that sits on a link you control, and prefer the MAC over the IPv4 address. The peer must keep MAC-based addresses (`addr-gen-mode=eui64` in NetworkManager, or the equivalent), which is a prerequisite on the peer and not something this job changes.

A peer that does not answer is not a failed check, but a probe that cannot run is, and it is mailed like any other failure: the account cannot open an unprivileged ICMPv6 socket, an echo cannot be sent (no route), the neighbor table cannot be read, or the 90 seconds allowed for all peer probes together ran out (peers are probed eight at a time, so this takes a very large number of silent peers or prefixes). For a silent peer its record is left alone (the detail says the existing AAAA record is left unchanged), nothing is mailed, and the reason is shown as the name's detail on the DNS records page and on the command line. The DNS records page shows the reason as the name's detail. `GET /settings/dynamic-dns/state` and the state file also say, per name, which address the latest check tried to publish and whether it came from this host or a peer (the page does not show those two fields yet). They describe that check, not DNS: when the AAAA status is `failed` or `skipped`, the record in DNS may still hold an older address, so read the status before treating the address as published. `scripts/dynamic-dns --dry-run` prints the derived address and the planned change without writing anything.

Per-name options are read only by a release that includes them. Before rolling the application back, clear them (`records: []` or remove `[dynamic_dns.records]`): an older release ignores them, so it would publish this host's addresses for every name, and a settings save on it discards them. The check that skips unchanged runs trusts the last saved result, so if a run was interrupted after changing a record, the next run may not repair it; the drift check in `infra-health` (below) notices a record that no longer matches. The settings page keeps the per-name options of the names that remain when it saves. `PUT /settings/dynamic-dns` takes an optional `records` list, which replaces them, and an empty list clears them. While any name is AAAA only or follows a peer, turning IPv6 off is refused with a message saying so (the settings page cannot edit these options, so clear them with `records: []` or in `config.toml` first).

A name this job owns (the job is enabled and the name is in the list) is refused by `dns-sync` (a catalog sync, `--declared`, and `--restore`), by `catalog-heal --apply-dns`, and by `catalog-register`. `catalog-heal` still reports that failed check as alert-only, and the refusal does not spend a heal attempt, so a later run still says the name is owned instead of reporting a cooldown. Writing it from one of those would put a different address back, and the next check would not notice until the address this host discovered had changed. See [declared-public-dns.md](declared-public-dns.md).

Leave the job disabled while an existing crontab publisher is still installed. The timer may run in that state: it logs that it has nothing to publish. After `systemctl list-timers home-warden-dynamic-dns.timer` shows the timer and `dynamic-dns.log` shows a clean run, remove the crontab entry and the pipx install, then enable the job in Settings. Enabling both at once can alternate a temporary IPv6 address and the stable one. `scripts/dynamic-dns --dry-run` prints what the next run would do without writing.

## Monitoring

`infra-health-check` (and the infrastructure page) also watches the job from outside, so a stopped timer or a record changed by hand is reported even when the job itself sends nothing (#378). It reads the settings, the state file and public DNS (`1.1.1.1`) and never writes to Cloudflare. Each result has the role `dynamic-dns`, goes through the same transition mail as the other checks, and is skipped on a host where the job is off. Turning the job off in Settings is therefore a choice the watcher respects: it does not mail about a job that was switched off, so an accidental switch-off is not reported.

- **Configuration:** the job is on but lists no names, or is on and has never recorded a check.
- **Freshness:** the last check is older than `DYNAMIC_DNS_MAX_AGE_SEC` (default 1200 seconds, since a full batch can run about 11 minutes). The finding says how long ago it ran.
- **Last result:** the last check failed or is still alerting. The finding carries the recorded error.
- **Published records:** for each name the A, and the AAAA when one was published, must match what a public resolver returns. A name set to `families = "aaaa"` has no A check, so a leftover A record on it is not reported. A name that publishes no AAAA (`families = "a"`, or IPv6 off) must have none, judged from the current settings and not from the last check, which catches a record left behind by hand. The job never deletes, so an AAAA it published earlier stays after IPv6 is turned off or the name is set to `families = "a"`: the finding then asks you to remove it in Cloudflare. An unanswered lookup keeps a running grace clock, and a newly published address starts a fresh one. The lookups run 16 at a time, so an unreachable resolver costs one 5-second timeout for each 16 lookups, which `GET /health/infrastructure` runs beside the other probes. A SERVFAIL or timeout is a skip, not a missing record. A mismatch fails only after it has lasted `DYNAMIC_DNS_DRIFT_GRACE_SEC` (default three record TTLs, at least 30 minutes, because a record that was missing can stay cached as absent for the zone's negative TTL), so an update that is still propagating is not reported. The first time a mismatch was seen is kept in `dynamic-dns-drift.json` beside the state file (`DYNAMIC_DNS_DRIFT_FILE`), written only by the scheduled `infra-health-check --alert` run. A resolver that cannot be reached is a skip, not a failure.

The scheduled `infra-health-check --alert` pass is what times the grace, mails, and so makes a drift fail; `setup-service` installs that timer only on a host whose `HOME_REPO_DIR` holds `dns/zones.yml` or `dhcp/dhcpd.conf`. Without it the Infrastructure page shows a mismatch as "not yet tracked", and a stale or failed job mails nothing beyond the job's own alerts.

Set `DYNAMIC_DNS_MAX_AGE_SEC` and `DYNAMIC_DNS_DRIFT_GRACE_SEC` in `~/.config/home-warden-dynamic-dns-watch.env` (see `etc/home-warden-dynamic-dns-watch.env.example`). Both `home-warden-infra-health.service` and `home-warden.service` load it, so the page and the mail judge alike; restart `home-warden.service` after a change.

Not covered yet: a peer whose probe has been silent for a long time, and several changes of one name within an hour (two publishers alternating). Both need a history the state file does not keep.

## What the settings page shows

The page says the names follow this LAN's public IPv4 address. Two read-only boxes sit above the form: what the last check published for each name (the public IPv4, and each AAAA with whether it came from this host or a peer), and what the names currently listed would publish, which changes as the names, the Enabled box and the IPv6 box are edited. The SMTP card keeps its Save button at the bottom, below the test email form, and says why it is off until a test email succeeds.
