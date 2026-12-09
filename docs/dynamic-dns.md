# Dynamic public DNS

home-warden can keep a list of Cloudflare names pointed at this host, the job [cloudflare-dns-updater](https://github.com/the-hcma/cloudflare-dns-updater) does from a user crontab. Settings are the `[dynamic_dns]` table in `config.toml`, edited from the admin UI's Settings page. The last check is on the DNS records page.

The timer is `home-warden-dynamic-dns.timer`, every 2 minutes, installed by `scripts/setup-service`. Until the job is enabled and has at least one name, a run logs that it has nothing to do and does not call Cloudflare.

It publishes the WAN IPv4 (an optional router status URL, then `https://checkip.amazonaws.com`; when both answer they must agree) and, when IPv6 is on, one stable global address from this host. Temporary, deprecated and tentative addresses are not published, and an AAAA record is not removed when none is stable. A and AAAA are updated independently, and only when the address or the settings changed since the last successful check. Records are DNS-only. Nothing is deleted.

Credentials are `conf/cloudflare.ini`, the same file certbot and `dns-sync` use. A new failure emails `DYNAMIC_DNS_ALERT_TO`, or `CATALOG_HEAL_ALERT_TO` when that is unset, through the saved SMTP settings. The same failure emails again after `DYNAMIC_DNS_RESEND_SEC` (default 6 hours), and one email goes out when the check succeeds again. An unchanged check does not send mail. A snapshot of the current records is taken before a write, and again only when the addresses or the settings to publish have changed, so retrying one failure does not fill the snapshot directory.

A name this job owns (the job is enabled and the name is in the list) is refused by `dns-sync` (a catalog sync, `--declared`, and `--restore`), by `catalog-heal --apply-dns`, and by `catalog-register`. Writing it from one of those would put a different address back, and the next check would not notice until the address this host discovered had changed. See [declared-public-dns.md](declared-public-dns.md).

Leave the job disabled while an existing crontab publisher is still installed. The timer may run in that state: it logs that it has nothing to publish. After `systemctl list-timers home-warden-dynamic-dns.timer` shows the timer and `dynamic-dns.log` shows a clean run, remove the crontab entry and the pipx install, then enable the job in Settings. Enabling both at once can alternate a temporary IPv6 address and the stable one. `scripts/dynamic-dns --dry-run` prints what the next run would do without writing.
