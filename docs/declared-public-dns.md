# Declared public DNS records

The public Cloudflare records of `hcma.info` that point at hosts (A, AAAA and CNAME) are declared in the home repository's `dns/external.yml` ([thehcma/home#83](https://github.com/thehcma/home/issues/83)). A change to one is a pull request there, and `dns-sync --declared` applies the merged file to Cloudflare. The home repository's `dns/scripts/validate-external` is the pull-request check; this side re-checks what a write depends on.

## Commands

```bash
./scripts/dns-sync --declared ~/home/dns/external.yml --dry-run   # what would change, as a diff; writes and mails nothing
./scripts/dns-sync --declared ~/home/dns/external.yml             # snapshot, reconcile, read back, mail the change
./scripts/dns-sync --export hcma.info > external.yml              # read-only: a zone in the declared-file shape
```

`--declared` and `--export` do not take `--target`, `--service`, `--dns-only`, `--old-target` or `--proxied`: the file carries each record's own addresses, TTL and proxied flag (`ttl` defaults to automatic, `proxied` to off). The `DNS_SYNC_TARGET` environment variable is not a conflict.

## What it touches

- Only the names and types the file lists. A record of another type or name (MX, TXT, CAA, a host the file does not mention) is never changed. The A, AAAA and CNAME records the file does not list are printed as `NOT DECLARED` on stderr, and named in the mail: drift for a person to resolve, never a deletion.
- A name may hold an A set and an AAAA set side by side (a dual-stack name such as the apex). A CNAME never sits next to an address record: that is refused as a different type, not replaced.
- A set is reconciled the way `--dns-only NAME=a,b` does it: addresses are moved or created, and a record that is not wanted is never deleted (it fails and names the record, for a human to remove).
- It refuses to write when it cannot list the whole zone, or cannot take the snapshot first (`--no-snapshot` skips the snapshot).

## The mail

A real run that changed or failed to change a record mails `$DNS_SYNC_MAIL_TO` (default `root`) through `$DNS_SYNC_MAIL_CMD` (default `/usr/sbin/sendmail -t`), laid out like the apply mail of `home-wardenette` in the home repository: a plain-text body, then an HTML alternative with a facts table (host, zone, result, the declared file's commit, pull request and issues linked under `$DNS_SYNC_REPO_URL`, default `https://github.com/thehcma/home`, the snapshot and the command that puts it back), yellow notes for failures and undeclared records, and the change as a coloured diff. `--no-mail` turns it off. A failed hand-over prints `ERROR: DNS_SYNC_MAIL_FAILED` and makes the exit status 1; the changes are already applied.

```text
### mail.hcma.info A
@@ zone hcma.info @@
-192.168.86.10  (ttl auto, dns only)
 192.168.86.30  (ttl auto, dns only)
+192.168.86.9  (ttl auto, dns only)
```

`-` is a record that goes, `+` one that arrives, a leading space one that stays. A TTL or proxied change shows as a `-` and a `+` of the same address.

## Exit status

0 when nothing failed, 1 when a record failed or was left for a human (`failed` or `manual`), the mail could not be handed over, or the zone could not be listed, 2 for a usage or file error (a conflicting flag, an unreadable or invalid file, no credentials).

## Before the first real apply

Run `--dry-run` and read the diff: adopting the file should change nothing. Check that nothing else (a dynamic-DNS client) keeps `ny.hcma.info` and the apex current, because applying the file puts the declared address back. A `--restore` of a snapshot that holds both an A and an AAAA at one name reports that name as left for a human, because a restore writes one family at a time.
