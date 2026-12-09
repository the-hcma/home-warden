# Declared public DNS records

The public Cloudflare records of a zone that point at hosts (A, AAAA and CNAME) can be declared in the served-config repository's `dns/external.yml` (issue 83 there). A change to one is a pull request in that repository, and `dns-sync --declared` applies the merged file to Cloudflare. That repository's `dns/scripts/validate-external` is the pull-request check; this side re-checks what a write depends on.

## Commands

```bash
./scripts/dns-sync --declared <served-config>/dns/external.yml --dry-run   # what would change, as a diff; writes and mails nothing
./scripts/dns-sync --declared <served-config>/dns/external.yml             # snapshot, reconcile, read back, mail the change
./scripts/dns-sync --export example.com > external.yml                     # read-only: a zone in the declared-file shape
```

`--declared` and `--export` do not take `--target`, `--service`, `--dns-only`, `--old-target` or `--proxied`: the file carries each record's own addresses, TTL and proxied flag (`ttl` defaults to automatic, `proxied` to off; a proxied record must have an automatic `ttl`, because Cloudflare reports automatic for it and any other value would show as a change on every run). The `DNS_SYNC_TARGET` environment variable is not a conflict. Flags must be spelled in full: an abbreviation such as `--targ` is refused, so it can never slip past that check.

## What it touches

- Only the names and types the file lists. A record of another type or name (MX, TXT, CAA, a host the file does not mention) is never changed. The A, AAAA and CNAME records the file does not list are printed as `NOT DECLARED` on stderr, and named in the mail: drift for a person to resolve, never a deletion.
- A name may hold an A set and an AAAA set side by side (a dual-stack name such as the zone apex). A CNAME never sits next to an address record: that is refused as a different type, not replaced.
- A set is reconciled the way `--dns-only NAME=a,b` does it: addresses are moved or created, and a record that is not wanted is never deleted (it fails and names the record, for a human to remove).
- It refuses to write when it cannot list the whole zone, or cannot take the snapshot first (`--no-snapshot` skips the snapshot), and when the account holds another zone that the syncers could pick for a declared name instead of the declared one (a declared sub-zone next to its parent zone): they choose the most specific existing zone that holds a record, so a write could land outside the declared zone. Resolve that before applying.
- A failed record set may follow a partial write, so the mail then lists only the confirmed changes, says that nothing more is confirmed, and points at `--dry-run` to see what remains.
- `--export` quotes a name or address that YAML would read differently (a leading `*`, or an IPv6 address of decimal groups only), so its output loads back as the same strings. A wildcard name is exported but not accepted by `--declared`.

## The mail

A real run that changed or failed to change a record mails `$DNS_SYNC_MAIL_TO` (default `root`) through `$DNS_SYNC_MAIL_CMD` (default `/usr/sbin/sendmail -t`, split into words like a shell would, so quoted paths stay whole, but run without a shell; an empty or malformed command is a failed hand-over), laid out like the apply mail of `home-wardenette` in the served-config repository: a plain-text body, then an HTML alternative with a facts table, yellow notes for failures and undeclared records, and the change as a coloured diff. The facts are the host, the zone, the result, the declared file's commit, pull request and issues, and the snapshot with the command that puts it back.

- The links go under `$DNS_SYNC_REPO_URL`, else the https form of the `origin` remote of the checkout that holds the declared file (an ssh or credentialed remote is rewritten to a plain https URL), else no links; the commit's short hash is still named, unlinked.
- A declared file with uncommitted changes, or one that was never committed (untracked or only staged), names no commit and says so in a note, because what was applied is then not what any commit holds.
- `--no-mail` turns the mail off. A failed hand-over prints `ERROR: DNS_SYNC_MAIL_FAILED` and makes the exit status 1; the changes are already applied.

```text
### mail.example.com A
@@ zone example.com @@
-192.0.2.10  (ttl auto, dns only)
 192.0.2.30  (ttl auto, dns only)
+192.0.2.9  (ttl auto, dns only)
```

`-` is a record that goes, `+` one that arrives, a leading space one that stays. A TTL or proxied change shows as a `-` and a `+` of the same address. `--dry-run` prints the same diff on stderr and sends nothing.

## Exit status

- 0: nothing failed.
- 1: a record failed or was left for a human (`failed` or `manual`); the mail could not be handed over; the zone could not be listed, or, for `--export`, a record set holds records that differ in TTL or proxied flag (the file holds one of each per set, so it cannot be written); or the snapshot could not be taken or written, in which case nothing is written.
- 2: a usage, file or host error: a conflicting or abbreviated flag, an unreadable or invalid file, no credentials, or a run on a host that is not the one `setup-service --confirm-host` pinned.

## Before the first real apply

Run `--dry-run` and read the diff: adopting a file read from the live zone should change nothing. A name that home-warden's own dynamic DNS job keeps current (see [dynamic-dns.md](dynamic-dns.md)) is refused: applying the file would put the declared address back. Another dynamic-DNS client still updating a name the file lists, such as the zone apex or a house's public name, is not detected; remove that name from the file, or stop that client, before applying. A `--restore` of a snapshot that holds both an A and an AAAA at one name reports that name as left for a human, because a restore writes one family at a time.
