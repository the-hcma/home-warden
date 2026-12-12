# Key type of the web certificates

`scripts/cert-renewer` tells certbot which key to make, so certbot's own default never decides it (#324). Current certbot defaults new lineages to ECDSA on P-256, which home-warden no longer depends on (client certificates already refuse it, see [client-pki.md](client-pki.md)).

## The policy

| Setting | Default | Meaning |
| --- | --- | --- |
| `CERTBOT_KEY_TYPE` | `ecdsa` | `ecdsa` or `rsa` |
| `CERTBOT_ELLIPTIC_CURVE` | `secp384r1` | the only curve accepted; P-256 is refused |
| `CERTBOT_RSA_KEY_SIZE` | `3072` | 3072 to 4096; used only with `CERTBOT_KEY_TYPE=rsa` |

Let's Encrypt issues RSA and ECDSA on P-256 or P-384 only, not Ed25519. P-384 is still a NIST curve. If you want no NIST curve at all, set `CERTBOT_KEY_TYPE=rsa`: that is the one-line change, and the next steps are the same.

Every `certbot renew` and `certbot certonly` the script runs carries the flags. certbot lets command-line values override a lineage's saved renewal profile and writes them back after a successful renewal, so an existing P-256 lineage moves to the configured key at its next due renewal. To move it now instead of waiting, force it (below). One caveat: a lineage whose renewal profile has `reuse_key = True` cannot change its key, and certbot then fails that renewal; clear `reuse_key` in `renewal/<name>.conf` first.

## See which certificates drift

The Certificates panel (`GET /health/certificates`) shows each certificate's key (`ec-p384`, `rsa-3072`) and lists a finding for any that is P-256 or RSA below 3072 bits. A finding does not fail the health check, because the certificate still serves.

On the host, the same facts from the files, read-only:

```bash
for cert in "${CERTBOT_CONFIG_DIR:-$HOME/conf/home-warden/certs}"/live/*/cert.pem; do
  printf '%s: ' "${cert%/cert.pem}"
  openssl x509 -in "$cert" -noout -text | grep -E 'Public Key Algorithm|ASN1 OID|Public-Key' | tr -s ' \n' ' '
  echo
done
```

## Re-issue an affected lineage

Use the renewer itself, not a hand-typed `certbot` line: it already has the timer's config, work and log directories, the Cloudflare credentials and the propagation wait, so it works on the lineage nginx serves. Try it first (a dry run changes nothing), then run it for real, one domain at a time:

```bash
./scripts/cert-renewer --dry-run --force-renewal --only app.example.com
./scripts/cert-renewer --force-renewal --only app.example.com
```

Let's Encrypt limits duplicate certificates (five a week per name set), so do not loop over every lineage repeatedly. Afterwards check that `renewal/app.example.com.conf` names the new key (`key_type = ecdsa`, `elliptic_curve = secp384r1`), that nginx reloaded (the renewer does it), and that the Certificates panel no longer shows the finding.
