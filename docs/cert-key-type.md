# Key type of the web certificates

`scripts/cert-renewer` tells certbot which key to make, so certbot's own default never decides it (#324). Current certbot defaults new lineages to ECDSA on P-256, which home-warden no longer depends on (client certificates already refuse it, see [client-pki.md](client-pki.md)).

## The policy

| Setting | Default | Meaning |
| --- | --- | --- |
| `CERTBOT_KEY_TYPE` | `ecdsa` | `ecdsa` or `rsa` |
| `CERTBOT_ELLIPTIC_CURVE` | `secp384r1` | the only curve accepted; P-256 is refused |
| `CERTBOT_RSA_KEY_SIZE` | `3072` | `3072` or `4096`; used only with `CERTBOT_KEY_TYPE=rsa` |

Let's Encrypt issues RSA and ECDSA on P-256 or P-384 only, not Ed25519. P-384 is still a NIST curve. If you want no NIST curve at all, set `CERTBOT_KEY_TYPE=rsa`: that is the one-line change, and the next steps are the same.

## Where the settings go

Two units run `scripts/cert-renewer`, and each reads its own environment file: `~/.config/home-warden-certbot.env` for the certbot timer and `~/.config/home-warden-catalog-heal.env` for `catalog-heal --apply-cert`. Set the key variables in both, to the same values (the `.env.example` files list them). If only one has `CERTBOT_KEY_TYPE=rsa`, the other keeps asking for ECDSA and writes that back on its next renewal, so the two disagree. The files are read by systemd, which does not expand `$HOME` or `%h`.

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

Use the renewer itself, not a hand-typed `certbot` line: it knows the work and log directories, the Cloudflare credentials and the propagation wait. A shell run does not get the unit's environment, though, so load it first: the settings in `~/.config/home-warden-certbot.env` (a moved `CERTBOT_CONFIG_DIR`, `CERTBOT_EMAIL`, `CERTBOT_KEY_TYPE=rsa`) would otherwise be ignored and you could re-issue the wrong key or look at the wrong directory. Also export any `CONF_DIR`, `CERTBOT_CONFIG_DIR`, `SCRATCH_DIR` and `SERVICE_GROUP` that `systemctl cat home-warden-certbot.service` shows with a non-default value. Try it first (a dry run changes nothing), then run it for real, one domain at a time:

```bash
set -a; . ~/.config/home-warden-certbot.env; set +a   # the same environment the timer has
./scripts/cert-renewer --dry-run --force-renewal --only app.example.com
HOME_WARDEN_RELOAD=1 ./scripts/cert-renewer --force-renewal --only app.example.com
```

The timer reloads nginx in its unit's `ExecStartPost`, and the unit sets `HOME_WARDEN_RELOAD=0`, which the env file you just loaded may carry too. A hand run has no such step, so `HOME_WARDEN_RELOAD=1` makes the renewer reload nginx itself; without it nginx keeps serving the old certificate.

Let's Encrypt limits duplicate certificates (five a week per name set), so do not loop over every lineage repeatedly. Afterwards check that `renewal/app.example.com.conf` names the new key (`key_type = ecdsa`, `elliptic_curve = secp384r1`), that nginx reloaded (the renewer does it), and that the Certificates panel no longer shows the finding.
