# Key type of the web certificates

`scripts/cert-renewer` tells certbot which key to make, so certbot's own default never decides it (#324). Current certbot defaults new lineages to ECDSA on P-256, which home-warden no longer depends on (client certificates already refuse it, see [client-pki.md](client-pki.md)).

## The policy

| Setting | Default | Meaning |
| --- | --- | --- |
| `CERTBOT_KEY_TYPE` | `ecdsa` | `ecdsa` or `rsa` |
| `CERTBOT_ELLIPTIC_CURVE` | `secp384r1` | the only curve accepted; P-256 is refused |
| `CERTBOT_RSA_KEY_SIZE` | `3072` | `3072` or `4096`; used only with `CERTBOT_KEY_TYPE=rsa` |

Let's Encrypt issues RSA (2048, 3072, 4096) and ECDSA on P-256 or P-384 only, not Ed25519. Its [Cryptographic Algorithm Plans and Recommendations](https://letsencrypt.org/2026/12/03/crypto-algorithms) (3 December 2026) recommends that ACME clients requesting ECDSA default to 384 bit keys and those requesting RSA default to 3072 bit keys, which is what the defaults above do. P-384 is still a NIST curve. If you want no NIST curve in the certificate's own key, set `CERTBOT_KEY_TYPE=rsa`: that is the one-line change, and the next steps are the same. It says nothing about the TLS key exchange, which nginx and the client negotiate separately and which can still use a NIST curve.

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

`--only` takes a name from `conf/certbot-domains` and refuses any other (`not listed in .../certbot-domains`), before it contacts Let's Encrypt. That list also decides what the certbot timer renews, so a lineage under `certs/live` that is not on it is not renewed by that timer. The one other path is `catalog-heal --apply-cert`, which adds a catalog service's `server_name` to the list and runs the renewer once that service's certificate check fails; a name the catalog does not serve never gets that, keeps its key and expires. Add such a name to the list, or retire the lineage.

The timer starts the root reload unit with `OnSuccess` after a successful renew, and the unit sets `HOME_WARDEN_RELOAD=0`, which the env file you just loaded may carry too. A hand run has no such step. `HOME_WARDEN_RELOAD=1` makes the renewer run `sudo systemctl reload home-warden-nginx` itself, which works only where that account has passwordless sudo: over ssh with no terminal it fails with `sudo: A terminal is required to authenticate`, tries a restart, fails the same way and exits 1, after the certificate was already issued and with nginx still serving the old one. Where sudo needs a password, run with `HOME_WARDEN_RELOAD=0` and reload once yourself, from a terminal, after the last lineage:

```bash
sudo systemctl reload home-warden-nginx
```

A forced re-issue took about four minutes per name on the live host (the 60 second DNS propagation wait is only part of that; the rest is certbot and Let's Encrypt), so a loop over many names needs a wrapper that is not cut off by a short timeout.

Let's Encrypt limits duplicate certificates (five a week per name set), so do not loop over every lineage repeatedly. Afterwards check that `renewal/app.example.com.conf` names the key you chose (`key_type = ecdsa` and `elliptic_curve = secp384r1` by default; `key_type = rsa` and `rsa_key_size = 3072` or `4096` with `CERTBOT_KEY_TYPE=rsa`), that nginx reloaded, that the certificate it serves has the same serial as the file on disk (run the check on the service host against its own listener, as below, because a name behind Cloudflare's proxy shows Cloudflare's edge certificate instead), and that the Certificates panel no longer shows the finding:

```bash
echo | openssl s_client -connect 127.0.0.1:443 -servername app.example.com 2>/dev/null | openssl x509 -noout -serial -text | grep -E 'serial|ASN1 OID'
openssl x509 -in "${CERTBOT_CONFIG_DIR:-${CONF_DIR:-$HOME/conf/home-warden}/certs}/live/app.example.com/cert.pem" -noout -serial
```
