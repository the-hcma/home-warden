# Key type of the web certificates

`scripts/cert-renewer` tells certbot which key to make, so certbot's own default never decides it (#324). Current certbot defaults new lineages to ECDSA on P-256, which home-warden no longer depends on (client certificates already refuse it, see [client-pki.md](client-pki.md)).

## The policy

| Setting | Default | Meaning |
| --- | --- | --- |
| `CERTBOT_KEY_TYPE` | `ecdsa` | `ecdsa` or `rsa` |
| `CERTBOT_ELLIPTIC_CURVE` | `secp384r1` | the only curve accepted; P-256 is refused |
| `CERTBOT_RSA_KEY_SIZE` | `3072` | 3072 to 4096; used only with `CERTBOT_KEY_TYPE=rsa` |

Let's Encrypt issues RSA and ECDSA on P-256 or P-384 only, not Ed25519. P-384 is still a NIST curve. If you want no NIST curve at all, set `CERTBOT_KEY_TYPE=rsa`: that is the one-line change, and the next steps are the same.

Every `certbot renew` and `certbot certonly` the script runs carries the flags. A renewal profile keeps the key type its lineage was created with, so an existing P-256 lineage stays on P-256 until it is re-issued with the new type; renewal alone is not guaranteed to change it.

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

One lineage at a time, from the checkout that runs the renewer, with the settings the timer uses:

```bash
certbot certonly --cert-name app.example.com --force-renewal --key-type ecdsa --elliptic-curve secp384r1 \
  --dns-cloudflare --dns-cloudflare-credentials conf/cloudflare.ini
```

Then check that the renewal profile now names the new key (`renewal/app.example.com.conf` has `key_type = ecdsa` and `elliptic_curve = secp384r1`), reload nginx, and look at the Certificates panel: the finding is gone.
