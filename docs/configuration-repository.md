# The configuration repository

home-warden holds code. What it serves and checks lives in a separate repository that you own: the *configuration repository*. Keep it **private**: it describes your network (names, addresses, who may relay mail) and must never be copied into this repository, its issues or its pull requests. The rule is `.agents/rules/no-private-infra.md`.

This page suggests a layout, using documentation names only. Three locations are settings (`HOME_NGINX_CONF`, `PDNS_ZONES_YAML` and `HOME_REPO_DIR`, below). `infra-agreement-check` takes the checkout as an argument and always reads the files at the paths shown below it, including `dns/zones.yml` (it does not follow `PDNS_ZONES_YAML`), so follow the layout if you want its checks. It covers `dns/zones.yml`, `dns/recursor.yml`, `dhcp/dhcpd.conf`, `dhcp/dhcpd6.conf`, `nginx/conf/nginx.conf`, `postfix/<host>/etc/postfix/main.cf`, `hosts/<host>/chrony/*.conf`, `hosts/<host>/network/*.y*ml`, `openvpn-clients-servers/*/*.conf` and `hosts/<host>/openvpn/server*.conf`. The DHCP route check takes each VPN host from a directory named `server-at-<host>/` or `hosts/<host>/openvpn/` (only files named `server*.conf` are read there), and accepts a route through any host that serves the network, so a primary and a backup can both be listed.

## Suggested repository

Create a private repository under your own account or organisation, for example `example-org/home-config`, and check it out on each host that runs home-warden (the default checkout directory the tools look for is `~/home`; set `HOME_REPO_DIR` to use another). `HOME_REPO_DIR` does not move the nginx and PowerDNS defaults, which still look under `~/home`: if your checkout is elsewhere, set `HOME_NGINX_CONF` and `PDNS_ZONES_YAML` to its files as well. `setup-service` reads all three from the environment on every run and saves none of them, so set the same three to the same checkout on every run, later deployments included: a later run that leaves one out falls back to the default, and if `~/home` holds that file the units are rendered with the `~/home` path and not your checkout.

```text
home-config/
  nginx/conf/nginx.conf        the served nginx configuration (HOME_NGINX_CONF)
  dns/zones.yml                the authoritative zones (PDNS_ZONES_YAML)
  dns/recursor.yml             the recursor settings
  dhcp/dhcpd.conf              DHCPv4
  dhcp/dhcpd6.conf             DHCPv6
  postfix/<host>/etc/postfix/  one Postfix configuration per relay host
  hosts/<host>/chrony/         the chrony configuration of each NTP server
  hosts/<host>/network/        static network settings, for example a netplan file with the search list
  openvpn-clients-servers/*/*.conf   OpenVPN server and client configurations; a server directory is `server-at-<host>/` (no private keys)
  hosts/<host>/openvpn/server*.conf  the OpenVPN server configurations of a host that keeps them with its notes
```

`<host>` is the short name of the machine. A host that has a directory under `hosts/` is a host the checks compare; a directory under `postfix/` for a host with no `hosts/` entry is treated as retired and left alone.

## What never goes in it, or in this repository

Private keys, tokens, passwords, API credentials and certificates' key files are never committed to a repository, and a key committed to any repository must be treated as exposed. Keep each one on the host, readable only by the accounts that need it. The Cloudflare token that renews certificates is `conf/cloudflare.ini` in the home-warden checkout: gitignored (never force-added), mode 600, owned by the operator account that runs the certbot unit. TLS keys live in the certificate tree that certbot and `setup-service` manage (the `certs` directory under the home-warden conf directory, `~/conf/home-warden` by default): the operator account writes them, and `setup-service` makes them group-readable to the service group (`SERVICE_GROUP`, by default the service account's own group). Every account in that group can read the keys, and `setup-service` adds the operator account to it, so keep the group to the accounts that need it.

## Check that it agrees with itself

`infra-agreement-check` reads a checkout of the configuration repository and checks that its DNS, DHCP, nginx, chrony, Postfix, OpenVPN and search-list files agree with each other, without naming any host:

```bash
# from a checkout of home-warden
./scripts/infra-agreement-check --home-dir ~/home-config

# or installed into a virtual environment, pinned to the commit you reviewed
python3.12 -m venv /tmp/hw-venv   # home-warden needs Python 3.12 or later
/tmp/hw-venv/bin/pip install "git+https://github.com/the-hcma/home-warden@<commit>"
/tmp/hw-venv/bin/infra-agreement-check --home-dir ~/home-config
```

For OpenVPN it compares the servers' pushes and networks with DHCP, nginx, Postfix and the recursor, and checks that DHCP routes each IPv4 VPN network back to the VPN host; it does not compare a client configuration with its server, so a client with a wrong endpoint passes. Run it in the configuration repository's own CI as well, so a mistake in one file is found against the other before it is merged. A workflow step needs only the second form: check out the configuration repository, install the pinned commit, and run the command against the checkout (`--home-dir .`). Pinning the commit keeps a later change here from failing an unrelated pull request there; bump the pin in a pull request to take new checks. The command exits 0 when no check failed, 1 when one did, and 2 on any other error.

## Pointing the tools at it

| Setting | What it points at |
| --- | --- |
| `HOME_NGINX_CONF` | the repository's `nginx/conf/nginx.conf` |
| `PDNS_ZONES_YAML` | the repository's `dns/zones.yml` |
| `HOME_REPO_DIR` | the checkout, for the checks that read several files (default `~/home`) |
