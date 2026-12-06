# The configuration repository

home-warden holds code. What it serves and checks lives in a separate repository that you own: the *configuration repository*. Keep it **private**: it describes your network (names, addresses, who may relay mail) and must never be copied into this repository, its issues or its pull requests. The rule is `.agents/rules/no-private-infra.md`.

This page suggests a layout. Nothing here is required by name: every location is a setting (an environment variable or an entry in `~/.config/home-warden/config.toml`), and the examples use documentation names only.

## Suggested repository

Create a private repository under your own account or organisation, for example `example-org/home-config`, and check it out on each host that runs home-warden (the default checkout directory the tools look for is `~/home`; set `HOME_REPO_DIR` to use another).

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
  openvpn-clients-servers/     OpenVPN server and client configurations (no private keys)
```

`<host>` is the short name of the machine. A host that has a directory under `hosts/` is a host the checks compare; a directory under `postfix/` for a host with no `hosts/` entry is treated as retired and left alone.

## What never goes in it, or in this repository

Private keys, tokens, passwords, API credentials and certificates' key files. Put them on the host (a root-only directory, or a secret store) and give the tools the path. A key committed to any repository must be treated as exposed.

## Check that it agrees with itself

`infra-agreement-check` reads a checkout of the configuration repository and checks that its DNS, DHCP, chrony, Postfix, OpenVPN and search-list files agree with each other, without naming any host:

```bash
infra-agreement-check --home-dir ~/home-config
```

Run it in the configuration repository's own CI as well, so a mistake in one file is found against the other before it is merged. The command exits 0 when no check failed, 1 when one did, and 2 on any other error.

## Pointing the tools at it

| Setting | What it points at |
| --- | --- |
| `HOME_NGINX_CONF` | the repository's `nginx/conf/nginx.conf` |
| `PDNS_ZONES_YAML` | the repository's `dns/zones.yml` |
| `HOME_REPO_DIR` | the checkout, for the checks that read several files (default `~/home`) |
| `HOME_WARDENETTE_*` | where the per-host gate reads, mirrors and applies it (see `AGENTS.md`) |
