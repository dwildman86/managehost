# ManageHost

A managed PHP web hosting platform with a modern control panel, built in plain PHP (no framework).

- **Web:** Nginx + PHP-FPM, one Linux user and FPM pool per site, PHP 8.5 / 8.4 / 8.3 side by side
- **Database:** Percona Server 8.4 LTS (per-customer databases and users, Percona Toolkit and XtraBackup installed)
- **Edge and DNS:** your own Cloudflare account. Zones are created there automatically, records are proxied, and SSL mode is set to *Full (strict)*
- **Origin TLS:** a Cloudflare **Origin CA** certificate for every site (15-year validity, private key generated on the server), plus **Authenticated Origin Pulls**, so only Cloudflare can reach the origin

```
 Visitor ──TLS (Universal SSL)──▶ Cloudflare edge ──mTLS (Origin CA + origin-pull cert)──▶ Nginx ──▶ PHP-FPM pool (site user)
                                                                                            │
 Control panel (PHP 8.5, unprivileged) ──jobs──▶ root worker ──▶ useradd · nginx · php-fpm · Percona · Cloudflare API
```

## Features

| Area | What you get |
| --- | --- |
| Sites | Create, delete (files archived first), suspend or restore, switch PHP version, retry failed provisioning |
| SSL | Origin CA certificate issued per site and reissued with one click; the old one is revoked |
| DNS | Full record management for A, AAAA, CNAME, MX, TXT, SRV, CAA and NS, a proxy toggle, cache purge and zone status checks |
| Databases | Percona databases and users created, linked to a site, password resets, drops. Passwords are shown once and never stored |
| Accounts | Admin and customer roles, per-account site and database limits, TOTP two-factor auth, login throttling, audit log |
| Ops | Activity log with live job output, a server health dashboard, weekly refresh of Cloudflare IP ranges, a firewall that lets only Cloudflare reach 80/443 |

## Install

On a fresh **Ubuntu 24.04** server with a public IPv4 address:

1. In Cloudflare, add the zone for the panel's domain (for example `example.com` for `panel.example.com`) to your account.
2. Create an API token with the permissions listed in [docs/CLOUDFLARE.md](docs/CLOUDFLARE.md).
3. Run the installer:

```bash
git clone https://github.com/dwildman86/managehost.git && cd managehost
sudo ./installer/install.sh \
  --panel-domain panel.example.com \
  --admin-email you@example.com \
  --cf-account-id <account id> \
  --cf-api-token <api token>
```

The installer sets up Nginx (ondrej PPA), PHP 8.5/8.4/8.3, Percona Server 8.4 LTS, the panel and the provisioning worker. It then issues the panel's own Origin CA certificate, locks the firewall down to Cloudflare, and prints the admin password. Run `install.sh --help` for all options.

## Repository layout

```
installer/          install.sh and the system config templates it writes
panel/
  bin/mh            CLI: migrate, create-admin, worker, panel-ssl, cloudflare-ips, check
  public/           web root (front controller and assets)
  src/Core/         router, request/response, sessions, CSRF, auth, TOTP, validation
  src/Cloudflare/   Cloudflare API v4 client (zones, DNS, settings, Origin CA, AOP)
  src/Controllers/  panel pages
  src/Services/     job queue and site/database/DNS logic (unprivileged side)
  src/Provisioning/ root worker: sites, databases, certificates, templates
  templates/        nginx vhost and PHP-FPM pool templates
  views/            UI templates
  migrations/       panel database schema
  tests/            unit and integration tests
docs/               architecture, Cloudflare setup, operations
```

## Development

```bash
# Unit tests (no services needed)
php panel/tests/run.php

# Full worker integration tests: needs root, MySQL/Percona, nginx and php-fpm.
# These modify /etc/nginx and create users, so run them only in a throwaway VM or container.
sudo MH_TEST_INTEGRATION=1 php panel/tests/run.php

# Run the panel locally against a dev config
MH_CONFIG=./config.dev.php php -S 127.0.0.1:8080 -t panel/public panel/public/dev-router.php
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the pieces fit together and [docs/OPERATIONS.md](docs/OPERATIONS.md) for day-2 tasks.
