# ManageHost

A fully managed PHP web hosting platform: a modern control panel, built in plain PHP (no framework), that your admin team uses to set up and run customer websites.

- **Web:** Nginx + PHP-FPM, one Linux user and FPM pool per site, PHP 8.5 / 8.4 / 8.3 side by side
- **Database:** Percona Server 8.4 LTS (per-customer databases and users, Percona Toolkit and XtraBackup installed)
- **Edge and DNS:** your own Cloudflare account. Zones are created there automatically, records are proxied, and SSL mode is set to *Full (strict)*
- **Origin TLS:** a Cloudflare **Origin CA** certificate for every site (15-year validity, private key generated on the server), plus **Authenticated Origin Pulls**, so only Cloudflare can reach the origin
- **Edge security:** Cloudflare WAF rules on every zone (platform IP blocklist, exploit-probe blocking, login rate limiting, geo rules, Bot Fight Mode). fail2ban feeds bans into the blocklist, so attackers are stopped at Cloudflare's network
- **Access and backups:** chrooted SFTP per site (with an optional admin-enabled shell), encrypted daily backups to S3/R2, and TOTP 2FA set up by QR code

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
| SFTP / SSH | Per-site SFTP chrooted to the site, key and password login, optional shell (admin only). Keys live in a root-owned file; passwords are hashed in the panel and only the hash reaches the server |
| Backups | Daily encrypted backups (XChaCha20-Poly1305, key never leaves the server) of site files, databases and server config to any S3-compatible storage (AWS S3, Cloudflare R2, B2, Wasabi), with retention and one-click restore |
| Security | Per-zone Cloudflare rules (IP blocklist, exploit-probe blocking, login rate limiting, country block/challenge, empty-UA challenge, security level, Bot Fight Mode). An admin Firewall page manages edge bans. fail2ban bans brute force and scanners at Cloudflare and SSH attackers locally |
| Customers & team | Built for a fully managed service: admins (the **Team**) run the panel and provision everything for **Customers**. Customer records hold company, contact details and internal notes, and own their sites, zones and databases. They can't sign in unless you switch on portal access, which is kept for a future self-service option (with optional plan limits that never block admins). Login throttling and an audit log |
| Sign-in security | **Passkeys** (Face ID, Touch ID, Windows Hello, phone or security key) for passwordless sign-in or as a second factor, and TOTP authenticator apps with QR setup. **Admins must have a second factor** before they can use the panel. Lockout recovery: `mh reset-2fa <email>` |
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

Add `--s3-endpoint … --s3-bucket … --s3-access-key … --s3-secret-key …` to turn on off-site backups (Cloudflare R2: `--s3-endpoint https://<account-id>.r2.cloudflarestorage.com --s3-region auto`). Add `--allowlist "<your office IP>"` so admin addresses are never banned.

The installer sets up Nginx (ondrej PPA), PHP 8.5/8.4/8.3, Percona Server 8.4 LTS, the panel and the provisioning worker, plus SFTP, fail2ban and the backup timer. It then issues the panel's own Origin CA certificate, locks the firewall down to Cloudflare, and prints the admin password and the **backup encryption key** (store it somewhere safe). Run `install.sh --help` for all options.

## Repository layout

```
installer/          install.sh, update.sh, lib.sh (shared) and the system config templates
panel/
  bin/mh            CLI: migrate, create-admin, worker, panel-ssl, cloudflare-ips, check
  public/           web root (front controller and assets)
  src/Core/         router, request/response, sessions, CSRF, auth, TOTP, validation
  src/Cloudflare/   Cloudflare API v4 client (zones, DNS, settings, Origin CA, AOP)
  src/Controllers/  panel pages
  src/Services/     job queue and site/database/DNS logic (unprivileged side)
  src/Provisioning/ root worker: sites, databases, certificates, SFTP/SSH, templates
  src/Backup/       S3 client (SigV4, multipart), streaming encryption, backup/restore
  src/Security/     Cloudflare WAF rules per zone, platform-wide IP bans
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

# Full worker integration tests: needs root, MySQL/Percona, nginx and php-fpm
# (plus openssh-server/sshpass for the SFTP tests, fail2ban for the filter tests).
# These modify /etc/nginx and /etc/ssh and create users, so run them only in a throwaway VM or container.
# MH_TEST_S3 points the backup tests at an S3 endpoint, e.g. `moto_server -p 9000`.
sudo MH_TEST_INTEGRATION=1 MH_TEST_S3=http://127.0.0.1:9000 php panel/tests/run.php

# Upgrade test: lays out a server like the first release and runs installer/update.sh
# against it, including automatic-rollback scenarios. Throwaway VM/container only.
sudo bash panel/tests/update-test.sh

# Run the panel locally against a dev config
MH_CONFIG=./config.dev.php php -S 127.0.0.1:8080 -t panel/public panel/public/dev-router.php
```

## Updating

```bash
sudo mh self-update            # or: sudo mh self-update --ref v0.3.0
```

Updates snapshot the panel first, put it in maintenance mode (hosted sites keep running), re-apply system config, migrate the database and health-check the result. Any failure rolls back automatically. See [docs/OPERATIONS.md](docs/OPERATIONS.md#updating-managehost).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the pieces fit together and [docs/OPERATIONS.md](docs/OPERATIONS.md) for day-2 tasks.
