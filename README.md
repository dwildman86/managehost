# ManageHost

A fully managed PHP web hosting platform: a modern control panel, built in plain PHP (no framework), that your admin team uses to set up and run customer websites.

- **Web:** Nginx + PHP-FPM, one Linux user and FPM pool per site, PHP 8.6 / 8.5 / 8.4 / 8.3 side by side
- **Database:** Percona Server 8.4 LTS (per-customer databases and users, Percona Toolkit and XtraBackup installed)
- **Edge and DNS:** your own Cloudflare account. Zones are created there automatically, records are proxied, and SSL mode is set to *Full (strict)*
- **Origin TLS:** a Cloudflare **Origin CA** certificate for every site (15-year validity, private key generated on the server), plus **Authenticated Origin Pulls**, so only Cloudflare can reach the origin
- **Edge security:** Cloudflare WAF rules on every zone (platform IP blocklist, exploit-probe blocking, login rate limiting, geo rules, Bot Fight Mode). fail2ban feeds bans into the blocklist, so attackers are stopped at Cloudflare's network
- **Origin WAF:** ModSecurity + OWASP CRS in front of every site's PHP, tuned per site, with events in the panel and repeat offenders banned at the edge
- **Access and backups:** chrooted SFTP per site (with an optional admin-enabled shell), encrypted backups to S3/R2 that servers can't delete, database recovery to any second of the last 7 days, and passkeys or TOTP for every administrator
- **If someone gets in:** read-only releases, no shell functions in PHP, a sentinel, network intrusion detection and decoy credentials on every server, automatic freezing of a compromised site, and a written incident runbook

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
| Databases | Percona databases and users created, linked to a site, password resets, drops. Passwords are shown once and never stored; a reset also updates the site's settings that name the database (`DB_DATABASE` → `DB_PASSWORD`, WordPress's own), so rotating one never leaves the app unable to connect. Administrators import `.sql`/`.sql.gz` dumps up to 20 GB from the browser (resumable uploads in 4 MiB pieces, imported as a least-privilege user): see [docs/SQL-IMPORT.md](docs/SQL-IMPORT.md). App users work with rows only; tables change during deploy and console windows (see [docs/APPLICATIONS.md](docs/APPLICATIONS.md)) |
| SFTP / SSH | Per-site SFTP chrooted to the site, key and password login, optional shell (admin only). Keys live in a root-owned file; passwords are hashed in the panel and only the hash reaches the server |
| Backups | Encrypted backups (XChaCha20-Poly1305, key never leaves the server) of site files, databases and server config to any S3-compatible storage (AWS S3, Cloudflare R2, B2, Wasabi): daily by default, or per site every 6 hours with hourly database backups, standard (14-day) or extended (12 weeks + 12 months) retention, and one-click restore. Point-in-time recovery: each database's changes are shipped every 5 minutes, so it can be put back to any second of the last 7 days; servers keep their MySQL binary logs 3 days, not MySQL's default 30. Only the control server holds the storage credentials: other servers upload through one-off links and can't delete backups |
| Web application firewall | ModSecurity v3 with the OWASP Core Rule Set on every server, per site: detect or block, paranoia level, threshold, and rule exclusions by path or field. A Firewall tab shows what was blocked and why; repeat offenders are banned at Cloudflare on every site. See [docs/WAF.md](docs/WAF.md) |
| AI probe monitor | Scores every site's traffic, address by address, for automated and AI-driven probing (endpoint enumeration, parameter mutation, error sweeps, rotating agents, machine pacing, WAF matches). Observe by default; enforce throttles on the server and bans the worst at Cloudflare's edge. Decoy traps catch AI attack agents mapping a site and ban them everywhere for a week. See [docs/PROBE-MONITOR.md](docs/PROBE-MONITOR.md) |
| PHP lock | Per site, only the PHP files a site shipped with run; anything planted later (a web shell) answers 404 before reaching PHP. PHP never runs from upload folders on any site. See [docs/WAF.md](docs/WAF.md#php-lock-planted-web-shells) |
| Code lock | Per git-deployed site, each release is sealed once it's built: owned by root, readable and runnable by the site but not changeable. Only shared paths (storage, uploads) stay writable, so a flaw in the app can't rewrite it or hide a backdoor in it. See [docs/WAF.md](docs/WAF.md#code-lock-read-only-site-code) |
| Incident response | A written runbook: contain, keep the evidence (with checksums), find the way in, rebuild from a clean release, rotate every secret, restore data to the second before, reopen, and a written report for the customer, with a template. Practised twice a year. See [docs/INCIDENT-RESPONSE.md](docs/INCIDENT-RESPONSE.md) |
| Outbound allowlist | Per site, its code can connect only to the outside services it uses (Stripe, TrueLayer, GhostParse, Anthropic, Turnstile, web push, or any host you add); anything else is refused and shown in the panel, so stolen data can't be sent out. Observe first, then enforce. See [docs/EGRESS.md](docs/EGRESS.md) |
| Edge choice per site | Each site chooses what stands in front of it: Cloudflare's proxy, the **WILDYE firewall** (our own edge servers: our rule set, the site's own rules, rate limits, bans shared across the platform, an Under Attack check) or **direct** (no proxy). Switching gets a Let's Encrypt certificate first, opens the new way in, waits until the edges have the site, changes DNS last and only then closes the old way in. See [docs/EDGE.md](docs/EDGE.md) |
| Edge roll-out | Sites move from Cloudflare onto the WILDYE firewall one at a time: monitor mode first, checked through every edge server, put back on Cloudflare by themselves after failed checks, then promoted once what the edge would have stopped has been reviewed. See [docs/EDGE.md](docs/EDGE.md#moving-sites-over-the-roll-out) |
| Edge servers on Katapult | WILDYE edge servers created from the panel: Katapult builds each one, it installs the firewall from the control server's build with a single-use key, and goes in service once it has its config. Removed the same way. See [docs/EDGE.md](docs/EDGE.md#creating-edge-servers-on-katapult) |
| DNS at Katapult | A zone whose sites are all on the WILDYE firewall or direct can have its DNS answered by Katapult instead of Cloudflare, taking Cloudflare out of the path. Records are copied and checked against Katapult's nameservers first, written to both until the registrar changes, and the move finishes by itself. See [docs/DNS-KATAPULT.md](docs/DNS-KATAPULT.md) |
| Automatic Under Attack mode | When a zone's sites see a traffic surge, struggle under raised traffic, or many addresses attack at once, the zone switches to Cloudflare's *I'm Under Attack!* and administrators are emailed; it switches back once calm. See [docs/CLOUDFLARE.md](docs/CLOUDFLARE.md#automatic-im-under-attack-mode) |
| Server moves | `installer/migrate.sh` moves the control server and its sites to a new server: backups first, a few minutes read-only, every site checked on the new server before DNS switches. See [docs/MIGRATION.md](docs/MIGRATION.md) |
| Security | Per-zone Cloudflare rules (IP blocklist, exploit-probe blocking, login rate limiting, country block/challenge, empty-UA challenge, security level, Bot Fight Mode). An admin Firewall page manages edge bans. fail2ban bans brute force and scanners at Cloudflare and SSH attackers locally. Every server runs chrony, auditd, AIDE file integrity checks and ClamAV scans of sites' files. Suricata on each server watches its traffic for intruders' tools, mining and reverse shells. A sentinel on each server raises an alert when site PHP starts a program or someone runs a destructive command. Decoy credentials beside every site catch anyone who reads its files, and logs leave every server as they're written, to hourly archives kept for a year. One button freezes a site or isolates a server (automatically for a web shell or repeated destructive commands); addresses seen across many sites are banned platform-wide, with bans that double for repeat visitors; the panel can be limited to your addresses or put behind Cloudflare Access (see [docs/OPERATIONS.md](docs/OPERATIONS.md#cloudflare-access-in-front-of-the-panel-optional)). A security checkup and scheduled vulnerability scans (packages, Composer dependencies, network) report what needs fixing. See [docs/INCIDENT-RESPONSE.md](docs/INCIDENT-RESPONSE.md) |
| Customers & team | Built for a fully managed service: admins (the **Team**) run the panel and provision everything for **Customers**. Customer records hold company, contact details and internal notes, and own their sites, zones and databases. They can't sign in unless you switch on portal access (with optional plan limits that never block admins), and can be made **view only** for transparency. A site can be moved to another customer with its staging copies, databases and DNS zone (see [docs/OPERATIONS.md](docs/OPERATIONS.md#customers-ownership-and-view-only-access)). Login throttling and an audit log |
| App & biometrics | Installs as an app (PWA) on phones, tablets and desktops. Signs in with Face ID, Touch ID, a fingerprint or Windows Hello through passkeys, and stores nothing sensitive on the device. See [docs/OPERATIONS.md](docs/OPERATIONS.md#the-app-and-biometric-sign-in) |
| Sign-in security | **Passkeys** (Face ID, Touch ID, Windows Hello, phone or security key) for passwordless sign-in or as a second factor, and TOTP authenticator apps with QR setup. **Admins must have a second factor** before they can use the panel. Sensitive changes ask for it again, and sessions end after 12 hours and only work in the browser that signed in. Lockout recovery: `mh reset-2fa <email>` |
| Git deployments | Deploy keys, atomic releases built on every server and switched together, build and release (migration) commands, shared paths, instant rollback, deploy on push (GitHub/GitLab). See [docs/APPLICATIONS.md](docs/APPLICATIONS.md) |
| Code checks | Each deploy is checked before any of it runs: PHP syntax with the site's version, `composer.json`/lock, and committed secrets (keys, tokens, `.env`) stop the deploy; our own OWASP Top 10 scanner reports SQL built from variables, shell calls, `eval`, database access without PDO, unsafe `unserialize`, request data reaching files or URLs and more. Each server compares its live code with the deploy hourly: a PHP file changed outside a deploy is a critical alert. See [docs/CODE-CHECKS.md](docs/CODE-CHECKS.md) |
| Application services | Queue workers kept running by Supervisor, a scheduler that never runs twice, a private password-protected Redis per site, replicated with automatic failover across a site's servers |
| Environments | Per-site variables, with secrets sealed so the panel can't read them back; staging copies on their own password-protected hostname |
| WordPress | WordPress and WooCommerce, new, moved in or adopted, plain or Bedrock. Code changes only from the panel (WP-CLI as the site user): wp-admin can't add or edit plugins, themes or WordPress, `wp-config.php` sits outside the web root owned by root, and the PHP lock runs only what was installed. Plugins, themes, users and updates from the panel, a daily check of every file against WordPress.org, WordPress firewall rules, email through GhostParse, and **New salts** to sign everyone out. See [docs/WORDPRESS.md](docs/WORDPRESS.md) |
| Email | Customers manage their GhostParse email (domains and DNS records, addresses, API keys, receiving, delivery log, DMARC) under **Email**, and admins run GhostParse's operator console as **Email ops**, including clearing out unused accounts and handing accounts to ManageHost billing (calls and large meetings billed by the minute, docs/BILLING.md). See [docs/EMAIL.md](docs/EMAIL.md) |
| GhostParse Desk | Deploy [GhostParse Desk](docs/DESK.md) from git with one preset (private files blocked, settings and Files kept outside releases, scheduler, WAF exclusions), and move a live Desk from another server with `mh desk import` |
| Console | Administrators run `php`, `composer` and `artisan` commands for a site, as the site user with its PHP version, from the panel or `mh site-run`, with live output |
| Logs & metrics | Customers see their own logs (web, PHP, workers, scheduler) and per-minute metrics: traffic, errors, response times, CPU, memory, disk |
| Servers & HA | Customers' own servers and sites served from several servers behind Cloudflare Load Balancing or DNS. Nodes hold no Cloudflare credentials and reach the database through row-filtered views over TLS. See [docs/CLUSTER.md](docs/CLUSTER.md) |
| Database HA | Primary + standby MySQL clusters: clone-seeded GTID replication over TLS, lossless switchover, automatic failover with lease fencing and automatic rejoin, and a local endpoint on every server so apps never change `DB_HOST`. See [docs/DATABASE-HA.md](docs/DATABASE-HA.md) |
| Autoscaling | Busy sites grow onto shared pool servers (requests, CPU or response-time thresholds) and shrink back when quiet; each new server is fully deployed before it takes traffic. With a **warm standby** the site is kept deployed on one more server out of rotation, so scaling out takes seconds. See [docs/AUTOSCALING.md](docs/AUTOSCALING.md) and [docs/STORAGE.md](docs/STORAGE.md): shared uploads on NFS network storage (e.g. Krystal File Storage, `root_squash` supported) with fixed per-site user IDs |
| Cloud servers | With Katapult (Krystal Cloud), autoscaling creates 4 GB pool servers when the pool is full; each one installs and enrols itself with a single-use token and joins the pool. Empty ones are shut down, then started, updated and health-checked again when needed (deleted after 30 days stopped). See [docs/KATAPULT.md](docs/KATAPULT.md) |
| Automatic recovery | When a server fails (silent for 10 minutes and not answering on the network), its sites leave its rotation; a site served only from it moves to a spare server (the customer's own, a shared host, a pool server or a new one at Katapult), with its databases restored from the latest backup plus shipped binary logs, its files from backup or network storage, and its live commit deployed. A server that comes back is cleared of the sites moved off it. See [docs/RECOVERY.md](docs/RECOVERY.md) |
| Alerts | Administrators are emailed through GhostParse when a server goes offline, a disk fills, storage or the WAF fails, a database or Redis fails over, replication breaks, or a job, backup or cloud server fails; one digest at a time, reminders while problems last, a note when they clear. See [docs/ALERTS.md](docs/ALERTS.md) |
| Errors and endpoints | Each site's PHP error log and Laravel's logs are grouped into issues (first and last seen, count, the page that failed, stack trace, the release it appeared in) with resolve and ignore, and alerts for new errors, errors that come back and spikes. The Metrics tab shows the slowest and busiest routes and those with most server errors, with time spent in PHP. See [docs/ERRORS.md](docs/ERRORS.md) |
| Deploy guard | Each release is watched for ten minutes; one that clearly raises server errors, slows responses or brings new errors is rolled back automatically (or flagged). See [docs/ERRORS.md](docs/ERRORS.md#deploy-guard) |
| Tracing | OpenTelemetry traces from the app's official SDK, collected on each server with no agent to run: every error and slow trace kept, plus a sample, shown as a waterfall of database queries, outside calls and code, with secrets taken out. See [docs/TRACING.md](docs/TRACING.md) |
| Slow queries | MySQL's slow log, grouped by query shape per site, with calls, time and rows read, and a hint where an index is likely missing. See [docs/ERRORS.md](docs/ERRORS.md#slow-database-queries) |
| Background jobs | Each server checks its sites' scheduler, queue workers and Laravel's queue tables every minute, with alerts when the scheduler stops, workers stay down, jobs pile up or many fail. See [docs/APPLICATIONS.md](docs/APPLICATIONS.md#background-jobs) |
| Package audit | Composer and npm lockfiles (after each deploy and daily) and WordPress core, plugins and themes checked against OSV and Wordfence, on the site's Packages tab and in the monthly report. See [docs/PACKAGES.md](docs/PACKAGES.md) |
| Staging data | Copy production's databases into staging with personal data replaced (emails, names, phones, addresses, tokens, passwords), plus your own rules. See [docs/APPLICATIONS.md](docs/APPLICATIONS.md#staging-data) |
| Capacity | Daily disk, memory, CPU, site and database sizes with a 30-day trend: "disk 90% full in about 23 days", alerted ahead of time. See [docs/CAPACITY.md](docs/CAPACITY.md) |
| Monthly reports | Each customer is emailed a plain-language report on the 1st, which they can forward to their clients: threats stopped, attacks held off, requests served, backups, updates and the protections that are always on. It's also under Reports in the panel, printable to PDF. See [docs/REPORTS.md](docs/REPORTS.md) |
| Billing | Customers billed through Stripe: one subscription per customer with their plan, add-ons (autoscaling, warm standby, frequent backups, extended retention and admin-set extras) kept in step with their sites and prorated, burst server-hours metered daily, 20% UK VAT, Bacs Direct Debit (cards as fallback). Customers switch add-ons on themselves with the price shown first, see burst hours and invoices, and manage payment details in Stripe's portal; failed payments follow a 7/14-day grace that never touches security. See [docs/BILLING.md](docs/BILLING.md) |
| Patch management | Update checks, security or full patching in a weekly window per server, automatic reboots, rolling patches that move traffic away from a server first |
| Ops | Activity log with live job output, a server health dashboard, weekly refresh of Cloudflare IP ranges, a firewall that lets only Cloudflare reach 80/443 |

## Install

On a fresh **Ubuntu 26.04 LTS** server (recommended; 24.04 and 22.04 also work) with a public IPv4 address. Use 26.04 for post-quantum TLS: its OpenSSL 3.5 lets nginx offer X25519MLKEM768 to Cloudflare. PHP comes from Ondřej Surý's packages: packages.sury.org on 26.04 (PHP 8.0–8.6), the ondrej/php PPA on 24.04 and 22.04. To move an existing platform to a new server, see [docs/MIGRATION.md](docs/MIGRATION.md).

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

The installer sets up Nginx (Ubuntu's, or the ondrej PPA with `--nginx-ppa`), PHP 8.5/8.4/8.3, Percona Server 8.4 LTS, the panel and the provisioning worker, plus SFTP, fail2ban, the web application firewall (ModSecurity + OWASP CRS), chrony, auditd, AIDE, ClamAV, Suricata and the backup timer. It then issues the panel's own Origin CA certificate, locks the firewall down to Cloudflare, and prints the admin password and the **backup encryption key** (store it somewhere safe). Run `install.sh --help` for all options.

## Repository layout

```
installer/          install.sh, update.sh, lib.sh (shared) and the system config templates (nginx, PHP-FPM,
                    Percona and its binary logs, ModSecurity, fail2ban, auditd, Suricata, systemd)
panel/
  bin/mh            CLI: migrate, create-admin, worker, panel-ssl, cloudflare-ips, check
  public/           web root (front controller and assets)
  src/Core/         router, request/response, sessions, CSRF, auth, TOTP, validation
  src/Cloudflare/   Cloudflare API v4 client (zones, DNS, settings, Origin CA, AOP)
  src/Controllers/  panel pages
  src/Services/     job queue and site/database/DNS logic (unprivileged side)
  src/Provisioning/ root worker: control plane (Cloudflare, certificates, deploys, HA, patching)
                    and node agent (sites, releases, workers, Redis, .env, metrics, logs)
  src/Nodes/        node keys and sealed secrets, per-node database access, joining
  src/Backup/       S3 client (SigV4, multipart), streaming encryption, backup/restore
  src/Security/     Cloudflare WAF rules per zone, platform-wide IP bans, the sentinel, decoy credentials, log shipping,
                    PHP and code locks, containment, network IDS alerts, Cloudflare Access, the security checkup
  templates/        nginx vhost and PHP-FPM pool templates
  views/            UI templates
  migrations/       panel database schema
  tests/            unit and integration tests
docs/               architecture, Cloudflare, operations, applications, servers and HA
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
