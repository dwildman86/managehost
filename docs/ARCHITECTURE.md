# Architecture

## Components

| Component | Runs as | Role |
| --- | --- | --- |
| **Control panel** (`panel/public`) | `managehost` (PHP-FPM pool, PHP 8.5) | UI, auth, validation, writes jobs, calls the Cloudflare API for DNS |
| **Provisioning worker** (`mh worker`, `managehost-worker.service`) | `root` | Executes jobs: Linux users, FPM pools, nginx vhosts, certificates, Percona databases |
| **Nginx** | `www-data` | TLS from Cloudflare (Origin CA certificate plus client-certificate check), static files, FastCGI to each site's pool |
| **PHP-FPM** | one pool per site, running as `mh_site<ID>` | Runs customer code, isolated per site |
| **Percona Server 8.4** | `mysql` | Panel database (`managehost`) and customer databases (`u<user>_<name>`) |
| **Cloudflare** | — | DNS, proxy and WAF, Universal SSL at the edge, Origin CA, Authenticated Origin Pulls |

## Accounts

The panel is operated by **administrators**, who create and manage everything for customers. A **customer** account is a record (company, contact, internal notes) that owns sites, DNS zones and databases. By default it can't sign in (`portal_access = 0`).

The customer role and its restrictions are kept intact for a possible future self-service offering. Switching on portal access lets a customer sign in and see only their own resources: ownership checks return 404, shell access stays admin-only, and plan limits apply. Limits are checked against the *acting* user, so an admin provisioning for a customer is never blocked. A database linked to a site always belongs to that site's customer.

## Privilege separation

The web-facing panel never runs anything as root. Every change to the system follows this path:

```
browser ─▶ panel (validates input, checks ownership) ─▶ INSERT INTO jobs ─▶ worker (re-validates) ─▶ system
```

- The `jobs` table is the only interface between the two. Payloads hold IDs, not paths or commands.
- The worker re-loads each row from the database and re-validates every value (`Validator::domain`, `systemUser`, `dbIdentifier`, `phpVersion`) before using it.
- Commands are run with `proc_open` and **argument arrays**, never through a shell.
- Config templates refuse any value that contains whitespace, `;`, braces, quotes, `$` or `#` (`Templates::render`). Nginx and FPM configs are validated (`nginx -t`, `php-fpmX.Y -t`) and rolled back on failure, so one bad site can't take down the others.
- MySQL root is reachable only over the local socket via `auth_socket`, which means only the root worker can use it. The panel's own DB user has rights on the `managehost` schema only.
- One-time database passwords are scrubbed from job payloads once the job finishes or fails.

## Site layout

```
/home/sites/mh_site42/            root:root 0755 — the SFTP chroot (sshd requires it to be root-owned)
├── public/                       mh_site42:www-data 2750 — document root (setgid keeps new files readable by nginx)
├── logs/                         mh_site42:www-data 0750 — access.log, nginx-error.log, php-error.log, php-slow.log
└── tmp/                          mh_site42 0700 — upload tmp + sessions
/etc/ssh/managehost_keys/mh_site42   root-owned authorized keys (the site user cannot edit it)
/etc/php/8.5/fpm/pool.d/managehost-mh_site42.conf
/etc/nginx/managehost/sites/example.com.conf
/etc/managehost/ssl/example.com.{crt,key}
```

- Nginx (`www-data`) can read every site. Site users aren't in `www-data`, so they can't read each other's files.
- **SFTP:** members of `mh-sftp` are chrooted to their site home by sshd (`ForceCommand internal-sftp -u 0022 -d /public`; uploads are readable by nginx, and the site's `2750`/`0700` folders keep other users out), with no shell or tunnels. **Shell:** members of `mh-ssh` (an admin enables this per site) get `/bin/bash` as the site user and still can't read other sites. Suspending a site switches its access off.
- **Passwords** for SFTP are generated in the panel and hashed there (SHA-512 crypt). Only the hash travels in the job, and it's scrubbed from the job once applied.
- Each pool sets `open_basedir` to the site home and turns off `exec`, `shell_exec`, `proc_open` and similar functions. It also turns off `putenv`, `mail()` command injection helpers (`imap_open`), the `pcntl`/`posix` process functions and FFI, because these can be used to start a shell anyway (for example `putenv('LD_PRELOAD=…')` followed by `mail()`).
- The pool uses `pm = ondemand`, so idle sites use no PHP workers.

## Request path and origin protection

1. A visitor resolves `example.com` to Cloudflare (proxied record) and gets Cloudflare's edge certificate.
2. Cloudflare connects to the origin in *Full (strict)* mode. It validates the site's **Origin CA certificate** and presents Cloudflare's **origin-pull client certificate**.
3. Nginx rejects the handshake unless that client certificate is presented (`ssl_verify_client on`). Unknown SNI names are refused outright (`ssl_reject_handshake`).
4. UFW only accepts ports 80/443 from Cloudflare's published IP ranges. A weekly timer refreshes those ranges and nginx's `set_real_ip_from` list, so `REMOTE_ADDR` is the visitor's real IP (taken from `CF-Connecting-IP`).

## Backups

`managehost-backup.timer` runs `mh backup run` hourly and does what is due: each site's daily full backup (on its primary server only), and for sites on the frequent schedule a full backup every 6 hours and a databases-only one every other hour; the server at the daily hour; then retention. *Back up now* and *Restore* in the panel run the same code through the worker.

```
site:   tar public/ + mysqldump of linked DBs + manifest.json ─┐
server: mysqldump of every DB (incl. panel) + config tarball ───┴─▶ tar ─▶ encrypt (libsodium secretstream) ─▶ S3 PUT / multipart
```

- **Encryption** is XChaCha20-Poly1305 in 1 MiB authenticated chunks, so truncation or tampering is detected on restore. The key lives in `/etc/managehost/secrets.php` (mode 0600, root only), along with the S3 credentials. The panel's web process can't read either.
- **Restore** downloads and decrypts the archive, checks the manifest belongs to the site, extracts into a staging directory, and swaps `public/` in atomically. Databases are only restored if they still belong to the site's owner.
- **Retention** keeps one backup a day for `backups.retention_days` (plus 12 weekly and 12 monthly with extended retention), databases-only backups for 48 hours and frequent full backups for 7 days, and always the newest successful one per site and for the server.

## Billing

With `billing.enabled`, customers are billed through Stripe (docs/BILLING.md). The panel works out each customer's subscription items from their plan, their sites' settings and admin-set extras, and pushes them to Stripe whenever something changes (prorated). The control worker counts burst server-minutes every minute and sends each finished day to a Stripe meter. Stripe's signed webhooks (`/hooks/stripe`) bring back subscription and payment status. The restricted Stripe key is in `config.php`, because the web process needs it for price previews, Checkout and the Customer Portal; it carries no refund or payout permissions.

## Attack mitigation pipeline

```
nginx access logs (real visitor IP via CF-Connecting-IP) ┐
panel failed sign-ins (/var/log/managehost/panel-auth.log) ├─▶ fail2ban ─▶ mh firewall ban ─▶ Cloudflare IP list ─▶ blocked at the edge on every zone
sshd auth failures ─────────────────────────────────────────▶ fail2ban ─▶ local nftables ban (SSH isn't proxied)
ModSecurity audit log (every server) ─▶ agent ─▶ waf_events ─▶ control: 20 blocks in 10 min ─▶ Cloudflare IP list (1 hour)
```

- Web jails can't ban in the local firewall, because the connecting IP is always a Cloudflare edge. They use the `managehost-cloudflare` action instead.
- Bans carry the jail's bantime as a TTL. fail2ban's unban, or the worker's once-a-minute expiry sweep, removes them. A manual ban by an admin is never lifted by fail2ban.
- The ban CLI refuses to ban private ranges, the server's own addresses, Cloudflare's ranges and `firewall.allowlist`.

## Job lifecycle

`queued → running → done | failed`. Cloudflare errors that look transient (network, HTTP 429, HTTP 5xx) are retried up to 3 times with backoff. Validation errors fail immediately with the reason in the job log, and the site's `status_message` is shown on its page. Jobs left `running` by a crashed worker are recovered when the worker starts. Every provisioning step is idempotent, so *Retry provisioning* re-runs `site.create` safely.

## Panel navigation (since v0.71.0)

The menus come from one place, `panel/src/Core/Navigation.php`, so the sidebar, the phone tab bar and the search all list the same pages and follow the same rules about who sees what.

- **Sidebar:** pages in groups (Hosting, Email, Security, Business, Platform). Admin-only groups and links never reach customers, and features that are switched off (Email, Desk, Email ops, Billing) drop out.
- **Search:** press ⌘K (Ctrl K on Windows and Linux) or `/`, or use the search box at the top of the sidebar. Type part of a page name, use the arrow keys, press Enter.
- **Site pages:** five sections (Overview, Deploy, Observe, Protect, Configure), then the pages in that section. Console, Incident, Desk cloud and Domains are admin-only, as before.
- **Phone:** a tab bar along the bottom with four places and More, which opens the full menu. The menu follows your finger and can be swiped away.
- **Look:** the accent colour is the website's green. Bars and menus are see-through and blur what scrolls beneath them. Turn on Reduce transparency, Increase contrast or Reduce motion in the device's settings and the panel uses solid surfaces, stronger edges or no movement.

## Dashboard (since v0.72.0)

The dashboard opens with what needs someone, then four figures, then sites and activity. Figures come from `panel/src/Reports/Dashboard.php`. Admins see the whole platform; customers see only their own sites and zones.

- **Needs you:** open critical and warning alerts (admins only), sites in trouble, jobs that failed today, and active sites with no backup from the last 26 hours. When there is nothing, it says "All systems normal".
- **Attacks stopped · 7 days:** counted the same way as the website counter: edge blocks and unsolved challenges, plus firewall and probe-monitor blocks. The arrow compares with the 7 days before.
- **Served without errors · 7 days:** the share of requests that didn't get a 5xx, with one bar per day (green 99.9% or more, amber 99% or more, red below).
- **Backups:** active sites with a finished backup in the last 26 hours.
- **Customers** (admins) or **Databases and DNS** (customers).
- **Sites:** a health dot, the live release, and the 95th-percentile response time over the last hour. The dot is red at 5% server errors, amber at 1% or a p95 of 1.5 s or more (once a site has had 20 requests that hour).
- **Activity:** deploys and roll-backs, finished and failed jobs, and (admins) alerts opening and clearing.

The greeting uses `app.timezone`.

## Confirmation sheets (since v0.73.0)

Anything risky asks in a sheet rather than the browser's own pop-up. On a phone the sheet rises from the bottom and can be swiped away; on a wider screen it's a card in the middle. Escape, Cancel or tapping the dimmed page cancels and sends nothing.

For page authors, add these to a `<form>`, or to the button that submits it:

- `data-confirm="Question? Explanation."` is the only required one. The question becomes the heading and the rest the line under it.
- `data-confirm-action` sets the confirm button's label. By default it reuses the pressed button's label and icon.
- `data-confirm-tone="danger"` makes the button red. Buttons with `btn-danger` or `danger` already get this.
- `data-confirm-type="name"` makes the person type the name before the button works. The typed value is sent as `confirm`. Keep the form's own `<input name="confirm" … data-confirm-inline>` so the form still works without JavaScript; the sheet hides it. Deleting a site, dropping a database and dissolving a database cluster use this.
- `<template data-confirm-body>` inside the form adds extra content to the sheet. Roll back uses it to show the release you're leaving and the one you're going back to.

Scripts can ask the same way: `await window.mhConfirm({ title, detail, action, tone })`.

## Panel security

- Passwords are hashed with Argon2id. Login attempts are throttled per email and per IP.
- **Second factor:** TOTP (RFC 6238) and **passkeys** (WebAuthn, implemented in `src/Core/WebAuthn.php` with no dependencies). Administrators must have at least one (`security.require_2fa_for_admins`, default on). Until they do, every route except the Account page redirects there. Customers can opt in (`security.require_2fa_for_customers`).
- **Passkeys** require user verification (biometric or PIN), so a passkey sign-in counts as two factors and skips the code prompt. The checks are: challenge (single use, expires after 5 minutes), origin and RP ID (the panel domain, so passkeys can't be phished from look-alike sites), signature (ES256/RS256), and the signature counter (detects cloned authenticators; synced passkeys report 0). Attestation is not required. The user handle is a random value, not the email or ID.
- Sessions use the `Secure`, `HttpOnly` and `SameSite=Lax` cookie flags, strict mode, an idle timeout and a new ID on login.
- Every POST requires a CSRF token. A strict CSP (`script-src 'self'`, no inline scripts or styles), HSTS and `frame-ancestors 'none'` are set.
- Ownership checks return 404 for both missing and forbidden rows, so resource IDs can't be probed.
- An audit log records sign-ins and every change.

## Several servers

The job queue routes work by `server_id`:

- `NULL` means control-plane work: Cloudflare, certificates and orchestration.
- `N` means work for node `N`: anything that changes that server.

Each node runs the same worker as an agent and claims only its own jobs, through a database account restricted to row-filtered views. Operations that span servers fan out with a barrier: deploys build everywhere, then switch everywhere. Follow-up jobs are released by the control server once every child has succeeded, and failure jobs run if any child fails. Secrets travel sealed to each node's key. See [CLUSTER.md](CLUSTER.md).
