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
/home/sites/mh_site42/            owner mh_site42, group www-data, mode 0750
├── public/                       document root
├── logs/                         access.log, nginx-error.log, php-error.log, php-slow.log
└── tmp/                          0700, upload tmp + sessions
/etc/php/8.5/fpm/pool.d/managehost-mh_site42.conf
/etc/nginx/managehost/sites/example.com.conf
/etc/managehost/ssl/example.com.{crt,key}
```

- Nginx (`www-data`) can read every site. Site users aren't in `www-data`, so they can't read each other's files.
- Each pool sets `open_basedir` to the site home and turns off `exec`, `shell_exec`, `proc_open` and similar functions.
- The pool uses `pm = ondemand`, so idle sites use no PHP workers.

## Request path and origin protection

1. A visitor resolves `example.com` to Cloudflare (proxied record) and gets Cloudflare's edge certificate.
2. Cloudflare connects to the origin in *Full (strict)* mode. It validates the site's **Origin CA certificate** and presents Cloudflare's **origin-pull client certificate**.
3. Nginx rejects the handshake unless that client certificate is presented (`ssl_verify_client on`). Unknown SNI names are refused outright (`ssl_reject_handshake`).
4. UFW only accepts ports 80/443 from Cloudflare's published IP ranges. A weekly timer refreshes those ranges and nginx's `set_real_ip_from` list, so `REMOTE_ADDR` is the visitor's real IP (taken from `CF-Connecting-IP`).

## Job lifecycle

`queued → running → done | failed`. Cloudflare errors that look transient (network, HTTP 429, HTTP 5xx) are retried up to 3 times with backoff. Validation errors fail immediately with the reason in the job log, and the site's `status_message` is shown on its page. Jobs left `running` by a crashed worker are recovered when the worker starts. Every provisioning step is idempotent, so *Retry provisioning* re-runs `site.create` safely.

## Panel security

- Passwords are hashed with Argon2id. Login attempts are throttled per email and per IP. Users can opt in to TOTP 2FA (RFC 6238).
- Sessions use the `Secure`, `HttpOnly` and `SameSite=Lax` cookie flags, strict mode, an idle timeout and a new ID on login.
- Every POST requires a CSRF token. A strict CSP (`script-src 'self'`, no inline scripts or styles), HSTS and `frame-ancestors 'none'` are set.
- Ownership checks return 404 for both missing and forbidden rows, so resource IDs can't be probed.
- An audit log records sign-ins and every change.

## Scaling beyond one server

The job queue is the seam for adding servers. A `servers` table and a `server_id` on sites and databases would let a worker on each node claim only its own jobs (`FOR UPDATE SKIP LOCKED` already supports several workers). Percona could then move to a dedicated node, with customer DB users created for the web nodes' private addresses.
