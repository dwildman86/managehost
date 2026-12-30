# Launch checklist

The website shows the launch date as Monday 1 February 2027. This page lists what was reviewed in the code before launch, and what to check on the live servers. Code can't check the live servers for you, so those checks are listed with the command to run.

## Reviewed in the code (December 2026)

Everything reachable from the internet without signing in:

| Entry point | How it's protected |
| --- | --- |
| Sign-in, sign-up (`/login`, `/signup`) | Cloudflare Access in front of the panel for staff; customers use their own address, which answers customer pages only (OPERATIONS.md); every sign-up is approved by an admin; the browser check (`HumanCheck`); the CSRF token; a lockout after repeated failures per email and per address; breached-password checks; the panel access gate for staff |
| Two-factor and passkeys (`/login/2fa`, `/webauthn/login*`) | Only after a password (or a passkey challenge from this session); attempt limits; single-use challenges |
| Git deploy webhook (`/hooks/deploy/{id}`) | HMAC-SHA256 with the site's own secret (GitHub, or ManageHost's header), or GitLab's token, compared in constant time; 1 MB limit |
| Stripe webhook (`/hooks/stripe`) | Stripe's signature, with a 5-minute window; events recorded once |
| Card blocklist (`/hooks/blocked-cards`) | HMAC with a timestamp; 4 KB limit |
| Decoy-mail hook (`/hooks/decoy-mail/{secret}`) | A secret of 24+ characters in the path, compared in constant time |
| Edge API (`/edge/v1/*`) | HMAC per edge server over method, path, time and body; 5 minutes' clock skew allowed |
| Server and edge enrolment (`/enrol/*`) | Single-use tokens (stored hashed), expiry, and only from the new server's own address |
| SQL import downloads, export uploads | 48-character tokens (stored hashed), only from the database's own server |
| Public attack figures (`/public/attack-*`) | Rounded totals only; cached |
| Website contact form | The browser check (signed puzzles, used once); a hidden field; an hourly limit per address; no header injection (names lose line breaks, the address is validated, the subject is encoded) |

Signed-in customers: each of the 100 customer routes that takes an id was checked. Each one loads the record through `Access::site`/`Access::database`, or by the signed-in account (`user_id = ?`). Email and phone settings go to GhostParse under the customer's own account, so GhostParse refuses anyone else's. One customer can't reach another's data by changing an id.

Also checked:
- Security headers on every panel page: a strict CSP with no inline scripts, HSTS, `frame-ancestors 'none'` and `no-store`.
- Session cookies: Secure, HttpOnly and SameSite=Lax, renewed at sign-in.
- Debug mode is off by default, and dotfiles (`.env`, `.git`) are never served.
- No secrets are committed.

Fixed during the review:
- The back-redirect after a form error accepted a backslash path (`/\evil.example`), which browsers follow to another site. Refused now.
- The panel's browser check now holds at most 20 open puzzles per address, so reloading the sign-in page in a loop can't fill its table.

## Check on the live servers before launch

Run these on the control server:

1. `sudo mh self-update` to 0.95.0 or later, then `sudo mh health`. Every line should be `ok`.
2. `sudo mh check`: the database, PHP, nginx and the workers.
3. `sudo mh security cis-scan`, then **Security → CIS** in the panel. Fix anything new that fails.
4. Edge servers: both should show healthy and in DNS on **Edge servers**, each in security group `sg_ULbidAC51vNqLHge`, and on the current build. Check that the older edges have `/etc/wildye-firewall-update.pub` (see EDGE.md) or have been rebuilt.
5. Billing:
   - Stripe live keys and the live webhook's signing secret are in config, with `billing.enabled` true.
   - Send a test event from Stripe's dashboard and check that it's received.
   - Make one real card sign-up and cancel it.
6. Sign-up and the contact form, from a phone on mobile data:
   - The button turns on within a second or two, and sending works.
   - With JavaScript off, the form says why it can't be sent.
7. Backups:
   - On **Backups**, every site has a recent backup.
   - One restore test has been marked "works".
   - The locked offsite copy is up to date.
8. Alerts:
   - Send a test alert from **Account → Notifications**, by email and push.
   - Check the dead-man's switch has had a ping in the last hour.
9. Email: SPF, DKIM and DMARC pass for the domains alerts and sign-up emails are sent from (send one to a Gmail address and read "Show original").
10. Admins: every admin has two passkeys, or a passkey and an authenticator app. Cloudflare Access is on (done 29 December 2026): its **Admins** policy lists only current administrators, the machine-paths application bypasses exactly the seven paths in OPERATIONS.md (`imports/*/download`, not `imports/*`), and **Security checkup** shows *The panel is behind Cloudflare Access*.
11. Shared hosting (docs/KATAPULT.md, Fair shares on a shared host), on each shared host:
    - `sudo mh quotas status`, then `sudo mh quotas enable`, then `status` again: it should say quotas are on.
    - `systemctl list-units 'mh-site-*.slice'` lists a slice for each site with workers or a scheduler.
    - `sudo nft list table inet managehost_smtp` shows the port 25 rule, and `/usr/sbin/sendmail` is the ManageHost relay (`head -2 /usr/sbin/sendmail`).
    - From a test site, send one email with PHP's `mail()` and check its `logs/mail.log`.
12. Abuse and non-payment:
    - `abuse@wildye.co.uk` exists and reaches whoever is on call (docs/ABUSE.md).
    - Existing customers have been told about the new terms (clauses 6.4, 7.7 and 8.3 changed on 30 December 2026).
13. Integration tests: the full suite passes apart from the three known failures, which also fail on main: network storage, the GhostParse Desk preset, and self-service sign-up. They need servers the test container doesn't have. Run self-service sign-up once by hand (step 5) instead.
