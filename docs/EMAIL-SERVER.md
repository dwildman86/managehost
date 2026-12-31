# API email servers (GhostParse) in ManageHost

Since v0.76.0 the GhostParse server can be listed under **Servers** as an
*API email server*. The panel then watches it, patches it, installs GhostParse
releases on it and collects its logs. Sites and database clusters are never
placed on it. Vulnerability scans, CIS scans and server backups leave it out
(from 0.103.1): its agent doesn't run those jobs, and its packages are already
watched by patching.

## What runs on the email server

One root service, `managehost-email-agent` (`mh email-agent`), installed by
`installer/email-agent.sh`. It adds PHP's command line and nothing that
listens. It does **not** install or rewrite Nginx, MySQL, Postfix, ufw or
fail2ban: GhostParse's own installer set those up and keeps them, so adding
the agent can't take mail down.

Every 5 seconds it sends load, CPU, memory and disk (the same charts as any
server). Every minute it checks:

| Check | How |
| --- | --- |
| GhostParse | `GET http://127.0.0.1:<HTTP_PORT>/health` (port from the app's `.env`; nothing else is read from it) |
| Release | `RELEASE` and `package.json` in the app folder |
| Services | emailparser, nginx, mysql, postfix, fail2ban, ufw, rspamd, ClamAV, the meetings/voice units, chrony, auditd (ones not installed are left out) |
| MySQL | `mysqladmin status` and data size |
| Nginx | `nginx -t` |
| Firewall | `ufw status` (rules shown in the panel) and fail2ban jails |
| Mail queue | `postqueue -j` (total and deferred) |

Alerts: GhostParse not answering, emailparser/nginx/mysql/postfix stopped,
MySQL not answering, an Nginx configuration error, the firewall switched off,
100+ deferred messages, and the usual offline / disk / failed-service / logs
stopped alerts.

## Logs

The agent ships, as they are written: mail.log, Nginx access and error,
MySQL errors, auth, fail2ban, ufw, Rspamd, ClamAV, audit, and GhostParse's
journal (emailparser and its companion units). They're kept on the control
server and archived hourly like every server's logs. Read them at
**Servers → (server) → Logs** (up to 24 hours, filter by log and text; this page
works for every server) or `mh logs fetch` for longer ranges.

## Adding it

In place, with one command on the email server. Mail keeps flowing: GhostParse, Postfix, Nginx and MySQL aren't restarted or changed.

1. On the control server: `sudo mh email agent mail1 --ipv4=<public IPv4> [--ipv6=…]`
   (or Servers → Add a server → Type: API email server, which shows the command). For an email server already listed under Servers, the name alone is enough: `sudo mh email agent mail1`.
   A server with several addresses: list them all, comma-separated, main address first: `--ipv4=185.0.2.10,185.0.2.11 --ipv6=2001:db8::10,2001:db8::11`. The server may then send from any of them: enrolment and the control database let each one in.
2. It prints one command to run on the email server: `curl -fsS https://<panel>/enrol/<id>/<token>/agent | sudo bash`. It works once, only from that server's address, for 24 hours, and approves itself.
3. The email server's firewall must let it reach the control server's MySQL (3306), as for any node.
   If GhostParse isn't found by itself, set `email.app_dir` in `/etc/managehost/config.php` on it afterwards.

By hand instead: `sudo mh node add --kind=email …` on control, then `sudo bash installer/email-agent.sh --join=<bundle>` from a copy of ManageHost on the email server, then approve the key it prints.

Administrators' own logins (Account → Server login) reach the email server too: an `mh-admins` account with keys only and sudo, nothing else on the server changed. If GhostParse's SSH setup limits who may sign in (`AllowUsers` or `AllowGroups` in sshd), add `mh-admins` there first.

To update the agent to control's version, after updating control: run `sudo mh email agent <name> --update` on control, then the one-line `curl … | sudo bash` it prints on the email server. Only the agent restarts; mail keeps flowing.

## Installing GhostParse releases

1. Build the package: `sh deploy/package.sh <outdir>` in the GhostParse repo.
2. On the server's page, **GhostParse releases → Upload** the `.tar.gz`, pasting the
   checksum from its `.sha256` file. It uploads in 1 MB pieces; the last 5 are kept.
3. **Install**. The server rebuilds the package from the control database, checks it
   against the checksum, unpacks it into a root-only folder and runs the package's own
   `deploy/update.sh` (never the copy in the app folder) with `GHOSTPARSE_APP_DIR`.
   That backs up the current code and keeps `.env` and `node_modules`.
4. If `/health` isn't OK within two minutes, the backup it just made is installed
   again and the install shows **Rolled back**. Output is on the page.

Mail keeps arriving during the restart: senders retry anything refused for a moment.

## OS updates

The usual patching card. Reboots are off by default on email servers: tick
"Reboot when an update requires it" only if a minute or two without inbound
mail in the patch window is fine.

## Restarts

GhostParse, Nginx, Postfix, Rspamd, ClamAV, fail2ban and the meetings/voice
units can be restarted from the page; Nginx reload runs only if `nginx -t`
passes. MySQL is never restarted from the panel.
