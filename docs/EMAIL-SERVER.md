# API email servers (GhostParse) in ManageHost

Since v0.76.0 the GhostParse server can be listed under **Servers** as an
*API email server*. The panel then watches it, patches it, installs GhostParse
releases on it and collects its logs. Sites and database clusters are never
placed on it.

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

1. On the control server: `sudo mh node add --kind=email --name=mail1 --ipv4=<public IPv4> [--private-ip=…]`
   (or Servers → Add a server → Type: API email server, which shows the command).
2. The email server's firewall must let it reach the control server's MySQL (3306), as for any node.
3. On the email server, from a copy of ManageHost:
   `sudo bash installer/email-agent.sh --join=<bundle>`
   (add `--app-dir=/var/www/<domain>` if GhostParse isn't found by itself).
4. Approve it with the key it prints (on its page, or `mh node approve <id> --key=…`).

Update the agent later with `sudo bash installer/email-agent.sh --update` from a newer copy.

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
