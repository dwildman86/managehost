# Servers, dedicated nodes and high availability

The server you install first is the **control server** (server #1). It runs:

- the panel;
- the database the panel uses;
- the job queue;
- everything that talks to Cloudflare.

It also hosts sites. Add **nodes** to give a customer **their own server**, or to serve a site from **several servers** for high availability.

## Security model

A node is trusted only with the sites placed on it:

- **No Cloudflare credentials.** Nodes never receive the API token. DNS, certificates and load balancing are done by the control server.
- **Sealed secrets.** Certificates, deploy keys, `.env` files and Redis passwords are sealed (libsodium `crypto_box_seal`) to the node's own key. Its public key reaches the control server only when an administrator approves it, so a node can never swap the key secrets are sealed to.
- **Restricted database access.** Each node connects to the control database over TLS, from its own address only, as `mh_node_<id>`. That user can see only a per-node schema of views named like the real tables, each filtered to the node's own rows:
  - its jobs, its placements, the sites placed on it (minus webhook secrets and sealed deploy keys), its databases, backups, metrics and patch runs;
  - no users, passwords, 2FA secrets or passkeys, and no other customers;
  - it can't queue jobs, so it can never ask the control server to do anything;
  - it can't change its own name, role, addresses or key.

  Views are refreshed after each migration (`mh migrate`, or `mh node refresh-access`).
- **A verified database certificate.** The control database serves a certificate from the platform's own CA (`/etc/managehost/db-tls`, made by `mh db-tls setup` when you install or update). Nodes check both the CA and the name, so a machine pretending to be the control database is refused. The certificate names `127.0.0.1`, the control server's addresses and `cluster.db_host`. Add any other name nodes use to `cluster.db_tls_names` and run `mh db-tls setup` again.
  - New nodes verify from the start.
  - `mh db-tls setup` also queues a job for every existing node. Each node first makes a test connection with verification on. Only if that works does it switch over, keeping its old config as `config.php.before-db-tls`. If the test fails, nothing changes and the job reports why.
  - The certificate lasts five years and is renewed by `update.sh` 90 days before it runs out. The CA lasts twenty years, so a renewal needs nothing from the nodes. `mh db-tls status` shows the expiry date and each node's state. The security checkup warns about any node that isn't verifying, and about a certificate with less than 60 days left.
- Follow-up work in multi-server operations (barriers) is released by the control server, based on the jobs' own results. Nodes don't count it down.

## Adding a node

1. Create an Ubuntu 26.04 (or 24.04) server, ideally on the same private network.
2. On the control server, set `cluster.db_host` in `/etc/managehost/config.php` to the control server's private address.
3. Still on the control server, register the node:

   ```bash
   sudo mh node add --name=web2 --ipv4=203.0.113.20 --private-ip=10.0.0.20 [--customer=client@example.com]
   ```

   This creates the server record, its database user and views, and opens MySQL to that address only. It prints a **join bundle**, which contains the node's database password, so treat it as a secret.
4. On the node:

   ```bash
   sudo ./installer/install.sh --join=<bundle>
   ```

   This installs Nginx, PHP, Percona, Supervisor and Redis, writes the node's configuration (no Cloudflare credentials), generates its key and prints it.
5. Approve the node: paste the key on the server's page in the panel (**Servers → web2**), or run `sudo mh node approve 2 --key=<key>`.

`--customer` (or *Dedicated to* on the server's page) dedicates the node: that customer's new sites go there by default, and no one else's can.

## Serving a site from several servers

On a site's overview, administrators can **Add server**. The site must use git deployments (deploy once first): every server must run identical code.

1. The site is installed on the new server, out of rotation. Every server gets a fresh Origin CA certificate, then the old one is revoked.
2. Variables, workers and Redis are applied. The site's databases accept connections from the new server over the private network. Accounts are created with the existing password hash, and the firewall opens 3306 to that address only.
3. The live commit is deployed to every server.
4. Only when that deployment is live everywhere does the new server join the rotation.

**Routing:**

- **Without Cloudflare Load Balancing**, the hostname gets one proxied A/AAAA record per server.
- **With it** (`cloudflare.load_balancing = true`), the control server creates a health monitor, a pool and a proxied load balancer. Unhealthy or drained servers stop receiving traffic within one interval. If the API refuses (for example, the add-on isn't active), it falls back to records per server.

The monitor requests `https://<origin>/` with the site's Host header and expects `2xx`. Change `cloudflare.lb_monitor_path` and `cloudflare.lb_monitor_codes` if your app answers differently (for example, `/health`). If Authenticated Origin Pulls is on, check that your monitors are accepted by the origin. If not, point the monitor at a path that allows them, or adjust the expected codes.

**If a server fails**, it leaves every site's rotation and the sites carry on from their other servers; a site served only from it moves to a spare, with its databases restored from the latest backup and binary logs. See [RECOVERY.md](RECOVERY.md).

**Removing a server** takes it out of rotation first, then removes the site from it 30 seconds later. The first server can't be removed. To take a site off its first server altogether, **move** it (below).

**Databases.** The web and worker tier is redundant across servers. A site's databases live on its first server; put that server in a **database cluster** (primary + standby with automatic failover) for a redundant data tier. See [DATABASE-HA.md](DATABASE-HA.md).

Every server serving the site reaches its databases the same way: `DB_HOST=127.0.0.1` and a fixed `DB_PORT`, a local endpoint (HAProxy, under Supervisor) that forwards to the server holding them. For a cluster it's `13300 + cluster id` and follows the primary; for a database server outside a cluster it's `23300 + server id`, on that server too. The endpoint is set up when the site first gains a second server, before the environment and the live release reach it, and is kept if the site goes back to one server, so autoscaling in and out never changes the site's settings. Apps must build their connection from `DB_HOST` and `DB_PORT` (Laravel and WordPress do); a hard-coded `DATABASE_URL` with `127.0.0.1:3306` only works on the first server.

The endpoints check a cluster's primary by opening and closing a connection. MySQL counts those as failed connections and blocks an address after `max_connect_errors` of them, so the installer and every update set it out of reach (`/etc/mysql/mysql.conf.d/zz-managehost-connect.cnf`); the firewall and per-address grants already decide who may connect. Redis runs on every server serving the site (one primary, replicas elsewhere, automatic failover) and the scheduler follows the Redis primary.

Token permissions for load balancing: *Account → Load Balancing: Monitors and Pools → Edit* and *Zone → Load Balancers → Edit*.

## Moving a site to another server

**Move to server**, under *Servers* on the site's page (admins), moves a whole site to another server: its files, its databases, Redis and the scheduler. Use it to take sites off the control server onto nodes, to spread a full shared host out, or to put a customer on a server of their own. From the command line, on the control server:

```
sudo mh sites move <domain> <server name or id>
sudo mh sites moves                  (the last 30 days)
```

It works for sites with and without git, and the site keeps serving throughout. Each step is shown on the site's page:

1. **Installing.** The site is installed on the new server, out of rotation. A git site's live commit is deployed there as well, so it's ready to serve. The old server serves as before.
2. **Copying.** The site's databases on the old server become **read-only**: the app can still read, but writes fail. Then a full backup is taken there. Nothing written before the switch is lost, because nothing can be written after the backup.
3. **Files.** The shared files (uploads, storage), and `public/` for a site without git, come from that backup. Sites on network storage skip this step.
4. **Databases.** The site's databases are restored from that backup on the new server, each with a new password.
5. **Switching.** The new server becomes the site's first server, with its databases, Redis primary and scheduler. `DB_PORT` and the database passwords in the site's settings follow, and the new server joins the rotation. A git site's live commit is then deployed again, so an app that caches its configuration (Laravel's `config:cache`) picks up the new settings.
6. **Done.** The old server is drained and the site removed from it 30 seconds later. The old copies of its databases stay there, read-only, for `moves.keep_old_databases_hours` (24), then they are dropped.

**What the site notices.** Pages keep serving. Writes to its databases fail from the copy to the switch, which takes as long as backing up and restoring them: seconds for a small site, longer for gigabytes. Plan larger moves for a quiet time. A site with no databases on that server, and its files on network storage, switches straight away. An app that caches its configuration can fail between the switch and the end of the redeploy, usually a minute or two.

**Before the switch, a move can be undone.** **Cancel move** on the site's page, a failed step, or `moves.timeout_minutes` (240) without finishing all undo it: the databases are writable on the old server again, and the site is removed from the new one. Once the switch has happened, the new server keeps the site. If a later step fails, finish by hand: remove the old server from the site's page.

**Moves need:**

- **Backups turned on.** The copy goes through backup storage, like a recovery (see [RECOVERY.md](RECOVERY.md)).
- **The site on exactly one server.** Remove the others first, then move it. To keep a site on several servers but change its first one, add the new server, move the site to it, then add the others back.
- **No deployment running, and no move or recovery already under way.**
- **A target server that can take the site.** It must be an approved, active web server that isn't isolated and isn't dedicated to another customer. If the site keeps files on network storage, the server must have it mounted.

Databases in a database cluster stay in the cluster: they are reachable from any server, so only the web tier moves.

## Patch management

Every server reports its health each minute and checks for package updates every 6 hours. **Servers** shows:

- pending and security updates;
- whether a reboot is needed;
- load, memory and disk, with 30 days of charts per server.

| Setting (per server) | Default |
| --- | --- |
| Automatic updates | Security updates only (or all, or off) |
| Window | Sunday 03:00 UTC |
| Reboot when required | On |

Patching is **rolling**, one server at a time:

1. Before a server is patched, every site also served by another server is taken out of rotation on it (DNS or load balancer), and in-flight requests get 30 seconds to finish.
2. Updates install with `needrestart` restarting affected services.
3. If a reboot is required and allowed, the server reboots. The control server waits until it has booted again and is heartbeating (up to an hour).
4. Its sites go back into rotation.

Single-server sites stay online during patching; services restart briefly.

**Patch all (security)** on the Servers page patches every server in turn, with the control server last. Each run's packages and outcome are kept in the server's patch history.

## CLI

```
mh node list
mh node add --name= --ipv4= [--ipv6=] [--private-ip=] [--db-host=] [--customer=<email>]
mh node join <bundle> [--force]       (on the node; the installer runs this)
mh node approve <id> --key=<key>
mh node retire <id>                   (after its sites are moved; drops its database access)
mh sites move <domain> <server>       (a site with its databases, e.g. off control; see above)
mh sites moves
mh node refresh-access
mh vault --ensure
```
