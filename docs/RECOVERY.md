# Automatic recovery when a server fails

When a server stops and doesn't come back, the control server moves its sites to another server and restores their databases there, without anyone stepping in. A site served from several servers just carries on from the others.

## When a server counts as failed

A node is treated as failed when all of these are true:

- it has sent no heartbeat for `recovery.after_minutes` (10). It shows as offline, and alerts go out, after 5;
- it isn't in a patch run (draining, rebooting or waiting to come back);
- it isn't a Katapult server stopped on purpose for being idle;
- it doesn't answer on the network either. The control server tries ports 22 and 443. A refused connection counts as an answer, because it means the machine is up.

A server that still answers but has stopped reporting (its worker or heartbeat has stopped, or it can't reach the control database) is **held**. Nothing is moved, because moving it would leave two copies of the site writing to different databases. The alert says so, and asks you to check `systemctl status managehost-worker managehost-heartbeat` on it. Recovery starts if it then goes silent.

The control server itself can't be recovered this way, because it runs the recovery. Keep important sites on nodes, or on more than one server.

## What happens to each site

Each site on the failed server gets its own recovery, shown on the site's page and on the Activity page (`site.recover` jobs):

1. **Out of rotation.** The failed server is taken out of the site's DNS records or load balancer pool straight away.
2. **Somewhere to go.**
   - A site still served from another server carries on there. A **warm standby** takes the traffic if it was the only other copy. If the site's databases were on the failed server, they are recovered on the server that's still serving it.
   - Otherwise a spare is chosen, in this order:
     1. the customer's own servers;
     2. a shared host with room (see `hosting.*`);
     3. a pool server below `hosting.sites_per_server`.
   - With Katapult on and nothing free, a new server is built, and the recovery waits for it.
   - A site keeping files on network storage only goes to a server with the storage mounted.
3. **Installed.** The site is installed on the spare with a new Origin certificate and its settings and secrets. It doesn't take traffic yet.
4. **Databases.**
   - Each database that was on the failed server is created again on the new one.
   - It's loaded from the newest backup taken on the failed server, then every binary log segment shipped since then is replayed (see [point-in-time recovery](OPERATIONS.md#putting-a-database-back-to-a-moment-point-in-time-recovery)).
   - Its user gets a new password, because the old one's hash was lost with the server. The new password is written into the site's settings that name the database (`DB_PASSWORD` next to `DB_DATABASE`, or WordPress's own), then published to the site's servers. It isn't kept anywhere else.
   - Apps reach the database through the site's `DB_HOST`/`DB_PORT`, which keep pointing at the right server.
5. **Files.**
   - Shared files (`storage/`, uploads) on network storage are already there.
   - Shared files kept on the failed server's own disk come back from the newest full backup.
   - So does the whole public folder of a site without git.
6. **Deployed.** A git site has its live commit deployed to the new server. The new server takes traffic once the deploy has gone live everywhere, and DNS follows. The [deploy guard](ERRORS.md#deploy-guard) then watches the release for ten minutes, as it does after any deploy.

Administrators are emailed when a recovery starts, while it's running, and when it's done or failed ([ALERTS.md](ALERTS.md)).

A recovery that hasn't finished within `recovery.timeout_minutes` (90) is marked failed, with the step it stopped at. Finish it by hand from the site's page: add a server, or restore a backup.

## What can be lost

| | Lost since |
| --- | --- |
| Database changes | the last shipped binary log segment: every 5 minutes with frequent backups, otherwise since the last backup |
| Files in shared paths on the server's own disk | the last full backup |
| Files in shared paths on network storage | nothing |
| Code of a git site | nothing (the live commit is deployed again) |
| Public folder of a site without git, on the server's own disk | the last full backup |

Sites that need the smallest loss should:

- keep shared files on network storage ([STORAGE.md](STORAGE.md));
- ship binary logs every few minutes (the frequent backups add-on);
- or run on two servers, or with a [database cluster](DATABASE-HA.md), which fails over in seconds without losing anything.

A site without git whose public folder lives on network storage isn't moved automatically. Add a server to it by hand: its files are already on the storage.

## If the failed server comes back

The server's sites have moved, so it mustn't serve them again. When it reports in, each site moved off it is uninstalled there and its files archived. The site's old databases on it are **left alone**, so you can look in them for anything written after the last shipped segment. Drop them when you're done.

If you remove the failed server from the panel instead, it is forgotten with everything that was on it.

## Settings

| Key | Default | |
| --- | --- | --- |
| `recovery.enabled` | `true` | `false` only alerts, as before |
| `recovery.after_minutes` | `10` | Minutes without a heartbeat before a server counts as failed (at least 5) |
| `recovery.timeout_minutes` | `90` | A recovery not finished by then is marked failed |
| `recovery.probe_ports` | `[22, 443]` | Ports tried to see whether the server still answers |

Backups must be on (`backups.enabled`) for databases and local files to come back. Without them, only sites served from another server are recovered (they leave the failed server's rotation).

## Testing it

On a test platform, stop a node that serves a test site (`systemctl poweroff`, or stop it at Katapult). After `recovery.after_minutes`, the site's page shows the recovery step by step, and the site serves from its new server once the recovery is done. Start the node again: the site is uninstalled from it.
