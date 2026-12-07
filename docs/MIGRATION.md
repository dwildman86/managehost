# Moving the platform to a new server

`installer/migrate.sh` moves the whole platform from the current control server to a new one. That covers the panel, its configuration and secrets, every database and database account, the sites with their files, users, certificates, cron jobs and queue workers, and the network file storage mount. It then switches DNS. Use it to move to Ubuntu 26.04 LTS (OpenSSL 3.5, post-quantum TLS at the origin) or to bigger hardware.

It is built for a control server that hosts its own sites. If other servers (nodes) are attached, it stops and says so: move their sites onto the control server, or retire them, first.

## Before you start

- **The new server:** a fresh Ubuntu 26.04 LTS server (24.04 also works) with a public IPv4 address. You need SSH as `root`, or as a user with passwordless `sudo`. A password login is fine: it's asked for once and replaced by a temporary key, which is removed at the end.
- **Network storage:** if sites use network file storage, allow the new server's address on the storage's export list (Krystal File Storage: add the IP to the share's access list). The new server mounts it at the same path, with the same options as `/etc/fstab` here.
- **Off-site backups** must be on: the migration backs up every site and the panel first.
- **Update this server first**, so both servers run the same version:

  ```bash
  cd /root/managehost && sudo ./installer/update.sh
  ```

## Run it

On the **current** control server:

```bash
cd /root/managehost
sudo ./installer/migrate.sh --to root@NEW_SERVER_IP
```

It asks before the two steps that affect visitors (the cut-over and the DNS switch). Each step can also be run by itself with `--step`, and run again if it stops part-way:

| Step | What it does | Visitors notice |
|---|---|---|
| `check` | Logs in to the new server and checks the release, disk space and that nothing is installed there yet. Works out the new addresses and the PHP versions. | nothing |
| `backup` | `mh backup site` for every site, then `mh backup server` (panel database and config), to S3. Stops if any backup fails. | nothing |
| `prepare` | Copies the checkout across and runs `install.sh --migration-target` there: nginx, Percona Server (same series as here), the PHP versions configured here and used by sites, **plus PHP 8.6**, all from packages.sury.org on 26.04. Mounts the network storage. | nothing |
| `sync` | Copies site files and platform state while everything is live, so the cut-over only copies what changed. | nothing |
| `cutover` | Asks each site for its home page here (over FastCGI, as nginx does). Then **freezes this server**: panel in maintenance, every database read-only, cron, queue workers and the provisioning worker stopped. It copies the databases, database accounts and the last file changes, and recreates the site users with the same IDs and SFTP passwords. It brings everything up on the new server and asks each site again. It goes on only when every site answers there as it did here. | sites stay up, but can't save anything (read-only) for a few minutes |
| `dns` | Shows, then makes, the change: every A record holding this server's IPv4 address, in every zone the panel manages and in the panel's own zone, gets the new address. Records are edited in place, so proxying and comments stay. AAAA records move the same way, or are removed when the new server has no IPv6. | traffic moves within seconds (proxied records) |
| `finish` | Disables jobs, cron, backups and timers here for good, and removes the migration key and the "ready to receive" marker from the new server. | nothing |

Options: `--port`, `--key FILE` (your own SSH key), `--new-ipv4` / `--new-ipv6` (if detection picks the wrong address), `--php-versions "8.6 8.4"` (instead of the default list), `--yes` (no questions), `--skip-backups` (not recommended).

## If something goes wrong

- **Before the cut-over** nothing here has changed. Fix the problem and run the step again.
- **During the cut-over** this server stays frozen until you choose. Either fix the problem and run `--step cutover` again, or undo the freeze:

  ```bash
  sudo ./installer/migrate.sh --rollback
  ```

  This makes the databases writable again, puts cron, queue workers, the worker and the panel back, and stops jobs, cron and queue workers on the new server so the platform never runs in two places. DNS hasn't changed, so visitors never left this server. A later `--step cutover` copies everything again, including changes made here in the meantime.
- **After the DNS switch** the new server is the live platform, and the script won't copy anything to it again. To go back, point DNS back on the new server (`mh move dns --old-ipv4=NEW --new-ipv4=OLD`). Changes made on the new server since the switch stay on the new server.

## Afterwards

- The old server stays frozen: read-only databases, panel in maintenance, services disabled. Keep it for a few days as a fallback, then shut it down.
- Customers who connect to SFTP by IP address need the new address. The panel shows it on each site's Access tab.
- On the new server, `openssl version` shows 3.5 and `/etc/nginx/managehost/tls.conf` lists `X25519MLKEM768`. Run `mh tls sync --all` to set origin post-quantum to `preferred` on every zone.
- The new server updates itself as before: `sudo ./installer/update.sh` from the checkout the migration copied to the same path.

## What is copied

| Copied | From / to |
|---|---|
| Site files | `/home/sites` (never through the network storage bind mounts) |
| Databases | every database, including the panel's, dumped while read-only |
| Database accounts | every account except MySQL's own, with its password hash and grants |
| Site users | same name, ID, groups (SFTP/SSH) and password |
| Config and secrets | `/etc/managehost` (config, secrets, vault keys, Origin CA certificates) |
| Generated service files | PHP-FPM pools, Supervisor programs, cron entries, Redis configs, SSH keys, WAF rules, htpasswd files |
| State | panel sessions and imports, agent state (git mirrors), local backup archives |
| Rebuilt on the new server | nginx config (vhosts re-rendered), fail2ban, sshd, systemd units, firewall, TLS groups |
| Not copied | prepared backup downloads (decrypted copies that expire within a day): ask again on the new server. Team members of customers, backup history, download records and restore test results are in the panel database, so they move with it. Remove any open restore test copy before migrating, or it moves like any other site |

The new server's address replaces the old one in `server.ipv4`/`ipv6` (and `ssh_host` when it was the IP address) and on the control server's row. PHP 8.6 is added to `php.versions`; the first entry, the default for new sites, stays as it was.

## Tested

`panel/tests/migration-test.sh` runs the whole move between two Ubuntu 26.04 containers. The source is a real install with four sites: one backed by a database, one with SFTP, cron and a queue worker, a 404 API and a suspended site. The test covers a rollback and a second cut-over, then checks both servers. NFS isn't covered there, because it needs NFS support in the kernel.
