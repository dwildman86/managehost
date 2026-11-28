# Operations

## Everyday commands

```bash
mh check                                   # config, database, Cloudflare token, PHP-FPM versions
systemctl status managehost-worker         # provisioning worker
journalctl -u managehost-worker -f         # follow job processing
mh create-admin --email=ops@example.com    # another administrator (prints a password)
mh cloudflare-ips --firewall               # refresh Cloudflare ranges now (also runs weekly)
mh panel-ssl --force                       # reissue the panel's Origin certificate
```

Configuration lives in `/etc/managehost/config.php` (owner `root:managehost`, mode `0640`). Restart the worker after editing it.

## Adding a PHP version

```bash
apt-get install php8.6-{fpm,cli,mysql,curl,mbstring,xml,zip,gd,intl,bcmath,opcache}
rm /etc/php/8.6/fpm/pool.d/www.conf && systemctl restart php8.6-fpm
```

Then add `'8.6'` to `php.versions` in the config. The first entry is the default for new sites. Restart the worker.

## Backups

Off-site backups run daily (`systemctl list-timers managehost-backup.timer`):

```bash
mh backup test                 # check S3 credentials (uploads and deletes a probe object)
mh backup run                  # what the timer runs: all sites + server + retention
mh backup site example.com     # one site now
mh backup server               # all databases + config now
mh backup prune                # apply retention now
```

Settings: `backups.*` in `/etc/managehost/config.php` (enabled, schedule, retention_days, prefix). The S3 credentials and `encryption_key` are in `/etc/managehost/secrets.php` (root only). After changing the schedule, update `OnCalendar` in `/etc/systemd/system/managehost-backup.timer` and run `systemctl daemon-reload`.

**Keep the encryption key offline.** If the server is lost, the key is the only way to read the backups.

### Restoring by hand (for example, onto a new server)

```bash
aws s3 cp s3://bucket/managehost/panel.example.com/server/2026/20261128-033512-4.tar.mhenc .   # or rclone
mh backup decrypt 20261128-033512-4.tar.mhenc server.tar       # needs backups.encryption_key in secrets.php
tar -xf server.tar          # manifest.json, db-*.sql.gz, config.tar.gz
gunzip -c db-managehost.sql.gz | mysql managehost
```

Site archives contain `files.tar.gz` (the `public/` folder) plus `db-<name>.sql.gz` for each linked database. In the panel, *Restore* on the site page does all of this for you.

### Local copies

- **Deleted sites** are archived to `/var/backups/managehost/<domain>-<timestamp>.tar.gz` before removal.
- **Databases.** Percona XtraBackup is installed for hot physical backups:

  ```bash
  xtrabackup --backup --target-dir=/var/backups/mysql/$(date +%F) && \
  xtrabackup --prepare --target-dir=/var/backups/mysql/$(date +%F)
  ```

  For a single customer database: `mysqldump --single-transaction u3_shop | gzip > u3_shop.sql.gz`.
- Copy `/home/sites`, `/etc/managehost` and the backup folder off the server (restic, borg or rclone).

## SFTP / SSH

- Access is set per site on its page (*Off*, *SFTP only*, or *SFTP + shell*). Only admins can choose shell.
- Customers connect to `server.ssh_host` (`--ssh-host`, the server IP by default) as the site user (`mh_siteN`). Don't use a Cloudflare-proxied hostname for SSH.
- Config: `/etc/ssh/sshd_config.d/10-managehost.conf`; keys: `/etc/ssh/managehost_keys/`. Check with `sshd -t`.

## Firewall and fail2ban

```bash
mh firewall list                                  # edge bans (fail2ban + manual)
mh firewall ban 203.0.113.7 --reason="scanner" --ttl=86400
mh firewall unban 203.0.113.7
mh firewall reconcile                             # repair drift between the panel and the Cloudflare list
mh security sync --all                            # re-apply WAF rules to every zone
fail2ban-client status                            # jails: sshd, recidive, managehost-panel, managehost-probes, managehost-wp-login
fail2ban-client status managehost-probes
fail2ban-client set managehost-panel unbanip 203.0.113.7
```

Put admin and office addresses in `firewall.allowlist` (config) and `ignoreip` (`/etc/fail2ban/jail.d/managehost.conf`), or pass `--allowlist` to the installer.

## Percona tuning

`/etc/mysql/mysql.conf.d/zz-managehost.cnf` sizes the InnoDB buffer pool at about 35% of RAM, because web and database share one server. Raise it if you move Percona to its own node. Useful Percona Toolkit commands:

```bash
pt-query-digest /var/log/mysql/slow.log | less     # worst queries
pt-mysql-summary                                   # server overview
mysql -e "SELECT * FROM information_schema.USER_STATISTICS ORDER BY BUSY_TIME DESC LIMIT 10"   # per-user load (userstat)
```

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Jobs stay *queued* | `systemctl status managehost-worker`; the Server page also flags jobs waiting over 2 minutes |
| Site shows Cloudflare **526** | The origin certificate is invalid for that host: *Reissue certificate* on the site page |
| Site shows Cloudflare **525/400** "No required SSL certificate" | Authenticated Origin Pulls is off for the zone while nginx requires it: `mh check`, or set `cloudflare.authenticated_origin_pulls` and retry provisioning |
| Site shows Cloudflare **521/522** | The firewall doesn't include current Cloudflare ranges: `mh cloudflare-ips --firewall`. Also check `systemctl status nginx` |
| Zone stuck *pending* | The customer hasn't switched nameservers at the registrar: *Check status* on the DNS page |
| PHP errors | `/home/sites/<user>/logs/php-error.log` |
| A customer can't SFTP in | Access mode on the site page, `fail2ban-client status sshd` (banned?), `journalctl -u ssh` |
| A visitor sees Cloudflare "Sorry, you have been blocked" | Firewall page or `mh firewall list`; the Cloudflare dashboard *Security → Events* shows which `managehost_*` rule fired |
| Zone page shows "applied with warnings" | Usually a plan limit (5 custom or 1 rate-limit rule on Free) or a missing token permission; see docs/CLOUDFLARE.md |
| Backups failing | `journalctl -u managehost-backup`, `mh backup test`; failures also show on the Backups page |
