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

- **Deleted sites** are archived to `/var/backups/managehost/<domain>-<timestamp>.tar.gz` before removal.
- **Databases.** Percona XtraBackup is installed for hot physical backups:

  ```bash
  xtrabackup --backup --target-dir=/var/backups/mysql/$(date +%F) && \
  xtrabackup --prepare --target-dir=/var/backups/mysql/$(date +%F)
  ```

  For a single customer database: `mysqldump --single-transaction u3_shop | gzip > u3_shop.sql.gz`.
- Copy `/home/sites`, `/etc/managehost` and the backup folder off the server (restic, borg or rclone).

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
