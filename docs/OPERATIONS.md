# Operations

## Updating ManageHost

Updates run from SSH as root. Hosted sites keep serving throughout; only the panel shows a maintenance page for the moment the update takes.

```bash
sudo mh self-update                 # fast-forward your checkout's branch and update
sudo mh self-update --ref v0.3.0    # update to a specific release tag
sudo ./installer/update.sh          # the same, run from the checkout directly
```

The panel's **Server** page (and a banner on the admin dashboard) shows when a newer release tag exists. `managehost-update-check.timer` checks once a day; `mh update-check` checks now.

What an update does:

1. **Checks before changing anything:** root, a clean checkout, a newer version (`--force` re-applies or downgrades), PHP lint of the new code, and no backup running.
2. **Snapshots** the panel database, the current code and every managed system file into `/var/backups/managehost/updates/<time>-v<old>-to-v<new>/`. The last five are kept.
3. **Maintenance mode:** the panel shows "updating" and the worker is stopped. Any running job (even a long backup) finishes first, for up to 30 minutes.
4. **Deploys** the code, re-renders nginx, PHP-FPM, sshd, fail2ban, systemd and logrotate config from the templates and validates each (`nginx -t`, `php-fpm -t`, `sshd -t`, `fail2ban-client -t`), runs database migrations, then reloads services.
5. **Health check:** `mh health` (database, migrations, the panel renders, templates) and the services are running.

**If any step after the snapshot fails, the update rolls back automatically**: code, panel database and system config are restored, services reloaded, and the panel comes back online on the old version. Failed and successful updates are listed on the Server page and in the audit log.

**Your settings are never rewritten.** `/etc/managehost/config.php` and `secrets.php` stay exactly as they are. Settings introduced by a new version take their values from `panel/config/defaults.php` until you override them in `config.php`.

### Rolling back by hand

If you need to undo a *successful* update later:

```bash
S=/var/backups/managehost/updates/<snapshot>
systemctl stop managehost-worker
find /opt/managehost -mindepth 1 -delete && tar -xzf $S/code.tar.gz -C /opt/managehost
gunzip -c $S/panel-db.sql.gz | mysql          # drops and recreates the panel database
tar -xzf $S/system.tar.gz -C / && systemctl daemon-reload
systemctl reload nginx php8.5-fpm && systemctl start managehost-worker
```

### Publishing a release (maintainers)

1. Bump `panel/VERSION` (semantic versioning). Add a numbered file in `panel/migrations/` for schema changes, and defaults to `panel/config/defaults.php` for new settings. Never require edits to `config.php`.
2. Merge to `main`, then tag: `git tag v0.3.0 && git push origin v0.3.0`. With signed releases (below), sign the tag instead: `git tag -s v0.3.0 -m v0.3.0`.
3. Servers see it on their next daily check. Test the upgrade first with `sudo bash panel/tests/update-test.sh` in a throwaway VM.

### Signed releases

Servers install whatever the git repository serves, as root. If someone took over the GitHub account, or a token that can push, every server would run their code on its next update. Signed releases close that gap. Servers then only install a release tag signed with a key that never goes near GitHub.

**Once, on the computer you release from:**

```bash
ssh-keygen -t ed25519 -f ~/.ssh/managehost-release -C "managehost releases"   # use a passphrase; keep a copy offline
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/managehost-release.pub
```

**On every server,** list the public key (several lines for several people):

```bash
echo "releases namespaces=\"git\" $(cat managehost-release.pub)" | sudo tee /etc/managehost/release-signers
```

**Each release:** merge as usual, then sign and push the tag from that computer:

```bash
git pull && git tag -s v0.57.0 -m v0.57.0 && git push origin v0.57.0
```

What changes once `/etc/managehost/release-signers` lists a key:
- `mh self-update` (and `update.sh`) installs the **newest tag signed by a listed key**, not the tip of `main`. `--ref v0.57.0` must also name a signed tag. Unsigned tags, lightweight tags, tags signed by other keys and plain branches are refused.
- The signature is checked **before any of the new code runs**, including the new `update.sh` itself. The update then installs the commit that was checked, not the tag name again.
- `mh update-check` and the panel's "update available" notice only count signed releases.
- A checkout with local changes is refused, because no signature covers them.
- `--allow-unsigned` gets past the check in an emergency. It prints a warning, and the update is recorded as usual.

Until the file exists, every update prints a reminder and the security checkup warns. Also turn on two-factor for everyone with access to the GitHub repository, and protect `main` so changes go through pull requests.

## Everyday commands

```bash
mh check                                   # config, database, Cloudflare token, PHP-FPM versions
systemctl status managehost-worker         # provisioning worker
systemctl status managehost-dbagent        # answers the Data tab
journalctl -u managehost-worker -f         # follow job processing
mh create-admin --email=ops@example.com    # another administrator (prints a password)
mh cloudflare-ips --firewall               # refresh Cloudflare ranges now (also runs weekly)
mh panel-ssl --force                       # reissue the panel's Origin certificate
```

Configuration lives in `/etc/managehost/config.php` (owner `root:managehost`, mode `0640`). Restart the worker after editing it.

## Web server speed and hardening

Every server's nginx and PHP are set up the same way by the installer (and again by each update):

- **Compression.** gzip for every text type (HTML, CSS, JavaScript, JSON, SVG, fonts, WebAssembly), and Brotli as well where Ubuntu has the nginx module (`libnginx-mod-http-brotli-*`, installed if available; `/etc/nginx/managehost/compression.conf`). Responses under 256 bytes aren't compressed. A site's own pre-compressed `.gz` (and `.br`) files are served when it ships them.
- **Hardening.** Slow or stalled clients are cut off (15 s for headers, 30 s for a body or between writes), timed-out connections are reset, and `X-Powered-By` and the nginx version aren't sent.
- **OPcache.** 256 MB, 60,000 files and 32 MB of interned strings per PHP version (`/etc/php/*/fpm/conf.d/90-managehost-opcache.ini`): all of a server's sites share it, and PHP's 128 MB default fills with a few WordPress sites. Timestamps are still checked every 2 seconds, so deploys are picked up.
- **Already in place.** HTTP/2, TLS 1.3 with session caching, 30-day caching for static files, and static files skip the web application firewall.

## Adding a PHP version

```bash
apt-get install php8.6-{fpm,cli,common,mysql,curl,mbstring,xml,zip,gd,intl,bcmath,readline,soap,redis,imagick}
rm /etc/php/8.6/fpm/pool.d/www.conf && sed -i 's/^;\?expose_php.*/expose_php = Off/' /etc/php/8.6/fpm/php.ini && systemctl restart php8.6-fpm
```

OPCache is built into PHP 8.5 and later; for 8.4 and older add `opcache` to the list. Then add `'8.6'` to `php.versions` in the config. The first entry is the default for new sites. Restart the worker.

## Backups

Off-site backups run from an hourly timer (`systemctl list-timers managehost-backup.timer`). Each site is backed up by its **primary server** only, so a site on a cluster or in an autoscaling pool is backed up once.

```bash
mh backup test                 # check S3 credentials (uploads and deletes a probe object)
mh backup run                  # what the timer runs: whatever is due this hour + retention
mh backup site example.com     # one site now (full)
mh backup server               # all databases + config now
mh backup prune                # apply retention now
```

### Schedules per site

Set on the site's page, in the Backups card (admins only).

| Frequency | What runs |
| --- | --- |
| **Daily** (default) | One full backup (files, shared storage, databases) at the daily hour |
| **Frequent** | A full backup every 6 hours from the daily hour, plus a databases-only backup every other hour |

| Retention | What is kept |
| --- | --- |
| **Standard** (default) | One backup per day for `retention_days` (14) |
| **Extended** | Also one per week for 12 weeks and one per month for 12 months |

On top of either: databases-only backups are kept for 48 hours; with frequent backups, every full backup is kept for 7 days; failed runs stay visible for 14 days; and the newest good full backup is never deleted. A databases-only backup restores only the databases and leaves the files as they are.

The server backup (all databases + config) runs once a day, at the daily hour.

Settings: `backups.*` in `/etc/managehost/config.php` (enabled, schedule, `daily_hour`, retention_days, prefix). The daily hour is `daily_hour` (UTC) if set, otherwise the hour in `schedule` (03:30 by default). The timer itself runs at 20 past every hour and doesn't need changing. The S3 credentials and `encryption_key` are in `/etc/managehost/secrets.php` (root only).

**S3 settings** (`backups.s3` in `/etc/managehost/secrets.php`): `endpoint` is the service's base address with `https://` and no bucket name (for example `https://uk-lon-1.katapultobjects.com` for Krystal Cloud Object Storage, or `https://<account>.r2.cloudflarestorage.com` for R2); `region` is the service's region (Krystal: try `uk-lon-1`, then `us-east-1`; R2: `auto`); `bucket` is the bucket name on its own; `path_style` should be `true` for anything but AWS. Keep the bucket private: no public read or list, no static site hosting, and give the access key read plus create-and-delete on that bucket only. `mh backup test` checks it.

Frequent backups and extended retention use more storage: roughly 4× the full backups for a site with frequent backups, and about 24 extra copies with extended retention. These are the paid add-ons in the customer pricing.

**Keep the encryption key offline.** If the server is lost, the key is the only way to read the backups.

### Encryption keys: one per customer

Each account's site backups are encrypted with a **key of its own**. A server only holds the keys of the accounts whose sites it hosts, so a compromised server can't read anyone else's backups.

- **Where the keys live:** each key is kept in the panel database, sealed to the control server's vault (`/etc/managehost/vault.key`). The control worker seals a copy to each server's own key for every account with a site on that server. It takes the copy away again when the server no longer hosts that account, within a minute of any change. New servers that join are not given the platform key at all.
- **What uses which key:**
  - site backups, restores, downloads, restore tests and deleted-site archives use the account's key;
  - the server backup (panel database and config) uses the **platform key** (`backups.encryption_key`);
  - site backups made before this change also use the platform key and still open as before.
- **The file says which key it needs.** It starts `MHBACKUP2` followed by the key's id, and the panel records the id too (`backups.key_id`).

```bash
mh backup keys list                 # each account's keys: active or retired, servers holding a copy, backups made with it
mh backup keys rotate <account id>  # a new key for new backups; older keys stay to open older backups
mh backup keys sync                 # send or withdraw copies now (the control worker does this every minute)
mh backup keys export <key id>      # print one key, to keep offline (audited)
mh backup decrypt <file> <out.tar>  # picks the right key itself; --key=BASE64 to give one by hand
```

**Recovering after losing the control server.** Keep the platform key and `/etc/managehost/vault.key` somewhere off the platform (a password manager, or printed in a safe), and rebuild a control server from them once to be sure it works. Then run `mh backup keys confirm-offline "where they are"`: the security checkup asks again after a year. The platform key opens the server backup. Its `config.tar.gz` holds `/etc/managehost`, including `vault.key`, and its database dump holds the sealed customer keys. So keeping the platform key offline is enough to recover every customer's backups:

1. Decrypt the server backup with `mh backup decrypt … --key=<platform key>`.
2. Restore `/etc/managehost` and the panel database.
3. `mh backup decrypt` then opens any site backup.

To hand one customer their own backups without the rest, `mh backup keys export` prints just that customer's key.

The Security checkup warns when site backups are still being made with the platform key.

**Existing servers** still have the platform key in their configuration, which they need only for site backups made before this change. Once those backups have expired (`retention_days`, or a year with extended retention), remove `encryption_key` from `backups` in each node's `/etc/managehost/config.php`. The control server keeps it for the server backup.

### Putting a database back to a moment (point-in-time recovery)

Each database's changes are saved every 5 minutes. A database can be put back as it was at any second of the last 7 days. Use this when data is deleted or damaged by mistake, by a bad deploy, or by someone who broke into the app.

**From the panel** (admins): Databases → ⋯ → **Restore to a moment**, then pick a time in UTC. **From the shell**, on the server holding the database:

```bash
mh backup rewind u2_shop "2026-12-11 14:03:00"   # UTC
```

What happens:

1. The changes up to now are saved, so the restore can reach any moment up to a minute ago.
2. The newest backup that finished before the moment is downloaded.
3. Every change after that backup is replayed, up to the last transaction that started before the moment.
4. The database is backed up **as it is now** before it is replaced, in case the wrong moment was picked.
5. It is replaced with the result. Users and their rights are kept.
6. A fresh backup is taken afterwards.

You can't then go back to a moment *before* the restore: the chain of changes starts again from the fresh backup. To undo the restore, restore the backup made in step 4.

How it works:

- **Collecting changes.** `managehost-binlog.timer` runs `mh backup binlogs` on every server every 5 minutes. For each database linked to a site, it reads that database's changes from MySQL's binary log with `mysqlbinlog --database`.
- **Storing them.** The changes are encrypted with the customer's own key and stored like backups, through the control server. Each segment records the binary-log positions it covers. Each site backup's dump records its own position (`mysqldump --source-data=2`).
- **Gaps are refused.** If shipping was off for a while, or MySQL purged a binary log before it was shipped, the restore stops with an error instead of returning partial data.
- **Retention.** Segments are kept for `backups.point_in_time_days` (7). They don't appear in the backup lists.

**Settings** (`backups` in `/etc/managehost/config.php`): `point_in_time` (on) and `point_in_time_days` (7).

**What it needs:**

- MySQL's binary log, which is on by default in MySQL 8 and Percona 8.4. Keep `binlog_expire_logs_seconds` longer than an hour.
- A site backup made after the feature was switched on: the first one is the starting point.

**Not covered:**

- Databases on a replicated cluster (docs/DATABASE-HA.md): use the cluster's standby, and its own backups.
- Table changes run from a connection to a different database, such as `CREATE TABLE other_db.t` while connected to `this_db`. Apps and migrations connect to their own database, so this doesn't come up in practice.

### Only the control server can delete backups

Only the control server has the S3 credentials. Other servers don't, so a server that is broken into can't delete, overwrite or read other servers' backups.

- **How a server stores a backup.** It asks the control server through the panel database. The **backup broker** (`managehost-backup-broker.service`, control only) checks the request and names the object itself. It then sends back links that let the server do exactly one thing for 12 hours: upload that one file, or download that one backup.
- **What it checks.** A server can upload only for a backup it has just started for a site it hosts, and only once. It can download only its own backups and those of sites it hosts.
- **Refused requests** are recorded in the audit log (`backup.grant_refused`). The Security checkup fails if there have been any in the last 7 days.
- **Checking each backup.** After an upload, the control server looks at the object in storage and checks its size. Only then does the backup count as good. Retention runs on the control server only, and it trusts only backups it has checked.
- **Unfinished uploads** are cleaned up within the hour.

```bash
systemctl status managehost-backup-broker   # control server
mh backup test                               # on a node: an upload and a download through the broker
```

**After updating**, `update.sh` removes `backups.s3` from each node's configuration (`mh backup scrub-credentials`). The Security checkup fails on any server that still holds them. Old keys may have been copied while they were on the nodes, so once every server is updated, **create a new S3 access key**, put it in the control server's `/etc/managehost/secrets.php`, and delete the old key at your storage provider.

Krystal's object storage has no S3 Object Lock, so the main bucket itself can't refuse deletes. Keeping the credentials on the control server alone is what stops a compromised node. For a copy that even the control server can't delete, turn on the **locked copy at a second provider** (next section), or use **Local copies** (below) on a machine that pulls from the control server.

### Locked copy at a second provider

Every hour, after `mh backup run`, the control server copies each new object under this platform's prefix (site and server backups, binary logs, log archives) to a bucket at a second provider. Each copy is stored with **S3 Object Lock**, so nobody can delete or overwrite it until its retention ends: not an attacker who owns the control server, not someone with the provider password, and not us. The files are already encrypted, so the second provider only ever sees ciphertext.

**Setting it up:**
1. **Choose a provider that supports Object Lock**, in a different company from the main bucket: Backblaze B2, Wasabi or AWS S3 all work.
2. **Create a bucket with Object Lock turned on.** This can only be chosen when the bucket is created, and it turns on versioning. Don't set a default retention: the panel sets one on each object.
3. **Add a lifecycle rule** that expires objects **a few days after** `retain_days` (e.g. 33 days for 30) and removes old versions a day later. Nothing in ManageHost deletes from this bucket, so without the rule it only grows. Object Lock still refuses the rule until each object's retention has ended.
4. **Create a key that can only write.** It needs to upload objects, set their retention, read their headers (HEAD) and read the bucket's Object Lock setting. It must not be able to delete objects or versions, change the bucket's lock or lifecycle settings, or bypass governance retention. On B2 this is an application key with `writeFiles`, `readFiles` and `writeFileRetentions` only; on AWS, an IAM policy allowing `s3:PutObject`, `s3:PutObjectRetention`, `s3:GetObject`, `s3:GetObjectRetention` and `s3:GetBucketObjectLockConfiguration`.
5. **Put the settings in `/etc/managehost/secrets.php` on the control server** (never on a node; the Security checkup fails if a node holds the key):

```php
'backups' => ['offsite' => [
    'endpoint'    => 'https://s3.eu-central-003.backblazeb2.com',
    'region'      => 'eu-central-003',
    'bucket'      => 'example-locked',
    'access_key'  => '…',
    'secret_key'  => '…',
    'retain_days' => 30,           // how long each copy can't be deleted
    'mode'        => 'COMPLIANCE', // or GOVERNANCE: removable only by a key allowed to bypass it
]],
```

6. **Check it:** `mh backup offsite test` confirms the bucket has Object Lock on and writes a small probe that is locked for one day.

```bash
mh backup offsite test             # Object Lock is on; a locked probe can be written
mh backup offsite status           # objects held, total size, last copy, anything late or failing
mh backup offsite run --minutes=45 # copy now instead of waiting for the hour
```

**What you get:**
- **Copies within about two hours** of a backup finishing. Each run copies the newest objects first, for up to 45 minutes. Anything that fails is retried on the next run, up to 5 times.
- **Each copy is checked** for its size and its retention date after upload. If the lock wasn't applied with the upload, it is set straight after, then checked again.
- **Alerts:** a critical alert, *backup(s) not yet in the locked copy*, when a finished backup is more than 6 hours old and still isn't in the locked bucket. The Security checkup warns while there's no locked copy, and fails while backups are late.
- **Restoring from it:** download the object with any S3 tool (it has the same key as in the main bucket), then use `mh backup decrypt <in> <out>` as usual.

**COMPLIANCE or GOVERNANCE.** In COMPLIANCE mode, nobody can shorten the retention, including the provider's account owner. That is the point, but a mistaken huge upload is also stuck until it expires. GOVERNANCE mode lets a specially allowed key remove it. Keep that key offline, never on a server.

### Customers' own backup storage (since v0.75.0)

A customer can keep their backups in their own S3-compatible bucket, such as AWS S3, Backblaze B2, Wasabi, Cloudflare R2 or MinIO. They set this up in the **Backups** card of any of their sites, under *Use my own storage*. The setting covers every site on the account. Administrators can set it up for a customer from the same card.

**How it works:**

- **The panel checks the bucket before using it.** It writes a small file, reads it back and deletes it. The bucket is only used once that check passes. Until then, and whenever it's paused, new backups go to the platform bucket as usual.
- **Saving details without a new secret.** The secret key is sealed to the control vault, and the panel can't open it. So the control worker re-checks the bucket within a minute. *Check again* also asks the worker to check.
- **The control server picks the bucket.** The broker and the control server's own store choose it when they name each backup, and record it in `backups.target_id`. Servers still hold no storage credentials. They only get presigned links for that one object.
- **Backups are still encrypted** with the account's key before they leave the server, so the customer's bucket only ever holds ciphertext.
- **Everything else works as before:** retention deletes, restores, restore tests and downloads all use whichever bucket each backup is in.
- **Removing the storage.** It can't be removed while kept backups are still in it, because those need the credentials. *Pause* sends new backups back to the platform bucket and lets the old ones expire.
- **Not in the locked off-site copy.** Backups in a customer's own bucket aren't copied there, and don't count as *late* for it. They're the customer's to protect, for example with versioning or Object Lock on their bucket.
- **Endpoints must be public HTTPS addresses.** Private, reserved and metadata addresses are refused, as are the platform's own servers. This is checked on every use, not only when saved.
- **Notices and audit log.** The account holder gets an email when the storage changes, is paused or is removed. Each change is recorded in the audit log as `backup.storage_*`.

To turn the feature off for everyone, set `backups.customer_storage` to `false`.

### Downloading a backup

On a site's page, **Backups → Download** next to a finished backup prepares a copy someone can keep.

- **Who can:** admins, the customer, and their people who aren't view-only. View-only logins can't, because a download holds the site's files and database contents.
- **How it's prepared:** the control server fetches the backup from storage and decrypts it into `/var/lib/managehost/downloads/` (private to the panel). It then appears under **Downloads** on the site page.
- **How long it's kept:** `backups.download_hours`, 24 hours by default. The file is then removed. Asking again for the same backup while one is being prepared, or is still ready, reuses it.
- **What's in it:** a `.tar` holding `files.tar.gz` (the `public/` folder), `shared.tar.gz` when the site has shared files, a `.sql` dump of each linked database, and `manifest.json`.
- **Audit log:** asking (`backup.download_request`) and each download (`backup.download`) are recorded.
- **Moving the platform:** `installer/migrate.sh` doesn't copy prepared downloads, so ask again after a move. The backups themselves stay in storage and are listed as before.

### Testing a restore

A backup is only worth something if it restores. **Backups → Test restore** next to a full backup builds a private copy of the site from it and leaves the live site alone. Customers can do this themselves.

1. **The copy.** It's a temporary site at `restore-test.<domain>` on the same server. It's password-protected (the username and password are shown on the site page) and not indexed. It gets its own empty copy of each of the site's databases, and the site's settings with the database names and passwords pointing at those copies. A site deployed from git also gets the live site's release, deployed from the same commit. Scheduled tasks and queue workers don't run on the copy.
2. **The restore.** The server fetches and decrypts the backup, restores its files into the copy, and imports each database dump into its copy. Restored config files (`.php`, `.env`, `.ini`, `.json`, `.yml` and similar) that name a live database are rewritten to name the copy. A site that keeps its database password in its own files therefore can't connect on the copy, rather than reaching live data. The check list says when this happened.
3. **Automatic checks.** These appear on the site page:
   - the backup downloaded and decrypted;
   - how many files were restored;
   - each database's tables and approximate rows;
   - databases missing from the backup;
   - the copy's home page answer, asked straight from PHP-FPM.
4. **The customer checks it.** They open the link, look at pages they know, find something recent from before the backup and sign in if the site has a login. Then they choose one of:
   - **It works – remove the copy**: recorded, and the copy and its databases are removed.
   - **Something's wrong**: they say what. Admins get a critical alert and the copy stays up until it expires, so you can see what they saw.

Details:

- **Who can:** admins, the customer, and their people who aren't view-only. There's one open test per site at a time.
- **Limits and billing:** the copy doesn't count towards the account's site or database limits, isn't billed, isn't backed up, and isn't archived when it's removed.
- **Expiry:** `backups.restore_test_hours`, 48 hours by default after the copy is ready. The control worker then removes it.
- **History:** the site page lists earlier tests and their results. The Security checkup warns about sites without a working restore test in the last 90 days.
- **Audit log:** `backup.restore_test`, `backup.restore_test_verdict`, `backup.restore_test_remove`.

### Restoring by hand (for example, onto a new server)

```bash
aws s3 cp s3://bucket/managehost/panel.example.com/server/2026/20261128-033512-4.tar.mhenc .   # or rclone
mh backup decrypt 20261128-033512-4.tar.mhenc server.tar       # needs backups.encryption_key in secrets.php
tar -xf server.tar          # manifest.json, db-*.sql.gz, config.tar.gz
gunzip -c db-managehost.sql.gz | mysql managehost
```

Site archives contain `files.tar.gz` (the `public/` folder) plus `db-<name>.sql.gz` for each linked database. In the panel, *Restore* on the site page does all of this for you.

### Local copies

- **Deleted sites** are archived, on each server the site was on, to `/var/backups/managehost/<domain>-<timestamp>.tar.gz.mhenc` before removal. A site on network storage also gets a `<domain>-shared-<timestamp>.tar.gz.mhenc`. The archive holds the site's whole home folder (code, `.env`, logs). It's encrypted with the backup key (`backups.encryption_key`) as it's written, so no plain copy ever reaches the disk, and it's root-only.
  - **Expiry:** archives are removed after `sites.delete_archive_days` (30 by default; `0` keeps them).
  - **Older plain archives:** any plain `.tar.gz` archives left by older versions are encrypted in place on the next hourly check, and the plain copy is overwritten before removal. On SSDs and journalled file systems the old blocks may survive until they're reused.
  - **No key:** without an encryption key, deleting a site stops with an error rather than keep a plain copy. Add a key, or set `sites.backup_on_delete` to `false`.
  - **To open one:** `mh backup decrypt <file>.tar.gz.mhenc /root/site.tar.gz`, then `tar -xzf`. Delete the plain copy when you're done.
- **Databases.** Percona XtraBackup is installed for hot physical backups:

  ```bash
  xtrabackup --backup --target-dir=/var/backups/mysql/$(date +%F) && \
  xtrabackup --prepare --target-dir=/var/backups/mysql/$(date +%F)
  ```

  For a single customer database: `mysqldump --single-transaction u3_shop | gzip > u3_shop.sql.gz`.
- Copy `/home/sites`, `/etc/managehost` and the backup folder off the server (restic, borg or rclone).

## Working with a database's data (the Data tab)

Each database has a **Data** tab (**Databases → the database's name**, or **Data** next to it on the site's page). It does what customers would otherwise install phpMyAdmin for, without a separate login or a public admin script:

- **Browse.** Pick a table, then page, sort, search and filter its rows (equals, not equal, greater or less than, contains, doesn't contain, starts or ends with, is or isn't NULL). Values in columns that look secret (passwords and hashes, tokens, API and private keys, two-factor secrets, card numbers, IBANs) are masked until you click them.
- **Edit.** Add, change and delete rows in a form. This works for tables with a primary key, because that is how the panel finds the same row again. Each change runs in a transaction that re-reads the row first.
- **Query.** Run one SQL statement at a time, with highlighting, **Ctrl+Enter** to run, **Explain**, and saved queries for the database.
- **Structure.** Columns, indexes, foreign keys (both ways) and the `CREATE TABLE` statement.
- **Export.** The whole database as `.sql.gz`, one table as `.sql.gz` or CSV, or the result of a query as CSV.
- **History.** Who browsed, ran, changed and exported what, and when.
- **Import** links to the existing SQL import.

### Who can do what

| | Admins and full-access users | View-only users |
|---|---|---|
| Tables and structure | ✓ | ✓ |
| Rows, query results, history, exports | ✓ | No |
| Statements that change data, row edits | After **confirm it's you** | No |

Statements that only read (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, `WITH … SELECT`) run straight away. Anything else asks for the second factor again unless it was given in the last 10 minutes, then runs. Every change is written to the audit log (`database.query`, `database.row_insert`, `database.row_update`, `database.row_delete`) with what changed. Masked values are written as `[hidden]`.

Exports are free and logged: requesting one (`database.export`) and each download (`database.export_download`) are in the audit log. An export can be downloaded for `backups.download_hours` (24 by default), then it is deleted.

The customer who holds the database is **emailed about every export and every download**, with what was exported and who by (an administrator shows as "Name (*your app name* team)"), so data never leaves without them knowing. Customers without a panel login aren't emailed. A person downloading more than `data_browser.export_alert_per_day` (5) exports in a day raises a security event for the team, once a day, and so does a download from an address that person never signed in from. `data_browser.export_notices => false` stops the customer emails (the alerts stay).

### How it works

Nothing new is opened between servers. The panel writes the request to the control database, and **`managehost-dbagent`** on the database's server picks it up (within about 150 ms), runs it and writes back the answer. The panel removes the answer from the control database once it has shown it. A request that isn't picked up within 8 seconds is marked expired and is never run later.

The agent runs each request as one of two MySQL accounts made for that database only, with a new random password each time the agent starts:

- `mh_ro_<id>` can only read, and its session is read-only;
- `mh_rw_<id>` can read and change data and tables. It **can't** create views, triggers, stored procedures or events, or reach any other database.

Neither account can read or write files on the server, `KILL` other queries, change users or grants, or set global variables. The panel also refuses more than one statement at a time, `USE`, `LOAD DATA`, `INTO OUTFILE`, and changes to users, grants and databases. These accounts aren't the site's own database user, so the Data tab doesn't count towards **bulk read** alerts. A **decoy customer** shows up in the Data tab like any other row.

**Limits** (in `/etc/managehost/config.php`):

```php
'data_browser' => [
    'max_rows' => 1000,  // rows a query shows; export as CSV for more
    'timeout' => 30,     // seconds a statement may run
],
```

Exports have no row or time limit. A `DROP TABLE` or `TRUNCATE` run from the Data tab still raises the **Tables dropped** event, but as a warning that names the request and user, because someone confirmed it.

**If the Data tab says the server didn't answer:** run `systemctl status managehost-dbagent` on the database's server, and `journalctl -u managehost-dbagent -n 50` for why.

## Policy links in the panel

To show your company name and links to your Terms, Privacy, Acceptable Use and Cookie policies under the sign-in form and at the foot of every panel page, add to `/etc/managehost/config.php`:

```php
'legal' => [
    'company' => 'WILDYE LIMITED',
    'terms_url' => 'https://wildye.com/terms.html',
    'privacy_url' => 'https://wildye.com/privacy.html',
    'aup_url' => 'https://wildye.com/acceptable-use.html',
    'cookies_url' => 'https://wildye.com/cookies.html',
],
```

Only `https://` links are shown; leave a URL empty to hide it.

## The app and biometric sign-in

The panel installs as an app (a PWA) on iPhone, iPad, Android, Mac and Windows. **Account → Install the app** shows how on each device. It opens in its own window, with shortcuts to Sites, DNS and Activity.

- **Biometric sign-in uses passkeys.** Once someone adds a passkey on a device (**Account → Passkeys**), the sign-in page on that device leads with "Unlock with Face ID or Touch ID", fingerprint or Windows Hello. "Use my password instead" is always there.
  - Passkeys also appear in the email field's autofill suggestions.
  - Signed-in users on a device that supports biometrics see a prompt to set it up, which they can dismiss.
  - The biometric check happens on the device: the panel receives only a signed passkey assertion and never any fingerprint or face data.
  - Passkeys require the device's own verification (Face ID, fingerprint or PIN), and they only work on the panel's address.
- **Nothing sensitive is stored on the device.** The service worker caches only the app's static files and an offline page. Panel pages and data always come from the network (and are sent `Cache-Control: no-store`). Offline, the app shows "You're offline".
- **Nothing needs configuring.** The manifest (`/manifest.webmanifest`), the service worker (`/sw.js`) and `/offline` are served by the panel. The cache is versioned and refreshed on every update.

## Customers: ownership and view-only access

Every site belongs to an account: a customer, or WILDYE itself ("Internal"). Administrators always have full access to every site, whoever owns it. Ownership only decides what a customer sees when they sign in.

- **Choose the customer when creating a site:** use the **Customer** list on **Sites → New site**.
- **Change it later:** an administrator uses the **Customer** card on the site's page, or runs `mh site owner <domain> <customer email|internal>`.
  - The site moves with its staging copies, their databases and its DNS zone.
  - A zone that other accounts' sites still use stays where it is.
  - Both customers' billing is recalculated, and the change is audited (`site.owner`).
  - A staging copy can't be moved on its own: move the site it belongs to.
- **View-only customers:** tick **View only** on the customer's account, or run `mh customer view-only <email> on|off`. This suits a customer who signs in only for transparency.
  - They can see their sites, DNS, backups, deployments, environment, logs, metrics and firewall activity.
  - Every change is refused on the server (HTTP 403), and the panel hides the controls.
  - They can still change their own password, two-factor and passkeys, open the billing portal to update their payment card, and sign out.
  - Values marked secret stay sealed, as for every customer.

Portal access ("Can sign in") must also be on for a customer to sign in at all.

### More than one person per customer

A customer can have several people who sign in. Add them under **People who can sign in** on the customer's page (**Customers → the customer → Add a person**).

- **Their own login:** each person has their own email, password, two-factor and passkeys. They work on the customer's sites, databases, DNS and backups, within the customer's site and database limits.
- **Audit log:** what each person does is recorded under their own name.
- **View only:** tick it per person. For example, a scout group's treasurer can look while the leaders make changes.
- **Edit** sets a new password, view-only, active, or resets their two-factor. Their other sessions end, as for anyone.
- **Remove** signs them out straight away.
- **Deactivating the customer** signs out every person on it, and deleting the customer removes them.
- **Who they are:** people are never customers in their own right, so they don't appear in customer lists, billing or site owner choices. On the Security checkup they count as customer logins.
- **Moving the platform:** they live in the panel database, so `installer/migrate.sh` carries them across with everything else.

## Sign-in security and lockouts

### The browser check on public forms

Sign-in, sign-up, the website's contact form and Desk sign-up check that a browser, not a script, sent them. There's no third party and nothing loads from Cloudflare. Each form carries a puzzle: find a number that, after a random salt, gives a SHA-256 hash starting with 18 zero bits. The browser solves it in the background, which takes about a tenth of a second on a laptop and under a second on an older phone, and only then turns the form's button on. A script sending thousands of attempts has to do that work for every one.

- **One use.** Each puzzle can be answered once and lasts 30 minutes. The panel keeps puzzles in the `human_checks` table, the website signs them, and Desk keeps them in the visitor's session.
- **Harder after failures.** In the panel, an address with 3 or more failed sign-ins in 15 minutes gets puzzles 4 times harder, and with 10 or more, 16 times harder.
- **Settings.** `human_check.enabled` and `human_check.bits` in the panel's config, and `signup.human_check` in Desk's.
- **Without JavaScript.** The form says so and can't be sent. Passkey sign-in doesn't need the check: a passkey already proves there's a person with a device.

- Every administrator must set up a **passkey** or an **authenticator app** at their first sign-in; the panel allows nothing else until they do. Encourage two passkeys (for example, laptop and phone) so losing one device doesn't lock anyone out.
- Passkeys are tied to the panel's domain (`app.panel_domain`). If you move the panel to a new domain, admins sign in with password + authenticator app (or after `mh reset-2fa`) and register new passkeys. To keep the old ones working, list the old origin in `security.webauthn_origins` and keep `security.webauthn_rp_id` at the old registrable domain.
- **Locked out** (lost every device): from SSH, `sudo mh reset-2fa admin@example.com` removes their authenticator app and passkeys. They can then sign in with their password and must set up a new second factor straight away. Another admin can do the same from *Team → Edit → Reset two-factor authentication*.
- Failed passkey and 2FA attempts are written to the panel auth log, so fail2ban bans repeat offenders at Cloudflare.
- **Each authenticator code works once.** The panel remembers the last code it accepted for each account. A code that has been seen, for example on a phishing page or over someone's shoulder, can't be used again, even within its 30 seconds.
- **Other sessions are signed out** when someone changes their password, adds or removes their authenticator app, or removes a passkey. The same happens when an admin sets a new password for them or resets their two-factor (in the panel or with `mh reset-2fa`). The session that made the change stays signed in.
- **Confirm it's you.** Changes that would let someone keep or widen access ask for the second factor again (or the password, for an account with no second factor) unless it was given in the last 10 minutes (`security.confirm_minutes`): passwords and two-factor settings, adding or removing passkeys, team members, SSH keys and site owners, deleting sites and databases, restoring and downloading backups, database rewinds and imports, statements and row changes in the Data tab, unfreezing sites, releasing servers, deploy settings and the site console. Freezing a site, isolating a server and banning an address never ask, so nothing slows down containment.
- **Passwords found in known breaches are refused** when anyone sets one (sign-up, Account, Team). The panel sends Have I Been Pwned's Pwned Passwords service the first 5 characters of the password's SHA-1 and compares the rest itself, so neither the password nor its full hash leaves the server. At sign-in the password is checked again, at most once a week per person; if it has turned up in a breach since, a red banner asks them to change it. If the service can't be reached, nothing is refused. `security.breached_passwords => false` turns this off; the server needs to reach `api.pwnedpasswords.com` over HTTPS.
- **Sessions end after 12 hours** however busy they are (`app.session_max`, in seconds; `0` turns it off), and a session only works in the browser that signed in: the same cookie from a different browser is signed out. After updating to this version everyone is signed out once.

### Failed services and running out

Each server's heartbeat also reads, once a minute:

- **Failed services:** every systemd unit in the failed state, whatever it is (the panel's own services, the sentinel, the database agent, nginx, PHP-FPM, MySQL, Redis, fail2ban, Suricata, and anything installed later). The alert includes the unit's last error lines from its log, so it says why. Fix it, then `systemctl reset-failed <unit>`. Units you expect to fail can be listed in `resources.ignore_units` (patterns such as `cloud-init*.service`).
  `audit-rules.service` (loading the audit rules) fails if a package update moves a program named in ManageHost's rules for destructive programs. Those rules are now written afresh from the programs present before every load, and an update clears the old failure once the rules load.
- **Out-of-memory kills:** the kernel's counter, and which process it killed (from the kernel log).
- **Inodes:** the fullest filesystem. Millions of small files (sessions, cache, mail queues) stop new files being written while the disk still shows free space.
- **Open files:** handles in use against the kernel's limit.
- **MySQL connections:** in use against `max_connections`, and connections refused because it was full.

The thresholds are `resources.inode_percent` (85), `resources.files_percent` (80) and `resources.mysql_percent` (85). The latest reading is kept on the server's row (`servers.resources`); one older than 10 minutes raises nothing, because a silent server is already an *offline* alert.

### Domains

The control server watches every domain the platform serves (each zone, and the registered domain of any site whose DNS is elsewhere):

- **Registration, daily,** from the registry's RDAP service (`rdap.org` finds the right one): when it expires, the registrar, the nameservers and its status. An expiry within `domains.expiry_days` (30) is an alert, and the customer is emailed at 30 days, at 7 days and once it lapses (if they have a login). A domain in redemption or pending delete is critical. A move to another **registrar**, or **nameservers** that change (or that stop being the zone's Cloudflare ones after they were), is a critical security event: it's how domains are stolen. Some country registries don't publish RDAP; those show on the security checkup and are skipped.
- **Certificates, every six hours,** from Certificate Transparency logs via Cert Spotter. Everything public in front of our sites comes from Cloudflare's edge, whose certificates cover the zone and its wildcard (origin certificates come from Cloudflare's own CA and aren't logged). Any other certificate for a customer's names means someone else proved control of that name: a hijack, a dangling DNS record, a phishing copy, or the customer using another service (a mail host, a SaaS on a subdomain). Those are security events; list the names that are expected in `domains.ct_ignore`. The first look at a domain only learns where the log is up to.

Cert Spotter's free limits suit a few dozen domains; with more, put an API key in `domains.certspotter_token` (in `secrets.php`). DNS records changed in Cloudflare outside the panel are reported by the Cloudflare account watch. `domains.watch => false` and `domains.ct => false` turn these off. The control server needs HTTPS to `rdap.org` (and the registries it redirects to) and `api.certspotter.com`.

### Telling people about their account

Each browser someone signs in from gets a long-lived random cookie (`mh_device`, stored only as a hash), and the panel remembers the countries they've signed in from (Cloudflare's `CF-IPCountry`). The person is emailed when:

- they sign in from a **browser** that hasn't been used for their account before, or from a **country** they haven't signed in from (with the browser, address and country, and what to do if it wasn't them);
- their **password** is changed, their **authenticator app** is turned on or off, or a **passkey** is added or removed;
- an administrator **resets** their password or second factor, or **changes their email** (the old address is told too);
- someone is **added to or removed from** their customer account, or an **SSH key** is added to one of their sites;
- one of their databases is **exported** or an export is **downloaded** (see the Data tab, above).

The first sign-in after updating only learns the browser, so nobody is emailed about the one they always use. Everyone can see their browsers on their **Account** page under *Where you've signed in*, **forget** one (signing in from it again is then emailed as new), **sign out everywhere else**, and see the recent emails about their account.

For the team, these are **security events** (alerted at once, and listed under Security → Events):

| | |
| --- | --- |
| A new administrator, or someone made an administrator | critical |
| An administrator's two-factor removed, by themselves or by another admin | critical |
| An administrator signing in from a new country | warning |
| More than `data_browser.export_alert_per_day` exports downloaded by one person in a day | warning (critical above 3 ×) |
| An SSH key added, or an export downloaded, from an address the person didn't sign in from and never has | warning |

The emails are sent by the control worker through GhostParse (`mail.ghostparse.api_key`, `alerts.from`); the panel's web process can't read that key, so it queues them. One that can't be sent within 3 days is dropped rather than sent late. `security.account_notices => false` stops them.

## Panel access gate

Set `panel.allowed_ips` to the addresses and ranges your team works from, and the panel answers everyone else with a bare 404, sign-in page included:

```php
'panel' => ['allowed_ips' => ['203.0.113.7', '198.51.100.0/24', '2001:db8:10::/48']],
```

The server itself (and `127.0.0.1`) is always let in. What stays open, because other systems call it: deploy and Stripe webhooks, node and edge enrolment, the edges' config and reports, decoy credentials' endpoints, import downloads, export uploads, and the website's attack statistics (`/public/*`). The security checkup warns while the list is empty. If you lock yourself out, edit `/etc/managehost/config.php` on the control server over SSH.

**Customers from anywhere.** With self-service sign-up, customers have to reach the panel from wherever they are. Set `'customers_anywhere' => true` under `panel`. Then, from outside the gate, the sign-up and sign-in pages and customers' own pages answer as normal. Admin pages still answer with a bare 404. An admin account can't sign in from outside, with a password or a passkey: it fails like a wrong password, and is logged for fail2ban. An admin session used from outside gets the same 404. The gate still keeps your team's side of the panel to your own addresses. Cloudflare Access in front of the whole panel would stop customers too, so use `allowed_ips` for the team when customers sign in from anywhere.

### Cloudflare Access in front of the panel (optional)

Cloudflare Access makes everyone sign in at Cloudflare (with a one-time code by email, or your identity provider) before a request reaches the panel. The panel then checks Access's signed token on every request, so it can't be reached by going round Cloudflare. It works alongside `panel.allowed_ips`, or instead of it if your team's addresses change.

Set up Access **first**, then tell the panel. The other way round, the panel answers 404 until Access is in place.

**1. Choose how people sign in.** In the Cloudflare dashboard open **Zero Trust**. Under **Settings → Authentication**, *One-time PIN* (a code by email) works with no setup; add Google, Microsoft Entra, GitHub or another provider if you use one. Note your **team domain** under **Settings → Custom pages** (or **Team name**): `<team>.cloudflareaccess.com`.

**2. Protect the panel.** **Access controls → Applications → Add an application → Self-hosted.**
- Name: `ManageHost panel`. Public hostname: the panel's domain (`app.panel_domain`), no path. Access only works on a proxied (orange-cloud) hostname: check the panel's DNS record is proxied, or Access never sees the requests and step 5 locks everyone out.
- Session duration: 24 hours is reasonable (the panel's own session ends after 12 hours anyway).
- Policy: **Allow**, *Include → Emails* listing each administrator (or *Emails ending in* your domain).
- Optional, stricter: add a *Require* rule such as *Country*, or *Valid certificate* to require a client certificate on your team's devices (upload your CA under **Settings → Resources/mTLS** and associate the panel's hostname first).
- Save, then open the application and copy its **Application Audience (AUD) Tag**.

**3. Leave open what other systems call.** These paths have their own protection (signatures or single-use tokens) and are called by GitHub, Stripe, new servers and the decoy credentials, which can't sign in to Access. Add **one more self-hosted application** with the same hostname and these paths, and a single policy with action **Bypass**, *Include → Everyone*:

| Path | Called by |
|---|---|
| `/hooks/*` | GitHub/GitLab deploy webhooks, Stripe |
| `/enrol/*` | New servers joining |
| `/edge/v1/*` | WILDYE edge servers fetching their config and reporting (every request is signed) |
| `/imports/*/download` | Your database server fetching uploaded SQL files. Not `/imports/*`: your own uploads use `/imports/…` too, and a bypassed path reaches the panel without Access's token, so they would get a 404 |
| `/exports/*/upload` | Your database server sending a finished export |
| `/c/*` | Decoy credentials (an intruder using them must reach the panel to be caught) |
| `/public/*` | The website's attack statistics and threat map, which fetch rounded counts from the panel |

Cloudflare uses the most specific path, so these bypass while everything else needs a sign-in. Keep the paths exactly this narrow: on a bypassed path Cloudflare doesn't send Access's token, and the panel answers anything there that isn't one of these machine routes with a 404.

**4. Check it.** In a private browser window, open the panel: you should get Cloudflare's sign-in page, and after signing in, the panel's own sign-in.

**5. Tell the panel.** On the control server, add to `/etc/managehost/config.php` (merge into an existing `'panel'` entry if there is one, keeping `allowed_ips`):

```php
'panel' => [
    'access' => [
        'team_domain' => 'yourteam.cloudflareaccess.com',
        'aud' => ['<the AUD tag from step 2>'],
    ],
],
```

Then check it took effect:

```bash
sudo mh check                       # config still loads
curl -s https://yourteam.cloudflareaccess.com/cdn-cgi/access/certs | head -c 200   # the server can fetch Access's keys
```

Reload the panel in your browser: it should still work. The **Security checkup** shows *Panel access gate* as OK. Anyone who reaches the server directly, without passing Access, now gets a 404.

The panel fetches Access's public keys hourly and keeps the last good ones if Cloudflare can't be reached. The server itself is always let in, so `mh` and the health checks keep working.

**Locked out?** Over SSH on the control server, empty `aud` (`'aud' => []`) in `/etc/managehost/config.php`; the panel stops asking for Access straight away.

#### WILDYE's panel (live since 29 December 2026)

`panel.wildye.com` is behind Cloudflare Access, with the panel checking Access's token on every request.

| | |
|---|---|
| Team domain | `wildye.cloudflareaccess.com` (Cloudflare One, Zero Trust Free plan) |
| Sign-in | One-time PIN (a code by email) |
| Application **ManageHost panel** | `panel.wildye.com`, no path. Policy **Admins**: Allow, Include → Emails, one per administrator. Its AUD tag is in `panel.access.aud` on the control server |
| Application **panel** (machine paths) | `panel.wildye.com` with the seven paths in step 3, `imports/*/download` included (not `imports/*`). Policy **Machines**: Bypass, Include → Everyone |

- **A new administrator** needs adding to the **Admins** policy (Cloudflare One → Access controls → Policies) as well as in the panel, or they stop at Cloudflare's sign-in. Remove people from both when they leave.
- **Customers don't use `panel.wildye.com`**: only the emails in **Admins** get past Cloudflare there. Customers sign up and sign in at `my.wildye.com` instead (below), which has no Access application. Don't add one, and don't make an Access application with a wildcard (`*.wildye.com`) that would cover it.
- **Passkeys** are unaffected: the panel's address doesn't change. Sign-in is Cloudflare's code, then the panel's own passkey or authenticator code.
- **The installed app (PWA)** works through Access. On an iPhone, the Home Screen app keeps its own cookies, so it asks for Cloudflare's code once inside the app. Push notifications don't pass through the panel, so they arrive regardless. A tab left open past Access's session stops updating live until it's reloaded.
- **Never widen the bypass paths.** On a bypassed path Cloudflare sends no Access token, so the panel answers anything there that isn't a machine route with a 404. That is why the import row is `imports/*/download`: `imports/*` also covers administrators' own SQL uploads, which then fail.

### The customers' address

With the gate on (addresses or Cloudflare Access), customers get their own address for the panel, for example `my.wildye.com`. The same panel answers it, outside the gate, but only with customer pages:

- Sign-up, sign-in, and everything a customer can see, from anywhere.
- Admin pages, admin accounts (sign-in is refused, by password or passkey) and the routes other systems call (webhooks, edges, enrolment, SQL downloads, decoy credentials) get a bare 404 there. Those stay on the panel's own address. The website's public figures (`/public/*`) answer on both, so the website works whichever address `PANEL_URL` has.
- Customers' passkeys belong to the customers' address. Sessions are separate: signing in on one address doesn't sign you in on the other.
- Links in emails to customers (sign-up, account ready, welcome, invoices, the monthly report, Desk) and Stripe's return addresses use it.

**To set it up:**
1. In `/etc/managehost/config.php`, under `'panel'`: `'customer_host' => 'my.wildye.com',`
2. `sudo mh panel-ssl`. It adds a proxied DNS record for the address (its zone must be in the Cloudflare account the panel uses), reissues the panel's origin certificate to cover it, and adds it to the panel's web server. Without that step, updates leave it out and say so.
3. Open `https://my.wildye.com/login`: it should show the sign-in page with no Cloudflare Access step. `https://my.wildye.com/servers` should be a bare 404.
4. On the website, set `PANEL_URL` to `https://my.wildye.com`.

Leaving `customer_host` empty (the default) turns it off.

## Security checkup

**Security checkup** in the admin menu (`/security`) lists the platform's security gaps, most urgent first. It's worked out each time you open it, from what the panel already knows plus what each server reports.

| Area | What it checks |
|---|---|
| People and sign-in | <ul><li>Administrators with no second factor, or only one device</li><li>Administrator accounts unused for 90 days</li><li>Customers who can sign in</li><li>The panel open to every address (`panel.allowed_ips` empty and Cloudflare Access not set up)</li><li>How long idle sessions last</li></ul> |
| Backups | <ul><li>Off-site backups switched on</li><li>Sites without a successful backup in the last 26 hours</li><li>Backups that failed in the last day</li><li>Backups uploaded without encryption</li></ul> |
| Sites | <ul><li>The web application firewall only detecting instead of blocking</li><li>The PHP lock off</li><li>The code lock off for git-deployed sites</li><li>No outbound allowlist being enforced</li><li>SFTP passwords</li><li>Live sites with debug output on (`APP_DEBUG`, `WP_DEBUG` and the like) or serving source maps</li><li>PHP versions near or past the end of security fixes</li><li>WordPress files that don't match WordPress.org</li><li>WordPress updates waiting</li></ul> |
| Servers | <ul><li>Servers not reporting in</li><li>Security updates waiting</li><li>Reboots pending</li><li>Automatic patching off</li><li>The firewall (ufw) off</li><li>fail2ban not running</li><li>SSH accepting passwords for your team, or root signing in with a password</li><li>Clocks not synchronised</li><li>Malware found in sites' files, scans not running, or old virus signatures</li><li>Files changed outside an update, or integrity checks not running</li><li>auditd or its rules not running</li><li>The network intrusion detector (Suricata) not running</li><li>Nodes not verifying the control database's certificate, and that certificate expiring</li><li>No vulnerability scan in three months, or critical and high findings in the last one</li><li>Servers asking for backups they may not have</li><li>Security events in the last 7 days, sites marked compromised, and sites frozen or servers isolated</li><li>Servers not sending their logs, or logs not archived off-site</li></ul> |

Each server reports the SSH, clock, firewall and fail2ban settings with its update check, every six hours, and again after its daily scan. Until a server has reported, those checks show as *Consider* with "Not reported yet". Site SFTP accounts are set separately from the main SSH settings: they show under *Sites*.

## Host security tools: chrony, auditd, AIDE and ClamAV

The installer and `update.sh` put these on every server (without recommended packages, so no mail server comes with them). To leave them out, set `MH_SECURITY_TOOLS=no`.

| Tool | What it does | Where |
|---|---|---|
| chrony | Keeps the clock right: log times, two-factor codes and certificates depend on it | `chronyc tracking` |
| auditd | Records changes to accounts, sudo and SSH settings, sign-ins, every command a person runs as root, changes to ManageHost's keys and config, clock changes, kernel modules, and denied file access | Rules: `/etc/audit/rules.d/managehost.rules`. Search with `ausearch -k mh-root-commands` (keys all start `mh-`) |
| AIDE | File integrity: programs, libraries, `/boot`, `/etc` and the panel's code, compared every day with a baseline | Config: `/etc/managehost/aide.conf`. State: `/var/lib/managehost-state/integrity/` |
| ClamAV | Malware in the sites' files. freshclam updates the signatures | State: `/var/lib/managehost-state/malware/` |

`managehost-host-scan.timer` runs the integrity check and the malware scan once a day, between 02:00 and 05:00, at idle priority. Each server then reports to the panel. Findings show in the security checkup and are emailed to administrators: malware as critical, file changes as a warning.

```bash
mh integrity status                   # last check, baseline and what changed
mh integrity check                    # check now
mh integrity accept --reason="…"      # you made the change: take a new baseline (recorded in history.log and the audit log)
mh malware status                     # signatures, last scan, findings
mh malware scan [--full]              # scan now (normally only files changed since the last scan; a full scan once a week)
mh malware ignore <path>              # a checked false positive; reported again if the file changes
mh host-scan                          # both, then report to the panel (what the timer runs)
```

**What counts as a change.** Some files are left out of the integrity check because ManageHost changes them in normal work:
- site users in `/etc/passwd` and `/etc/group` (auditd records who changed them instead);
- site vhosts, PHP pools, Supervisor programs and SSH keys;
- firewall rules and certificates.

Other configuration the panel rewrites is still watched, but explained: a site's WAF rules (`/etc/managehost-waf/sites/`), Redis and database-proxy settings, and the isolation rules. Every file the panel writes or removes under `/etc` is recorded (content hash, mode, owner) in `managed.json` beside the baseline. A change is not reported when the file is exactly as the panel left it, or gone because the panel removed it. The same file edited by anyone else, or with its permissions changed, is reported. Taking a new baseline starts the record again.

Updates and patching don't need accepting by hand:
- `update.sh` takes a new baseline when it finishes.
- After apt has run, a changed file is accepted only if a package owns it **and** `dpkg --verify` still matches it to that package.
- A new file in `/usr/local/bin`, or an edited config file, is still reported.

Every check also runs `dpkg --verify`. So a packaged program changed behind apt's back is reported, unless it already differed when the baseline was taken.

**Malware findings are never deleted automatically.** A false positive mustn't take a customer's site down. For each file:
1. Look at it.
2. Clean the site, or restore a backup.
3. Rotate the site's secrets.

`clamscan` loads the whole signature database, about 1.2 GB of memory. A server with less than `security.malware_min_memory_mb` free (default 1500) skips the scan, and the checkup says so. Files larger than `security.malware_max_file_mb` (default 25) aren't scanned.

**Keeping the logs.** auditd keeps its own logs on the server (`/var/log/audit/`, rotated). Each server also sends them to the control server as they're written: see *Logs off the server* below.

## Watching for break-ins: the sentinel and decoy credentials

`managehost-sentinel` runs on every server. Each second it reads the new lines of the audit log; every few seconds it sends the server's logs to the control server; every 15 seconds it checks the decoy database accounts. Everything it finds is a *security event*: listed under **Security checkup → Security events** (`/security/events`), emailed to administrators straight away, and kept for a year.

| Event | What it means | What happens |
|---|---|---|
| **A site's PHP started a program** | Site PHP pools can't run commands, so a shell or other program whose parent is PHP-FPM means someone got round that: a web shell or an exploit. `mail()` running sendmail is the one exception. | Critical alert; the site is marked compromised and **frozen** |
| **Destructive command** | Formatting or wiping a disk (`mkfs`, `wipefs`), `dd` onto a disk, `shred`, flushing the firewall (`iptables -F`, `nft flush ruleset`), `kill -9 -1`, or `rm -r` of a system folder, the sites folder or a site's home, `public`, `shared` or `releases`. `rm` counts when a site user or someone signed in runs it, not ManageHost's own clean-up. | Critical alert; three within ten minutes with nobody signed in **isolate the server** |
| **Tables dropped** | A `DROP TABLE` or `TRUNCATE` in a database's binary log outside a restore or import. While the database's deploy window is open, or for apps that change their own tables, it's a warning. | Critical alert (or warning) |
| **Decoy credentials used** | See below | Critical alert; the site is marked compromised; the address is banned on every site for 30 days; a decoy *database* sign-in also **freezes** the site |
| **Attack tools** | The daily host scan found a listener on port 8787 or 8788, a mitmproxy certificate authority, or a process sending its traffic through a proxy that trusts one. | Critical alert |

**Decoy credentials.** Each site gets a `shared/.env.backup` that looks like an old copy of its settings. It's readable by the site and its PHP, but nothing reads it in normal running. It holds:
- a database user (`svc_backup_<site id>`) that can sign in but has no rights;
- a cloud storage key whose endpoint is a decoy address on the panel (`/c/<token>`);
- a panel address and password.

Any use of them means someone has read the site's files. The panel's sign-in page gives the same "wrong password" answer as for any other account, so nobody can tell. Turn them off with `security.canaries = false`.

**A site marked compromised** shows a red banner on its page and fails the security checkup until an administrator marks it clean (**Mark as clean** on the site's page; recorded in the audit log). Before you do:
1. Find how they got in: a web shell, a stolen password or a vulnerable plugin.
2. Clean or restore the site.
3. Rotate the site's secrets.

```bash
systemctl status managehost-sentinel     # on each server
mh sentinel --once                       # one round in the foreground
ausearch -k mh-site-exec                 # programs started by site users
ausearch -k mh-destructive               # disk, firewall and process-killing tools
```

## Watching for data theft: bulk reads and decoy customers

These two features watch for someone **taking** data, which the other checks can miss if the attacker uses the site's own logins.

### Bulk reads

The control server compares each site's reads with what is normal for that site:
- **Database rows read**, per minute, from MySQL's per-user statement counters. These are checked every minute on each database server.
- **Bytes sent to one address**, per hour, from the site's access log. Only successful responses count.

| Event | When | What happens |
|---|---|---|
| **Bulk database read** (`bulk_read_db`) | A site's database user reads more rows in a minute than `factor` × its usual peak (the 95th percentile of the last 14 days), and more than `db_rows_floor` | Critical alert, once an hour per site |
| **Bulk download** (`bulk_download`) | One address downloads more in an hour than `factor` × the site's usual peak for one address, and more than `http_mb_floor` MB. The alert lists the paths that sent the most. | Critical alert, once an hour per address |

**Learning what's normal.** For the first two days (fewer than 48 hours of history), the limit is 5 × the floor, so a new site doesn't alert on its first busy hour.

**Alert only by default.** A bulk read can be a real export or report. To also **freeze** the site automatically, add `bulk_read_db` (or `bulk_download`) to `security.auto_freeze_on`.

**Known heavy users.** Add the addresses or ranges of integrations that download a lot (a reporting tool, a partner's sync) to `data_watch.ignore_ips`.

```php
'data_watch' => [
    'enabled' => true,
    'factor' => 10,             // times the site's usual peak
    'db_rows_floor' => 100000,  // rows a minute, at least
    'http_mb_floor' => 500,     // MB an hour from one address, at least
    'ignore_ips' => ['203.0.113.0/24'],
],
```

### Decoy customers

A decoy is a made-up customer row put into a site's own database, for example in `users`, `customers` or `wp_users`. It has an email address at a domain you own, and a username that no real person has. Nobody should ever see, email or look up that person. So if they show up anywhere, someone has a copy of the table.

**Two ways a decoy gives the theft away:**
- **Mail to the decoy's address.** Mail to the decoy domain is forwarded to the panel. Mail from the site's own domain (its password resets or newsletters) is just logged. Mail from anyone else is a critical **decoy mail** event: someone is using the stolen list, by spamming, phishing or testing the addresses.
- **The decoy in a request.** If the decoy's username or address appears in a request to the site, for example someone trying to sign in as them, that is a critical **decoy seen** event with the requesting address.

**Setting it up:**
1. **Register a domain** used only for this. It shouldn't look linked to you. Point its MX at a mail service that can forward inbound mail to a webhook, such as Mailgun routes, SendGrid Inbound Parse, Postmark inbound or Cloudflare Email Workers.
2. **Make a secret:** `openssl rand -hex 24`.
3. **Forward all of the domain's mail** to `https://<panel>/hooks/decoy-mail/<secret>`. The hook accepts form posts or JSON, and raw MIME.
4. **In `/etc/managehost/secrets.php` on the control server**, set:

```php
'data_watch' => [
    'decoy_domain' => 'example-decoy-domain.com',
    'decoy_webhook_secret' => '…',  // the value from step 2
],
```

5. **On a site's page → Databases**, an admin clicks **Add decoy customer** for each database that should have one.

**Decoys are opt-in, one database at a time**, because a decoy is a row in the customer's own data. Tell the customer before you add one. A decoy can:
- appear in their admin screens and customer counts;
- receive their newsletters;
- be included in their exports.

The panel only adds a decoy where it can do so safely:
- the table has an email column and a single-column primary key;
- every other required column can be filled in (a text, number, date or enum column, or one with a default);
- no required column has to link to another table.

Otherwise the decoy shows as **failed** with the reason. **Remove decoy** deletes exactly that row again.
Once a decoy has been added, its address is watched even after it is removed, because a copy taken earlier still contains it.

## Network intrusion detection (Suricata)

Every server runs Suricata on its main network interface with a short rule set of ManageHost's own (`/etc/managehost/ids/managehost.rules`), not the thousands of general rules, so it uses little CPU (capped at half a core and 512 MB) and every alert is worth reading. It looks for:

| Rule | Severity |
|---|---|
| Traffic from known implant and interception tools: their user agents, a server answering on port 8787, their marker text in requests or responses, look-ups of `mitm.it` | Critical |
| A server used as an attack tool's redirector or relay: its agent's user agent, polling a relay for jobs (`/agent/poll?name=…&timeout=…`), a redirector's server name or `X-Redirector-Target` header, something answering on port 8790 or 8791 | Critical |
| Cryptocurrency mining (stratum `mining.subscribe`, XMRig sign-ins) | Critical |
| Shell output (`uid=… gid=…`) leaving the server | Critical |
| Connections out to common reverse-shell ports (4444, 1337, 31337) or IRC | Warning |
| `curl`, `wget`, Python or Go fetching a `.sh` script over plain HTTP | Warning |

Alerts are written to `/var/log/suricata/managehost-alerts.json`; the sentinel reads them every second and turns each into a **network** security event (one per rule, pair of addresses and hour), emailed like the others. They never freeze or isolate anything by themselves: look at the event and contain if it's real (see [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md)). The alert file is also sent off the server with the other logs (source `ids`).

```bash
systemctl status suricata
suricata -T -c /etc/managehost/suricata.yaml     # check the configuration
tail -f /var/log/suricata/managehost-alerts.json
```

Install without it with `MH_IDS=no`; stop the sentinel reading alerts with `security.ids = false`. Traffic to sites arrives over TLS from Cloudflare, so Suricata sees the server's own outbound traffic and plain-text connections, which is where an intruder's tools show up.

## Containment: freeze a site, isolate a server

When someone has got in, the first job is to stop it spreading. Both actions are one button, recorded in the audit log, and listed under the security checkup until they're undone. The steps around them are in [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md).

**Freeze a site** (**Freeze** at the top of the site's page; administrators):
- visitors get the suspended-site page;
- its PHP pool, workers, scheduler and every process of the site user are stopped, and SFTP/SSH sign-in is refused;
- its database users can only read (`SELECT`, `SHOW VIEW`), and their open sessions are killed;
- deploys, rollbacks and console commands are refused;
- the site is marked compromised.

**Unfreeze** puts all of that back (workers and scheduler as the site's settings say). The site stays marked compromised until you mark it clean.

**Isolate a server** (**Isolate** on the server's page; not the control server):
- the server's firewall drops every new outbound connection except to the control server (replies to visitors still go out). Nothing on it can send data away, fetch tools or reach the other servers. It's applied again at boot;
- sites that also run on other servers stop being sent to it;
- deploys and console commands for any site on it are refused;
- two minutes later (or as soon as it has applied its firewall) the control server **locks its database account** and ends its sessions, so it can no longer read or change anything. That part doesn't depend on the server: an intruder with root can undo its firewall, but not the lock.

Once its account is locked the server can't report in or send logs, so it shows as offline and the log-shipping alert fires: that's expected. If it's the primary of a database cluster, the cluster fails over as for any server that stops answering. Sites placed only on an isolated server keep answering visitors: freeze the ones that are affected. **Release** unlocks its account, removes the firewall rules and puts its sites back in rotation. Release only a rebuilt server, or one you're sure is clean.

**Automatic containment** (config, `security`):

| Setting | Default | What it does |
|---|---|---|
| `auto_freeze` | `true` | Freeze a site when one of `auto_freeze_on` happens to it |
| `auto_freeze_on` | `['site_shell', 'canary_db']` | A program started by its PHP; its decoy database login used |
| `auto_isolate` | `true` | Isolate a server where `auto_isolate_after` destructive commands ran within ten minutes, all by something that never signed in (a service, cron, or an intruder who got in some other way). Your team's commands are recorded with who signed in, and don't count. |
| `auto_isolate_after` | `3` | |

```bash
nft list table inet managehost_isolate     # on an isolated server
mysql -e "SELECT user, host, account_locked FROM mysql.user WHERE user LIKE 'mh_node_%'"   # control server
```

## Logs off the server

Someone who takes over a server can't erase what was logged there, because the logs have already left (PCI DSS 10.3.3). Every few seconds, each server's sentinel sends the new lines of these logs to the control server:
- the audit log, `auth.log` and fail2ban's log;
- nginx's error log, the WAF's audit log, the probe monitor's alerts and the outbound allowlist's lookups;
- the panel's sign-in log;
- each site's `access.log` and `error.log` (`logs.site_logs`);
- on the control server, the panel's audit trail.

Each server's database account can add log chunks but not read, change or remove them, and it can't pose as another server. A chunk with no lines goes every five minutes as a heartbeat. A server that stops sending for 15 minutes raises a critical alert: its sentinel is stopped, or someone stopped it.

Every hour the control server packs each server's chunks into one archive in the backup bucket and removes them from its database. Archives are encrypted with the platform backup key (`backups.encryption_key`), each chunk carries a SHA-256 hash that's checked on reading, and they're kept for `logs.retention_days` (default 365). Without off-site backups, the chunks stay in the control database for that long instead, and the checkup warns.

```bash
mh logs fetch --server=2 --since="2026-12-01 09:00" --until="2026-12-01 10:00" --source=auth
mh logs fetch --server=3 --source='site:shop.example.com:*' --grep='POST /wp-login'
mh logs archive --force                  # pack what's waiting now
```

Each line is printed as `<source><tab><line>`. The time filter works on when each chunk was sent, so widen it by a minute or two. The archive objects are under `<prefix>/<panel domain>/logs/server-<id>/` in the bucket. Like backups, servers can't delete them: only the control server holds the storage credentials.


### Daily log review (since v0.74.0)

PCI DSS 10.4.1.1 allows the daily log review to be automated. The control server reads every line each server ships before the line is archived, and counts what each line is. Nothing is sent outside your servers.

**Alerts sent as soon as they happen** (emailed with the other alerts; listed on Security events as "Found in the logs"):

- an SSH sign-in from an address that account hasn't used before;
- root signing in over SSH;
- a Linux account added to `sudo`, `adm`, `wheel`, `admin` or `root`;
- a severity-1 network IDS (Suricata) alert.

**The morning review.** Each morning, at `logs.review_hour` (7:00 local time by default), the day before is compared with the seven days before it. The review flags:

- **things seen for the first time:** a new SSH address, a new sudo command, a new IDS signature, a new nginx critical error, a new PHP fatal error, and Linux accounts that don't belong to a site;
- **counts at least three times their normal level:** failed SSH or panel sign-ins, fail2ban bans, nginx critical errors, audit events, IDS alerts, and each site's 5xx responses and PHP fatal errors;
- **auditd keys that should hardly ever fire:** `mh-keys`, `mh-modules`, `mh-time`, `mh-sshd`, `mh-audit-*`;
- **missing logs:** a server whose `auth` or `audit` log went quiet, or that sent no logs at all.

The review is emailed to every administrator who gets alerts and is kept under **Security → Log review**. Mark each review as reviewed there, with a note: this is your evidence that the review was followed up.

**The first seven days.** The review learns what's normal. New things are recorded but not flagged, except root signing in.

**Settings:**

- `logs.review` turns the review on or off.
- `logs.review_hour` sets when the review is emailed.
- `logs.review_email` is `always`, `attention` (only when something is found) or `off`.

To run a review by hand: `mh logs review --day=YYYY-MM-DD [--email]`.

Archiving waits for the review to read each line. If the review stops working, archiving carries on regardless.

## Vulnerability scans

PCI DSS 11.3.1 asks for an internal vulnerability scan at least every three months, and a rescan after fixing anything high-risk. ManageHost scans every `security.vuln_scan_days` (default 30). To scan now, use **Security checkup → Vulnerability scans → Scan now**, or run `mh vulnscan run`.

A scan has three parts:

| Part | Runs on | What it checks |
|---|---|---|
| Packages | every server | Installed packages against Ubuntu's security notices (USN OVAL data from security-metadata.canonical.com, evaluated by OpenSCAP). An authenticated scan: it reads what is actually installed. |
| Dependencies | every server | `composer audit` of each site's `composer.lock` against the Packagist advisory database. It only reads the lock file: plugins and scripts are off. |
| Network | the control server | nmap of every server's public and private addresses: open TCP ports and the TLS versions and ciphers on each. |

**How findings are ranked:**
- **Packages** use Ubuntu's own priority for the notice, which weighs how the flaw can be reached on Ubuntu. The highest CVSS score is shown alongside. This is the risk ranking for requirement 6.3.1: put it in the policies.
- **Dependencies** use the advisory's severity.
- **Network:**
  - *high*: a service that should never be exposed (Telnet, FTP, Redis, Memcached…), or TLS 1.0/1.1;
  - *medium*: any port not in `security.scan_expected_ports` (default 22, 80, 443, 3306), or weak ciphers.

Each scan's page lists the findings and how to fix each, plus how many findings from the previous scan are gone. The checkup turns red when:
- the last scan found anything critical or high;
- no scan has finished in three months.

Administrators are emailed when a scan finds critical or high issues. Most package findings are fixed by security updates: the patch window, or **Servers → Update now**. A notice fixed only in Ubuntu Pro (ESM) says so. Scans are kept for two years as evidence.

```bash
mh vulnscan run               # start one
mh vulnscan list              # recent scans and their totals
mh vulnscan show <id>         # each server's result and every finding
```

Settings (in `config.php`, under `security`):
- `vuln_scan_days`: how often scans run (0 turns the schedule off);
- `scan_expected_ports`: ports that are meant to be open;
- `scan_ports`: the ports nmap checks (default all, `1-65535`);
- `oval_url`: where the security data comes from.

The external quarterly scans by an Approved Scanning Vendor (11.3.2) and the yearly penetration test (11.4) are still needed: this doesn't replace them.

## Checkout monitoring

For sites that take card payments on the processor's own page or in its iframe (SAQ A). PCI DSS 6.4.3 and 11.6.1 ask the merchant to keep a list of the scripts on the pages that lead to payment, and to be alerted when those pages or their security headers change. The **Checkout** tab on each site does this.

**Adding a page.** Enter its path (for example `/checkout/` or `/basket/`) and the processor: Stripe, PayPal, Square or GoCardless, or another one with its hosts listed. Add every page that links to, redirects to or frames the payment page.

**Each check.** The control server fetches the page every 24 hours (`checkout.check_hours`), and when you press **Check now**. It goes through Cloudflare, as a visitor would. It records:

- every script on the page (`<script src>`, inline scripts, module preloads). Each external script is downloaded and its SHA-256 hash kept. Inline scripts are hashed after long token-like strings and timestamps are blanked, so a new nonce on each visit isn't counted as a change;
- the security headers: Content-Security-Policy (and report-only), HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy;
- where payment iframes, off-site forms and payment links point.

The fetcher only follows `https://` addresses that resolve to public IPs. It never follows redirects.

**Baseline.** The first check waits for an administrator to approve it. Once approved, its scripts are the page's authorised list. A later check that differs raises a **critical alert** that says what changed: a new, removed or changed script, a header that changed, or a payment target added or gone. If the change was yours (a plugin or theme update), look through the check and approve it as the new baseline. If it wasn't, treat it as a break-in (see the incident runbook).

**Wrong payment target.** If an iframe, form or payment link points anywhere other than the processor's hosts, it is a separate critical alert. A check like that can't be approved.

**Content-Security-Policy.** In the same tab, the policy can be **off**, **report only** or **enforced**. It is sent on the monitored paths only, and built from the approved scripts' origins and the processor's hosts:

- `script-src` lists those origins. It adds `'unsafe-inline'` when the page has inline scripts, as WordPress and WooCommerce pages do;
- `frame-src` and `form-action` cover the processor and the page's own site;
- `object-src` is `'none'` and `base-uri` is `'self'`.

Browsers report violations to the site itself, at `/.well-known/mh-csp-report`. nginx logs each report to `/var/log/managehost/csp-reports.log`; it never reaches the site's code, and the WAF doesn't inspect it. Reports are rate-limited per address. The worker on each server records them, and they appear in the tab for 90 days.

Start with report only. Enforce once a week or two passes with no reports from scripts that should be there.

Checks are kept for 400 days, which gives 12 months of evidence. Baselines are kept for as long as the page is monitored.

## SFTP / SSH

- Access is set per site on its page (*Off*, *SFTP only*, or *SFTP + shell*). Only admins can choose shell.
- Customers connect to `server.ssh_host` (`--ssh-host`, the server IP by default) as the site user (`mh_siteN`). Don't use a Cloudflare-proxied hostname for SSH.
- Config: `/etc/ssh/sshd_config.d/10-managehost.conf`; keys: `/etc/ssh/managehost_keys/`. Check with `sshd -t`.

## Administrators' logins on the servers

Each administrator can have their own Linux account on every server, for SSH, instead of signing in as root. On **Account → Server login** they set a username and paste their SSH public keys, one per line. Saving, and removing, ask them to re-enter their password or use a passkey first, and they get an account notice by email.

- **Where:** the control server, every web server and the email server. Servers that join later get it within a minute. The WILDYE edge servers aren't included: they don't run the ManageHost agent.
- **What it is on a server:** a normal account in the `mh-admins` group, with no password (keys only) and `sudo` without a password (`/etc/sudoers.d/managehost-admins`). Its keys are written to its own `~/.ssh/authorized_keys`, and ManageHost replaces that file each time, so keys added there by hand don't last. Use the Account page.
- **Kept in step:** the control worker compares every server with the current set each minute. Switching an administrator off, or making them a customer, takes their login off every server without anything else to do. The card lists each server and how its last change went.
- **Removed:** the account is locked and expired, its keys are taken away, its sessions are ended and it moves to `mh-admins-off`. Its home folder is kept. Adding it back opens it again.
- **Never touched:** an account that already exists on a server but wasn't made by ManageHost. That server reports *already exists … left alone* on the card, and the other servers carry on. Rename the existing account, or choose another username.
- Usernames: 2 to 32 lowercase letters, digits, `-` or `_`, starting with a letter. System names (`root`, `ubuntu`, `www-data` and so on), anything starting `mh-`, and sites' own account names are refused.

**Before you turn off root logins:** save your login, wait until every server shows *Up to date*, then sign in as yourself in a new terminal and check `sudo -v` works. Only then set `PermitRootLogin no` (in a file of your own, such as `/etc/ssh/sshd_config.d/00-local.conf`; ManageHost doesn't set it). Keep your root session open until a new login works.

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

**Automatic bans get longer.** A WAF, probe-monitor, decoy or correlation ban on an address that was banned before (in the last 30 days) lasts twice as long as the last one, up to 30 days. The ban's reason shows its length.

**Seen across the platform.** Every minute the control server looks at the last ten minutes of WAF blocks and refused probes (404s on paths a site doesn't have, 403s) on every site. An address that touched 20 or more sites is banned for a day; three or more addresses from one /24 (IPv6: /64) that together touched 20 or more sites get the whole range banned for six hours. Settings: `correlation` (`sites`, `window_minutes`, `range_addresses`, `ban_minutes`, `range_ban_minutes`; `enabled`).

**Carrying on after a block.** On a site whose probe monitor enforces, an address that gets a 403 or 429 and then 15 more refused requests within five minutes is banned at the edge (*Carried on after being blocked* in the probe alerts).

Put admin and office addresses in `firewall.allowlist` (config) and `ignoreip` (`/etc/fail2ban/jail.d/managehost.conf`), or pass `--allowlist` to the installer.

## Ubuntu 26.04

Ubuntu 26.04 LTS is the recommended release. It ships OpenSSL 3.5, so nginx offers hybrid post-quantum key agreement (X25519MLKEM768) to Cloudflare. Ubuntu 24.04's OpenSSL 3.0 can't, and replacing the system OpenSSL there isn't supported.

- **PHP:** on 26.04 the installer takes PHP from packages.sury.org, which has PHP 8.0 to 8.6 for 26.04 (the ondrej/php PPA builds only up to 24.04). Sites keep their PHP version when they move. `--php-repo sury|ppa` overrides the choice.
- **Percona Server 8.4** and XtraBackup 8.4 are published for 26.04.
- **Moving an existing server:** build a fresh 26.04 server and move to it, rather than running `do-release-upgrade` in place. `installer/migrate.sh` moves the control server and its sites in one go: see [MIGRATION.md](MIGRATION.md).
- **Check it worked:** `openssl version` shows 3.5, `/etc/nginx/managehost/tls.conf` lists `X25519MLKEM768`, and `mh tls sync --all` sets origin post-quantum to `preferred` on every zone.

## Percona tuning

`/etc/mysql/mysql.conf.d/zz-managehost.cnf` sizes the InnoDB buffer pool at about 35% of RAM, because web and database share one server. Raise it if you move Percona to its own node. Servers installed before v0.21.1 only had `bind-address` in this file (an installer bug), so the update to v0.21.1 writes the tuned file once and restarts MySQL. A file you have tuned yourself is left alone. Useful Percona Toolkit commands:

```bash
pt-query-digest /var/log/mysql/slow.log | less     # worst queries
pt-mysql-summary                                   # server overview
mysql -e "SELECT * FROM information_schema.USER_STATISTICS ORDER BY BUSY_TIME DESC LIMIT 10"   # per-user load (userstat)
```

### Binary logs

MySQL writes every change to its binary logs, and on its own keeps them for 30 days. On a busy server that's most of the disk: the control server's logs include every log line the servers send in. ManageHost keeps them for **3 days** instead (`/etc/mysql/mysql.conf.d/zz-managehost-binlog.cnf`, rewritten on every update). Point-in-time recovery has copied each database's changes off the server within 5 minutes, so recovery to any second of the last 7 days still works. Each update also applies this straight away and removes older logs, without restarting MySQL.

The same file sets `binlog_row_image = NOBLOB`: a large value (a batch of logs, an email, an attachment) is written to the log when it changes, not again with every later change to its row.

Job output is stored one line per row in `job_log_lines` and copied into the job's log in a single write when the job finishes, fails or waits. Before 0.38.6 each line rewrote the whole log so far, which made a long job write its output to the binary log thousands of times over (8 to 12 GB a day on a busy control server).

```bash
mysql -N -e "SHOW BINARY LOGS" | awk '{n++; s+=$2} END {printf "%d binary logs, %.1f GB\n", n, s/1e9}'
sudo MH_BINLOG_DAYS=7 mh self-update --force     # keep a different number of days (remembered)
```

A database standby that's been offline longer than that can't catch up from the logs: set it up again from the panel.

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
