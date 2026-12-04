# GhostParse Desk

[GhostParse Desk](https://github.com/dwildman86/webmail) (the `webmail` repository) is a flat PHP app built for
shared hosting: its web root is the repository itself and `.htaccess` hides its private files. ManageHost
deploys it from git with the **GhostParse Desk** application preset, which makes nginx do what `.htaccess` did
and puts everything Desk must keep outside the releases.

## What the preset sets up

Choose **Application → GhostParse Desk** on the site's **Deployments** tab. Saving it:

| | |
| --- | --- |
| Web root | The repository's top folder (`.`). nginx refuses `app/`, `storage/`, `tests/`, `vendor/`, `dist/`, `node_modules/`, dotfiles, `config.php`, `install-cli.php`, `security-reset.php`, `composer.*`, `phpunit.xml`, `build.sh`, `package*.json`, `README.md` and `CHANGELOG.md` with a 403 |
| Settings file | `WEBMAIL_CONFIG=~/shared/desk/config.php`: outside every release, `0640`, owned by the site user, and in the site's backups. It holds the encryption key: **lose it and every stored message is unreadable** |
| Files | `storage/` is a shared path, so Files, imports and attachments survive deploys (and live on network storage when the site uses it) |
| Updates | `DESK_UPDATES=git`: Desk still says when a release is out, but its one-click updater is switched off. Update by deploying the new version, so every server gets the same files |
| Scheduler | `php due.php` every minute (scheduled email, snoozes, calendar reminders), unless a scheduler was already set |
| Caching | `sw.js` and `manifest.php` are sent with `Cache-Control: no-cache`, so installed apps pick up a deploy straight away. Other assets keep the usual 30 days |
| WAF | Exclusions for `/webhook.php` (deliveries are signed by GhostParse and checked by Desk) and `/api.php` (Desk's own signed-in API carries email, documents and code that look like attacks to the Core Rule Set). Listed on the Firewall tab and can be removed there |
| Headers | Desk's own `Referrer-Policy`, `X-Frame-Options` and `X-Content-Type-Options` win over ManageHost's defaults (nginx no longer sends both) |

## A new Desk

1. Create the site and a database for it (Databases → create, linked to the site). Note the password.
2. Deployments: add the repository (`git@github.com:dwildman86/webmail.git`), add the deploy key to the GitHub repo,
   choose **Application → GhostParse Desk**, branch `main`, and save. Leave the build command empty: Desk needs
   no Composer in production.
3. Deploy. Then open `https://<domain>/install.php`: the installer writes the settings file to
   `~/shared/desk/config.php` by itself. Use `DB_HOST`/`DB_PORT` from the site's Environment tab (`127.0.0.1:3306`
   on a single server).
4. In GhostParse, point the inbound webhook at `https://<domain>/webhook.php`.
5. Optional: turn on **Deploy on push** so a merge to `main` updates Desk.

## Moving a live Desk from another server

`mh desk import` takes the old server's settings file, database dump and `storage/` folder and puts them in place
on a site that already has the preset and one deploy. The key is kept (so old messages stay readable), the
database settings are changed to this site's database with a new password, and `storage/updates/` (the old
updater's backups) is left behind. Run it on the server that hosts the site, where its database lives.

**On the old server** (adjust paths; `config.php` may be a one-line pointer like
`return require '/home/acct/.ghostparse-desk/desk-xxxx.php';`: copy the file it points to, not the pointer):

```sh
# 1. Settings: the real file, with the key. Treat it like a password.
cp /home/acct/.ghostparse-desk/desk-xxxx.php ~/desk-config.php

# 2. Database: just the one database, no --databases (that adds USE/CREATE DATABASE, which import refuses).
mysqldump --single-transaction --routines --no-tablespaces -u USER -p DBNAME | gzip > ~/desk.sql.gz

# 3. Files
tar -C /home/acct/public_html/mail -czf ~/desk-storage.tgz storage
```

**Copy them to the new server** (e.g. `scp` to `/root/desk-move/`), unpack the storage, then:

```sh
mkdir -p /root/desk-move/src && tar -C /root/desk-move/src -xzf /root/desk-move/desk-storage.tgz
mh desk import desk.example.com \
    --config=/root/desk-move/desk-config.php \
    --dump=/root/desk-move/desk.sql.gz \
    --storage=/root/desk-move/src/storage \
    --base-url=https://desk.example.com
```

| Option | |
| --- | --- |
| `--config` | The old settings file (required). A pointer file is refused |
| `--dump` | `.sql` or `.sql.gz` from `mysqldump`. GTID and binlog lines from MySQL 8 dumps are dropped so the import replicates |
| `--storage` | The old `storage/` folder, copied into `~/shared/storage` and owned by the site user |
| `--database` | Which of the site's databases to use, when it has more than one |
| `--base-url` | The address Desk is reached on (`https://` only). Without it the old one is kept |
| `--force` | Replace a settings file or Desk tables that are already there (for the final catch-up) |

Check the site works on its temporary address or with a hosts-file entry, then do the switch with as little lost
mail as possible:

1. On the old server, put Desk in maintenance or stop the web server for it, so nothing new is written.
2. Take a fresh dump and storage copy (steps 2 and 3 above) and run the same `mh desk import … --force`.
3. Move DNS to the new site (or let ManageHost take over the zone records on go-live).
4. In GhostParse, check the inbound webhook points at `https://<domain>/webhook.php` and send a test message.
5. Keep the old server's copy until you've seen mail arrive and old messages open.

Delete `/root/desk-move` afterwards: it holds the key and every message.

## Cloudflare and webhooks

Site zones get **Bot Fight Mode** with the website security profile. Bot Fight Mode can't be bypassed per path,
so if GhostParse's deliveries to `/webhook.php` start failing with 403 (check the delivery log in GhostParse
after go-live), untick **Bot Fight Mode** in the zone's security settings (DNS → the zone → Security) and save.
The WAF exclusion above already covers ManageHost's own firewall.
