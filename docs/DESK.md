# GhostParse Desk

[GhostParse Desk](https://github.com/dwildman86/webmail) (the `webmail` repository) is a flat PHP app built for
shared hosting: its web root is the repository itself and `.htaccess` hides its private files. ManageHost
deploys it from git with the **GhostParse Desk** application preset, which makes nginx do what `.htaccess` did
and puts everything Desk must keep outside the releases.

## What the preset sets up

Choose **Application → GhostParse Desk** on the site's **Deployments** tab. Saving it:

| | |
| --- | --- |
| Web root | The repository's top folder (`.`). nginx refuses `app/`, `storage/`, `tests/`, `vendor/`, `dist/`, `node_modules/`, dotfiles, `config.php`, `install-cli.php`, `security-reset.php`, `reseal.php`, `export-mail.php`, `composer.*`, `phpunit.xml`, `build.sh`, `package*.json`, `README.md` and `CHANGELOG.md` with a 403 |
| Settings file | `WEBMAIL_CONFIG=~/shared/desk/config.php`: outside every release, `0640`, owned by the site user, and in the site's backups. It holds the encryption key: **lose it and every stored message is unreadable** |
| Files | `storage/` is a shared path, so Files, imports and attachments survive deploys (and live on network storage when the site uses it) |
| Updates | `DESK_UPDATES=git`: Desk still says when a release is out, but its one-click updater is switched off. Update by deploying the new version, so every server gets the same files |
| Scheduler | `php due.php` every minute (scheduled email, snoozes, calendar reminders), unless a scheduler was already set |
| Caching | `sw.js` and `manifest.php` are sent with `Cache-Control: no-cache`, so installed apps pick up a deploy straight away. Other assets keep the usual 30 days |
| WAF | Narrow exclusions, so Desk works with the WAF blocking: see [the WAF and Desk](#the-waf-and-desk) below. Listed on the Firewall tab and can be removed there |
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

## The WAF and Desk

Desk's normal requests were replayed through ModSecurity and the OWASP Core Rule Set (paranoia level 1, the
platform's settings): about 90 of them, covering sign-in, email with HTML and pasted code, shared replies, notes,
signatures, templates, rules, contacts and calendar imports, the document and spreadsheet editor, file and mailbox
uploads, e-signing, meetings, calls and voicemail, shared links and GhostParse's deliveries. Without exclusions,
24 would be blocked. The preset adds these, each as narrow as the rules allow:

| Where | Switched off | Why |
| --- | --- | --- |
| `/webhook.php` | everything | Whole emails from GhostParse, signed by GhostParse and checked by Desk |
| `/api.php`, password fields only | SQL, XSS, command and PHP injection | Passwords can contain anything; they are hashed or used to sign in |
| `send`, `draft`, `scheduled`, `templates/save`, `push/action`: the email's `html`, `text`, `subject` | all text attack families | Emails are HTML, and people paste code, logs and SQL into them |
| `team/draft/start`, `team/draft/save`: the same fields | all text attack families | Replies written together |
| `team/note`, `files/comments`: `body` | all text attack families | Notes and comments |
| `mailbox/signature`: `signature`, `disclaimer` | XSS, SQL, command injection | Signatures are HTML |
| `book/import`: `text`; `calendar/import`: `ics` | the families that fire on vCard, CSV and iCalendar | Imported files |
| `files/edit/sync` | all text attack families | Documents and spreadsheets being edited: any text and formulas, in a list of edits whose field names can't be listed |
| `import/chunk`, `files/upload/piece`, `share.php?a=upload/piece` | rule 920420 | Uploads are sent as raw bytes (`application/octet-stream`), which the CRS refuses by default |
| `call.php?a=voicemail` | rules 920420, 920470 | Voicemail is recorded audio (`audio/webm;codecs=opus`) |
| `sign.php?a=sign`: `image` | XSS | A drawn signature is a PNG `data:` URL |
| `share.php?a=unlock`: `password` | SQL, XSS, command and PHP injection | A shared link's password |

With them on, every normal request passes and these are still blocked: SQL injection in a message id, the search
box and the sign-in email; XSS in a contact's name, a meeting name and an e-signing decline; path traversal in a
folder and in the action itself; command injection in a file name; PHP in a label; SQL injection in a shared link's
token; scanners; a PHP web shell posted to a shared folder; and the bypasses tried against the action limits (the
action sent twice or in another case, an attack in a field next to the excluded one, email HTML posted to another
action). Desk's own firewall (Settings → Firewall) still checks sign-ins and the API as well.

A Desk set up before ManageHost 0.32 has the older exclusion that switched the attack rules off for the whole API.
Replace it with `mh waf preset <domain>`, then leave the site in detect mode for a few days and check its Firewall
tab before blocking.

## Cloudflare and webhooks

GhostParse sends Desk two kinds of request from its own servers: email deliveries (`POST /webhook.php`) and
phone calls from its voice gateway (`POST /call.php?l=…&a=phone`). Both are signed with Desk's GhostParse webhook
secret and checked by Desk. A server can't solve a challenge, and Cloudflare's bot features treat it as a bot, so
on a zone with a Desk site the panel:

- adds a **skip rule** straight after the platform blocklist for those two requests: they skip ManageHost's other
  custom rules (probes, bots, countries and networks, VPN and Tor challenges), the security level ("I'm Under
  Attack" included) and the Browser Integrity Check. Banned addresses are still blocked. Where the zone already has
  five custom rules (the Free plan's limit), each rule after the blocklist leaves the two requests out instead;
- turns **Bot Fight Mode** and **AI Labyrinth** off. Neither can be switched off for one path: Cloudflare applies
  them to the whole zone, and both refuse GhostParse's deliveries (AI Labyrinth logs them as
  `link_maze_injected`). The zone's DNS page says so, and saving the zone keeps them off.

Zones are checked hourly (and whenever their security settings are saved), so a Desk site added to a zone, or a
zone set up before this, gets these within the hour. ManageHost's own WAF already leaves `/webhook.php` alone (the
exclusion above); `call.php?a=phone` is a small signed JSON body that passes the Core Rule Set as it is.

### Desk and the probe monitor

Desk sends everything through `api.php?a=<action>`, the open document syncs every few seconds and the calls
poll asks every 2.5 seconds whether anything is ringing. The probe monitor treats each action as its own
endpoint and doesn't count regular pacing on its own ([PROBE-MONITOR.md](PROBE-MONITOR.md)), and Desk's own 403s
and 429s don't start its "carried on after a block" count. Before 0.59.1 saving a document could be throttled,
and the editor's retries then turned the throttle into a ban.
