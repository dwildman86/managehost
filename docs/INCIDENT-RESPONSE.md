# Incident response

What to do when ManageHost says someone may have got in, or you think they have. Work through it in order:

1. **Decide** whether to contain.
2. **Contain** the site, server, address or account.
3. **Keep the evidence** before anything is cleaned.
4. **Find the way in.**
5. **Rebuild** from a clean release.
6. **Rotate every secret** the intruder could have read.
7. **Restore damaged data** to the second before.
8. **Reopen.**
9. **Tell the customer** in writing what happened.

Practise it (see the end) so nobody reads it for the first time during an incident.

**Who does this.** One administrator is the *incident lead*: they decide, and they keep the incident log. Others help with the steps they're given. Everyone needs the panel and SSH to the servers.

**The incident log.** Open the incident in the panel (below) the moment you start: it is named `INC-<yyyy-mm-dd>-<site>`. Write down, with the time in UTC, everything you see and do, as you go. The panel logs its own buttons there for you, but not what you looked at, what you decided or why. The written report in step 9 is built from this log. For a server rather than a site, keep the same log in a shared note.

### From the panel

Each site has an **Incident** tab (administrators only; the frozen and compromised banners on the site's page link to it). **Open incident** names the incident and starts its log. The page then has a button for each step that has commands to run:

| Step | On the Incident tab |
|---|---|
| 2. Contain | **Freeze the site**, **Isolate** each server holding it, **Ban** an address at the edge for 30 days. The site's recent security events are listed. |
| 3. Keep the evidence | **Collect evidence** runs every command in step 3: on each server holding the site (ahead of any other job there) and on the control server. It only reads. Each server's archive comes back to the control server, is checked against its checksum, and goes into one bundle at `/root/incidents/<incident>.tar.gz`, with `README.txt` and `MANIFEST.sha256`. **Download the evidence** asks you to confirm it's you. Files that look planted are listed on the page with the reason: code or `.htaccess` in `shared/` or an uploads folder, code added to a release after it was built, and code changed in the window. Laravel's compiled views are left out. They are copied into `planted.tar.gz`, never removed. An archive over `incidents.max_upload_mb` (default 500) stays on its server; the page says where. |
| 4. Find the way in | Links to the site's logs, firewall events, deploys, vulnerable packages, and SSH and SFTP access. |
| 5. Rebuild | Git sites: deploy a clean commit, turn on the code lock. WordPress: **Reinstall WordPress, plugins and themes**: core, then every plugin and theme from WordPress.org into an empty folder, keeping which are switched on. Those not on WordPress.org are listed in the job's log. **Refresh the PHP lock** once the clean code is live. |
| 6. Change every secret | Tick what to change and press **Change them**. The choices are database passwords, WordPress salts, removing every SSH key, turning off the SFTP password, a new deploy key, a new webhook secret, and a new backup key. A database password that no site setting names is shown once. App and third-party keys are still changed on the Environment tab. |
| 7. Restore | Links to **Databases → Restore to a moment** and to backups. |
| 8. Reopen | **Unfreeze**, **Mark as clean** and **Close the incident**. |
| 9. Tell the customer | The report template, with the timeline filled in from the log. |

The commands below are what those buttons run. Use them by hand for a server-wide incident, or when the panel can't be trusted.

## 1. Decide quickly whether to contain

Contain first and investigate second when any of these is true:

| You see | Contain |
|---|---|
| *A site's PHP started a program* | The site (already frozen automatically) |
| *Decoy credentials used* | The site. A decoy **database** sign-in freezes it automatically; for the storage or panel decoy, freeze it yourself |
| *Destructive command* with nobody signed in, more than once | The server (isolated automatically after three in ten minutes) |
| *Attack tools* on a server | The server |
| A critical **network** event (interception tools, mining, shell output leaving the server) | The server |
| Files changed outside an update (AIDE), malware found (ClamAV) | The site, or the server if it's outside the sites folder |
| *Decoy mail* or *Decoy seen*: a decoy customer's address is being used | The site whose database held the decoy: its table has been copied |
| *Domain moved* (registrar or nameservers changed) the customer didn't ask for | The domain: the customer contacts both registrars at once; meanwhile, freeze the site if visitors are being sent somewhere else |
| *Certificate issued elsewhere* for a name the customer doesn't use anywhere else | Check the zone's DNS for records pointing away from us, and the domain's registration; the customer asks the CA to revoke it |
| *Admin account change* nobody on the team made (a new administrator, two-factor removed) | The account that made it: deactivate it under **Team**, and undo the change |
| A customer says a *new sign-in* or *export* email wasn't them | Their account: reset its password and two-factor under **Customers → the customer**, and check the audit log for what was exported |
| *Bulk database read* or *Bulk download* that the customer can't explain | The site |
| *Cloudflare changed outside the panel* by someone you don't know: a new member or API token, SSL loosened, a Worker added | The Cloudflare account: change its password and two-factor, revoke tokens and members you don't recognise, then **Apply recommended settings** on each zone. Check every zone's DNS records and Workers for anything added. |
| A release tag that **isn't signed** turns up where you expected a signed one, or an update refuses one | Nothing on the servers (they didn't install it). The git host: check who pushed it, revoke their access and tokens |
| A customer or a third party tells you their data turned up somewhere | Every site that held it |

Containment is cheap to undo and costs some downtime; an intruder left running costs much more. When unsure, contain.

## 2. Contain

**A site**: on its page, **Freeze**. Visitors see the suspended page, its processes, workers and scheduler stop, nobody can sign in as it, its databases become read-only, deploys and console commands are refused.

**A server**: on its page, **Isolate**. It can only reach the control server, sites with other servers stop being sent to it, deploys stop, and within two minutes its control database account is locked. Then **freeze** the sites that run only on it if they may be affected: isolation doesn't take them offline.

**An address**: if the events name one, ban it at the edge (**Firewall → Ban**, or `mh firewall ban <ip> --reason=incident --ttl=2592000`). Decoy and correlation bans already happen by themselves.

**A person's account** (stolen panel sign-in): deactivate it under **Team**, which signs it out everywhere; reset its two-factor.

Tell the customer whose site it is that you've taken it offline while you look, without guessing at causes yet.

## 3. Keep the evidence

Before you clean, restore or rebuild anything: cleaning overwrites the evidence of how they got in. A frozen site and an isolated server stay as they were, so there's time to do this properly. Aim to finish within the hour.

**Work out the window.** Note the time of the first alert (UTC). Collect from **48 hours before it** to now; widen it if you later find earlier activity.

**On the control server**, make a private folder for this incident and collect the panel's side:

```bash
INC=/root/incidents/INC-2026-12-11-shop.example.com     # your incident name
install -d -m 0700 "$INC"
SINCE="2026-12-09 14:00"                                 # first alert minus 48 hours, UTC

# Security events and the audit log for the window
mysql managehost -e "SELECT * FROM security_events WHERE occurred_at >= '$SINCE' ORDER BY occurred_at" > "$INC/security-events.tsv"
mysql managehost -e "SELECT * FROM audit_log WHERE created_at >= '$SINCE' ORDER BY id" > "$INC/audit-log.tsv"

# The logs each server sent off as they were written (intact even if the server's were wiped)
mh logs fetch --server=<id> --since="$SINCE" > "$INC/server-<id>-logs.txt"
mh logs fetch --server=<id> --since="$SINCE" --source='site:shop.example.com:*' > "$INC/site-logs.txt"
```

**On the server holding the site** (isolated if root may have been taken, so it can't phone home), record what's running and what's on disk before anything changes:

```bash
INC=/root/incidents/INC-2026-12-11-shop.example.com
install -d -m 0700 "$INC" && cd "$INC"
SITE=/home/sites/<site user>

# What's running and talking (do this first: it's gone after a reboot)
ps auxfww > ps.txt
ss -tanpu > connections.txt
for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | sed "s/^/$u: /"; done > crontabs.txt
systemctl list-timers --all > timers.txt
last -F -w > logins.txt; lastb -F -w > failed-logins.txt 2>/dev/null

# The site's files: every file with its owner, size, times and checksum
find "$SITE" -xdev -type f -printf '%TY-%Tm-%Td %TH:%TM:%TS\t%CY-%Cm-%Cd %CH:%CM\t%u\t%s\t%p\n' | sort > files.tsv
find "$SITE" -xdev -type f -newermt "$(date -u -d '-7 days' '+%F')" -print0 | xargs -0 -r sha256sum > recent-files.sha256

# Copies of anything planted (keep owners and times)
tar --xattrs --acls -czpf planted.tar.gz <planted files and folders>

# Audit records, the site's own logs, the intrusion detector and the firewall
ausearch -i --start "$(date -u -d '-2 days' '+%m/%d/%Y')" > ausearch.txt
cp -a "$SITE/logs" site-logs
cp -a /var/log/suricata/managehost-alerts.json* . 2>/dev/null
cp -a /var/log/modsec* /var/log/nginx . 2>/dev/null

# A checksum of everything collected, so later copies can be checked
find . -type f ! -name MANIFEST.sha256 -print0 | xargs -0 sha256sum > MANIFEST.sha256
```

Then copy the folder to the control server and to one place outside the platform (encrypted), and note in the incident log where the copies are and who made them. Check the copies against `MANIFEST.sha256`.

**If root on a server may have been taken**, don't reboot or clean it. Before replacing it, ask the provider for a disk snapshot and keep it for at least 90 days. Its own logs may have been changed: trust the copies sent off as they were written (`mh logs fetch`) over anything on its disk.

**Don't** open planted files in a browser, run them, or upload them to public scanning sites: they may tell the intruder they've been found, or leak customer data.

## 4. Find the way in

Work backwards from the first thing you know happened. Until you know how they got in, anything you rebuild can be broken into the same way.

| The first sign | Look for | Where |
|---|---|---|
| A planted file (web shell, unknown PHP) | Its first request, and the request just before it that wrote it: an upload form, a plugin endpoint, a `POST` to an unusual path | The site's access log and WAF log for the file's change time (`files.tsv`); `mh logs fetch --grep='<file name>'` |
| *A site's PHP started a program* | The request running at that second; the PHP file it came from | Access log at the event's time; the event's detail names the program and its parent |
| *Decoy credentials used* | How the files were read: a web shell, a path-traversal or file-download flaw, an SFTP sign-in, a backup or copy of the site leaked elsewhere | Access log for requests that return file contents; SFTP logins in `logins.txt` and the `auth` log source; who had copies |
| An SFTP or SSH sign-in nobody recognises | Which key or password; where else it was used | The `auth` log source; **SSH keys** on the site page; ask the customer who has the key |
| A deploy nobody made | Which commit; who pushed it; whether the repository itself was changed | **Deploy** tab (commit, time, who); the repository's history and its access settings at GitHub/GitLab |
| A panel action nobody made | Which account; from which address; how it signed in | Audit log (`audit-log.tsv`); **Team** for the account's sign-ins |
| A known vulnerability | The package and version; whether it was exploitable here | `mh vulnscan show <id>`; for WordPress, `mh wp verify <site>` (files that don't match WordPress.org) |
| *Attack tools* or a **network** event | The process and its parent; when it started; how its files arrived | `ps.txt`, `connections.txt`, `ausearch -k mh-site-exec` |

**What could they reach?** Once you know the way in, decide what was within reach, and assume they read all of it:
- through a site's PHP: that site's files and settings (including `.env`), its databases, its Redis, and whatever its keys open at other services;
- through SFTP or SSH as the site: the same;
- through root on a server: every site on that server, and the server's own keys;
- through a panel account: whatever that account could see and do (an administrator: everything).

Write the way in and what was within reach in the incident log. If you can't find it, say so, and treat every route above as possible: rebuild everything the site touches and rotate every secret.

## 5. Rebuild from a clean release

Don't clean files in place: you can't prove you found everything. Replace them with copies you know are clean.

**A site deployed from git**
1. Find the **last known-good commit**: one from before the first sign, that the customer's developers recognise. If the repository may itself have been changed (a stolen deploy key with write access, a developer account), compare it with a developer's own copy before trusting it.
2. Fix the way in first: update the vulnerable dependency, close the upload flaw, remove the stolen key.
3. Deploy that commit (or the fixed commit on top of it). Every deploy builds a **fresh release** from the repository; nothing is copied from the old one. With the **code lock** on, the new release is sealed as soon as it's built; turn the lock on now if it was off.
4. Clean `shared/`, which survives deploys: compare it with `files.tsv` and remove anything that isn't the app's own data. Look especially for `.php`, `.phtml`, `.phar`, `.htaccess` and `.user.ini` files, and for files in uploads that aren't the type the app stores.
5. Remove old releases from before the incident (**Deploy → Releases to keep**), so nobody rolls back to one by mistake.
6. If the PHP lock is on, **Refresh** it once the new release is live.

**A WordPress site**
1. Check every file against WordPress.org: `mh wp verify <site>`.
2. Reinstall clean copies: WordPress itself with `mh wp core <site> reinstall` (or **Reinstall core files** on the WordPress tab when its files don't match), then each plugin and theme with `mh wp plugin <site> install <slug>` and `mh wp theme <site> install <slug>` (installing over an existing one replaces its files). Delete any plugin or theme that didn't come from WordPress.org or a vendor you trust, and anything not needed.
3. Clean `wp-content/uploads` as for `shared/` above: no PHP belongs there.
4. Look for administrator accounts nobody recognises (**WordPress → Users**) and remove them.
5. Refresh the PHP lock.

**A site with files managed over SFTP** (neither of the above): restore its files from the **last backup before the first sign** (**Backups → Restore**), then apply the fix for the way in. If there's no clean backup, rebuild from the customer's own copy of the code.

**A server where someone had root:** don't clean it; replace it. Add a new server, move each site to it (**Add server** on the site, then remove the old one), and retire the old one. Keep its disk snapshot (step 3). Every site on it counts as compromised for steps 6 and 7.

## 6. Rotate every secret

Assume everything within reach (step 4) was read and copied. Change all of it, **after** the rebuild (so the new values never sit beside the intruder's foothold) and **before** reopening. Tick each one off in the incident log.

| Secret | How | Notes |
|---|---|---|
| Database passwords | **Databases → ⋯ → Reset password**, for each database the site uses | The site's settings that name the database (`DB_DATABASE` → `DB_PASSWORD`, and WordPress's own) get the new password automatically. An app that caches its configuration needs a deploy to read it. |
| The app's own secrets | **Environment** tab: replace each secret (`APP_KEY`, `APP_SECRET`, JWT keys, encryption keys) | Changing an encryption key signs everyone out and can make encrypted data unreadable: Laravel keeps the old one readable with `APP_PREVIOUS_KEYS`. Plan it with the customer's developers. |
| WordPress salts | **WordPress → New salts** | Everyone signs in again, administrators included. For a site whose `wp-config.php` comes from its repository with its own salts, change them there and deploy. |
| Third-party keys | At each provider: payment (Stripe, TrueLayer), email, storage, maps, analytics, any API the app calls. Then the new key on the **Environment** tab | Revoke the old key at the provider, not just replace it here. The customer usually holds these accounts. |
| SFTP password | Site page → **New password**, or remove the password and use keys only | |
| SSH keys | Site page → **SSH keys**: remove every key; the customer adds back only the ones they still trust | A key found on a stolen laptop stays removed. |
| Deploy key | **Deploy → Rotate**, add the new key to the repository, and **delete the old key at GitHub/GitLab** | Deploys fail until the new key is added. |
| Deploy webhook | **Deploy → Rotate** the webhook secret, then update it at GitHub/GitLab | |
| Staging password | **Environment → Protection → New password** | |
| Customer's own logins | The app's admin and user passwords: the customer's developers force resets if the user table was within reach | |
| Panel accounts | **Team**: deactivate any account used by the intruder; reset its two-factor; the person sets a new password and passkey | Deactivating signs it out everywhere. |
| **Root on a server:** all of the above for every site on it, plus | The server is replaced (step 5), so its own keys go with it. Rotate the backup encryption key of each customer with a site on it: `mh backup keys rotate <account id>` | |

The **decoy credentials** beside the site stay as they are. The intruder may now know they're decoys, but any use of them still raises the alarm.

## 7. Restore damaged data to the second before

If data was deleted, changed or encrypted, put it back as it was **one second before the first damaging change**.

1. **Find the moment** from the evidence: the *Tables dropped* event, the first malicious request in the access log, the first planted file's time, or the customer's own account of when things went wrong. Write it in the incident log, in UTC.
2. **Agree it with the customer.** Everything written after that moment is undone, including genuine orders and sign-ups. If those matter, the customer's developers pick them out of the copy kept in step 4 below and add them back afterwards.
3. **Put the database back**: **Databases → ⋯ → Restore to a moment**, with the moment minus one second. Or on the server holding it:
   ```bash
   mh backup rewind <database> "2026-12-11 14:02:59"     # UTC
   ```
   ManageHost then:
   - saves the changes up to now;
   - restores the newest backup from before the moment;
   - replays every change up to the last transaction that started before it;
   - **keeps a backup of the database as it is now** before replacing it, in case the moment was wrong;
   - takes a fresh backup afterwards.

   Any second of the last 7 days can be reached.
4. **Files** (uploads changed or deleted): restore them from the last backup before the moment (**Backups → Restore**), or only the affected folders by hand from a downloaded backup.
5. **If the main bucket was emptied too**, the backups and binary logs are still in the locked copy at the second provider when one is set up (docs/OPERATIONS.md, *Locked copy at a second provider*). Download them with any S3 tool into the main bucket under the same keys, then restore as above.
6. **Check** with the customer that the data looks right before reopening.

## 8. Reopen

- **Release** a server only once it's rebuilt, or you're sure it's clean.
- Make sure the way in is closed (step 4), the site is rebuilt (step 5) and every secret is rotated (step 6).
- Tighten what would have stopped it: the **PHP lock**, the **code lock**, the WAF in **block** mode, the **outbound allowlist** enforcing.
- **Unfreeze** the site. Its workers and scheduler start again as its settings say.
- Watch its security events, WAF and probe alerts closely for 72 hours.
- **Mark as clean** once you're satisfied. Until then the security checkup keeps failing, which is what you want.

## 9. Tell the customer, in writing

**Straight away (within 24 hours of confirming it):** tell the customer's named contact by phone and email that you've contained an incident affecting their site, what you've done so far, and when you'll update them. Don't guess at causes yet.

**The law doesn't wait for the report.** If personal data may have been read or changed, the customer (as controller) may have to tell the ICO **within 72 hours** of becoming aware, and you (as processor) must tell the customer **without undue delay** (UK GDPR, Article 33). If card data may be involved, the customer must tell their acquirer (PCI DSS). Give them what they need for that from the incident log, even if it's incomplete.

**The written report (within 5 working days):** send it to the customer's named contact, from the incident log, in plain language. Facts only; where something isn't known, say so.

```text
Security incident report: <site>                      Reference: INC-<date>-<site>
Prepared by: <name>, <date>                            Status: closed / still open

1. Summary
   In two or three sentences: what happened, what was affected, and that it's resolved.

2. Timeline (UTC)
   <time>  First sign: <what we saw>
   <time>  Contained: <site frozen / server isolated>
   <time>  Way in found: <what>
   <time>  Rebuilt from <commit or backup>
   <time>  Secrets rotated
   <time>  Data restored to <moment>
   <time>  Reopened

3. How they got in
   <the way in, or "not established", and what we did because of that>

4. What they could reach
   Files, databases, settings and services within reach. Whether personal data was
   within reach, and what kind. What we found they actually accessed, if known.

5. What we did
   Contained, kept the evidence, rebuilt from <release>, rotated <list>,
   restored data to <moment>, reopened at <time>.

6. Data
   Restored to <moment>. Changes made between <moment> and <restore time> were
   undone; <how genuine changes were handled>.

7. What changes so it doesn't happen again
   On our side: <for example, the code lock turned on, the WAF moved to blocking>.
   On yours: <for example, update plugin X, remove an unused admin account>.

8. What you may need to do
   ICO notification (personal data), your acquirer (card data), resetting your
   users' passwords, telling your own customers. We'll help with each.

Contact: <name, phone, email>
```

**Afterwards:** within two weeks, hold a short review with whoever was involved. What was slow or unclear, and what should change in the platform or this runbook? Then make those changes.

## Practise (twice a year)

A tabletop takes an hour. One person plays the intruder and reads out what the panel shows; the others say what they'd do and where they'd look, using this page. Then do the parts that are safe for real on a staging site or a spare server:

1. **Freeze a staging site**, check the holding page, check its database user can read but not write, try a deploy (refused), then unfreeze.
2. **Isolate a spare server**: check `curl https://example.com` fails on it and the control server still sees its heartbeat until the lock; check `mysql.user` shows its account locked; release it and check it reports in again.
3. **Find the logs**: pick a request from yesterday and find it with `mh logs fetch`.
4. **Restore a database to a moment** on a staging copy.
5. **Use a decoy**: sign in to MySQL with a staging site's decoy database user and check that the site is frozen and the alert arrives.

Afterwards, fix whatever was slow or unclear, here or in the panel.

Scenarios to rotate through:
- A WordPress plugin with a known hole; a web shell appears in `uploads/`.
- An SFTP password reused from another breach.
- A developer's laptop with a deploy key is stolen.
- An address is seen probing every site on the platform at once.
- Root on a node through an unpatched service.
