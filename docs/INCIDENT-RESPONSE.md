# Incident response

What to do when ManageHost says someone may have got in, or you think they have. Keep it short and in order: **contain, look, clean, restore, change secrets, reopen, write up.** Practise it (see the end) so nobody reads it for the first time during an incident.

Who does this: an administrator with access to the panel and SSH to the servers. Write down what you do and when as you go (a shared note is enough); the panel's audit log records the panel side.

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
| A customer or a third party tells you their data turned up somewhere | Every site that held it |

Containment is cheap to undo and costs some downtime; an intruder left running costs much more. When unsure, contain.

## 2. Contain

**A site**: on its page, **Freeze**. Visitors see the suspended page, its processes, workers and scheduler stop, nobody can sign in as it, its databases become read-only, deploys and console commands are refused.

**A server**: on its page, **Isolate**. It can only reach the control server, sites with other servers stop being sent to it, deploys stop, and within two minutes its control database account is locked. Then **freeze** the sites that run only on it if they may be affected: isolation doesn't take them offline.

**An address**: if the events name one, ban it at the edge (**Firewall → Ban**, or `mh firewall ban <ip> --reason=incident --ttl=2592000`). Decoy and correlation bans already happen by themselves.

**A person's account** (stolen panel sign-in): deactivate it under **Team**, which signs it out everywhere; reset its two-factor.

Tell the customer whose site it is that you've taken it offline while you look, without guessing at causes yet.

## 3. Look (before you change anything)

Evidence first: logs and files can be overwritten by cleaning.

1. **Security events** (`/security/events`) and the **audit log** for the time around the first event.
2. **Logs off the server.** Every server sends its logs to the control server as they're written, so they're intact even if the server's own were wiped. On the control server:
   ```bash
   mh logs fetch --server=<id> --since="<first event minus an hour>" --source=audit
   mh logs fetch --server=<id> --source='site:<domain>:*' --grep='<planted file or address>'
   ```
   (sources and archives: [OPERATIONS.md](OPERATIONS.md#logs-off-the-server)).
3. On the server (isolated, so it can't phone home):
   ```bash
   ausearch -k mh-site-exec -i --start today        # programs started by site users
   ausearch -k mh-destructive -i --start today
   aide --check                                     # files changed outside an update
   ls -la --time-style=full-iso /home/sites/<site>/public | sort -k6,7   # recently changed files
   find /home/sites/<site> -newer /home/sites/<site>/current -type f -name '*.php'
   ```
4. The site's access log for the first request to the planted file or the decoy (`/home/sites/<site>/logs/`), and the address it came from.
5. **Copy** anything you'll want later (the planted file, log extracts) to your own machine before cleaning.

Work out the way in: a vulnerable plugin or dependency, a stolen SFTP password or key, a leaked deploy key, a panel account. Until you know it, anything you restore can be broken into the same way.

## 4. Clean or rebuild

- **A site, files only touched**: redeploy from git (a release is a fresh copy), or restore the last backup from before the first event. Delete planted files left in `shared/`.
- **A site's database changed**: put it back to a moment before the first event (**Databases → Put back to**). The current state is kept as a backup first.
- **A server where someone had root**: don't clean it, replace it. Add a new server, move its sites (**Add server** on each site, then remove the old one), then retire the old one. Keep the old disk if the provider allows, for evidence.

## 5. Change the secrets

Assume everything the intruder could read was read:
- the site's environment secrets (API keys, app keys) and its database password (**Databases → Reset password**);
- SFTP passwords and SSH keys for the site; deploy keys for its repository;
- for a server with root taken: every site on it, plus the server's own keys (it's replaced anyway);
- third-party credentials the app used (payment, email, storage), at those providers.

## 6. Reopen

- **Release** a server only once it's rebuilt or you're sure it's clean.
- **Unfreeze** the site. Its workers and scheduler start again as its settings say.
- Watch its events and probe alerts for a day.
- **Mark as clean** once the way in is closed and secrets are changed. Until then the security checkup keeps failing.

## 7. Write up and tell people

Within a few days: what happened, when, how they got in, what they could reach, what you did, and what changes so it doesn't happen again. Send the customer the parts about their site.

If personal data may have been read: in the UK, the customer (as controller) may have to tell the ICO within 72 hours of becoming aware, and you (as processor) must tell the customer without undue delay. If card data may be involved, the customer's acquirer must be told under PCI DSS. Don't wait for the write-up to tell them.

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
