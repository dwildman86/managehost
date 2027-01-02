# Email alerts

The control server checks the platform every minute and emails administrators when something needs attention. Mail goes out through **GhostParse** (`POST https://ghostparse.com/v1/emails`). Everything is also listed on the panel's **Alerts** page.

## What raises an alert

| Alert | Kind | Severity |
| --- | --- | --- |
| A server is offline (no heartbeat for 5 minutes; not while it is being patched) | condition | critical |
| A site is being recovered from a failed server, or is held because the server still answers ([RECOVERY.md](RECOVERY.md)) | condition | critical |
| A recovery finished or failed | event | critical (done: warning) |
| The control worker has stopped (no job processed for 5 minutes; raised by the heartbeat) | condition | critical |
| Disk at or above `alerts.disk_percent` (90%) | condition | warning (critical from 97%) |
| Network storage not mounted or not answering on a server that uses it | condition | critical |
| The WAF isn't running on a server serving sites with the firewall on | condition | warning |
| MySQL unhealthy on a database cluster member | condition | critical |
| Replication stopped on a standby | condition | critical |
| A standby more than `alerts.replication_lag_seconds` (300 s) behind | condition | warning |
| Jobs waiting more than 15 minutes | condition | warning |
| A job failed (except log viewing and autoscaling checks) | event | warning |
| A backup failed | event | critical |
| Backups that should have run and didn't: no full backup of a site in 27 hours (8 with frequent backups), no database backup in 3 hours with frequent backups, or no backup of a server itself in 27 hours. One alert per server. | condition | critical |
| Point-in-time recovery stopped: no round of binary log shipping on a database server for 20 minutes (or rounds with errors: warning) | condition | critical |
| Alert emails, or push alerts, have failed for 15 minutes (each channel reports the other) | condition | critical |
| A zone's Cloudflare settings no longer match what the panel set, or a DNS record points at one of our servers with the proxy off ([CLOUDFLARE.md](CLOUDFLARE.md#watching-the-account)) | condition | critical (milder changes: warning) |
| Changes or sign-ins in the Cloudflare account that didn't come from the panel ([CLOUDFLARE.md](CLOUDFLARE.md#watching-the-account)) | event | critical for members, API tokens, SSL, firewall and Workers; else warning |
| A database cluster failed over, fenced a primary, degraded or reported an error | event | critical (fenced: warning) |
| A site's Redis failed over | event | warning |
| A Katapult cloud server failed to set up | event | warning |
| A zone switched to I'm Under Attack automatically, or Cloudflare refused the switch ([CLOUDFLARE.md](CLOUDFLARE.md#automatic-im-under-attack-mode)) | event | critical |
| An API, opted-out or snoozed zone looks under attack (not switched; at most hourly) | event | critical |
| A zone left I'm Under Attack | event | warning |
| Cloudflare's edge is blocking or challenging far more of a zone's requests than usual ([CLOUDFLARE.md](CLOUDFLARE.md#edge-security-analytics)) | condition | warning |
| A new application error (fatal or error) on a site, with the page and the release it first appeared in ([ERRORS.md](ERRORS.md)) | event | warning |
| An error marked resolved has happened again | event | warning |
| An error is happening far more than usual (at least `apm.spike_min` an hour, `apm.spike_factor` times its usual rate) | condition | warning |
| A release was rolled back by the deploy guard, or made things worse with the guard set to alert only ([ERRORS.md](ERRORS.md#deploy-guard)) | event | critical |
| A site's scheduler hasn't run for `app_health.scheduler_minutes` (10) ([APPLICATIONS.md](APPLICATIONS.md#background-jobs)) | condition | critical |
| Fewer queue workers running than configured, for `app_health.worker_grace_minutes` (3) | condition | critical |
| A job has waited in Laravel's database queue for `app_health.queue_wait_minutes` (15) | condition | critical |
| `app_health.failed_per_hour` (10) jobs failed in the last hour | condition | warning |
| New critical or high vulnerabilities in packages a site runs, one email per site ([PACKAGES.md](PACKAGES.md)) | event | critical if any is critical, else warning |
| A server's disk, memory or CPU is on course to reach its level within `capacity.warn_days` (30) ([CAPACITY.md](CAPACITY.md)) | condition | warning (critical within 7 days) |
| A service has failed on a server: any systemd unit in the failed state, ours or not ([OPERATIONS.md](OPERATIONS.md#failed-services-and-running-out)) | condition | critical for the platform's own services, MySQL, nginx, PHP, Redis and the security tools; other units warning |
| A process killed for want of memory (out-of-memory kill), with which one | condition (an hour) | warning |
| A filesystem over `resources.inode_percent` (85%) of its inodes | condition | warning (critical from 95%) |
| Open files over `resources.files_percent` (80%) of the kernel's limit | condition | warning (critical from 95%) |
| MySQL refused connections (all `max_connections` in use), or is over `resources.mysql_percent` (85%) of them | condition | critical / warning |
| A domain's registration expires within `domains.expiry_days` (30), has expired, or is being deleted by its registry ([OPERATIONS.md](OPERATIONS.md#domains)) | condition | warning (critical within 7 days) |
| A zone's domain no longer points at its Cloudflare nameservers | condition | critical |
| A domain moved to another registrar, or its nameservers changed | event | critical |
| A certificate issued for a customer's names by anyone but Cloudflare's edge (Certificate Transparency) | event | warning (critical from a CA Cloudflare doesn't use) |
| A new administrator, someone made an administrator, or an administrator's two-factor removed (by themselves or another admin) ([OPERATIONS.md](OPERATIONS.md#telling-people-about-their-account)) | event | critical |
| An administrator signed in from a country they haven't signed in from before | event | warning |
| One person downloaded more than `data_browser.export_alert_per_day` (5) database exports in a day | event | warning (critical above 3 times that) |
| An SSH key added, or an export downloaded, from an address the person didn't sign in from and never has | event | warning |

**Conditions** are emailed when they start, again every `alerts.repeat_hours` (6) while they last, and once more when they clear. A condition that clears before anyone was emailed stays quiet. **Events** are emailed once.

## The heads-up display

*Overview → Heads-up display* (`/hud`, admins only) puts the whole platform on one screen. It's meant for a wall TV or a second monitor. It also works on a laptop and a phone, where it scrolls. It refreshes every 15 seconds and shows:

- **Headline:** one line for the whole platform. Green "All systems normal", amber when warnings are open, red for any critical alert, server down or site in Under Attack mode.
- **Open alerts:** worst first, with how long each has been open. A new critical alert makes the panel flash.
- **Under Attack mode:** each site in it, why, and for how long.
- **Live attack map:** the same feed as *Security → Live threat map*.
- **Traffic, last hour:** requests a minute, the share of server errors, the slowest p95, firewall blocks, a chart, and any site with more than 5% errors in the last 15 minutes.
- **Servers:** a tile each, with CPU, memory and disk, a CPU line for the hour, and anything waiting such as security updates, a reboot or replication lag. A server unheard from for 5 minutes shows as offline. With more than 4 servers the CPU lines are left off, and with more than 8 each tile shrinks to one line.
- **Database HA:** each cluster and its members. Only shown when you have clusters.
- **Work and protection:** jobs running, queued and failed, deploys in the last day (with deploy-guard rollbacks), firewall blocks, bans and security events.
- **Backups and watch:** backups in the last day and the locked offsite copy. Also whether the control worker is running, the dead-man's switch, alert email, how many devices get notifications, security updates waiting, the CIS benchmark score, the last vulnerability scan, and customers past due.

Each part is read on its own, so if one can't be read the rest still show. If the connection drops, the screen greys and the footer says how old the figures are. If the sign-in has ended, the footer asks you to sign in again. *Full screen* hides the browser around it. Where the browser allows, the screen is kept from sleeping while the display is open.

For a wall screen, sign in on that screen's browser as an administrator and leave `/hud` open. The display itself changes nothing, and every link on it opens the normal panel page. But it uses an ordinary admin sign-in, and its refreshes count as activity, so that browser stays signed in. Anyone at the screen could open the panel as you. Only leave it running where that's acceptable, such as a locked office, and sign out when you take it down.

### The NOC screen

The display has a second screen, **NOC** (`/hud/noc`, or the *NOC* tab at the top). The overview shows how the platform is doing. The NOC is what the person on watch works from:

- **Incident queue:** every open alert, with a response clock. Untaken alerts come first. The target to take an alert is 15 minutes for critical, 4 hours for warning and a day for info. The clock turns amber at half the target and red once it runs out.
- **Take it:** press *Take it* when you start on an alert and add a short note if you like, for example "restarting php-fpm". Everyone on the NOC sees who has it, the take is written to the audit log, and its repeat reminder emails stop. *Hand back* puts it back in the queue and the reminders start again. If the alert resolves and the same problem comes back later, it opens untaken. Taking an alert doesn't resolve it: it still resolves on its own once the check passes.
- **Service matrix:** a row for each server (control, web nodes, edges and the email server) and a cell for each check: reachable (heard from in the last 5 minutes, and not isolated), services (failed systemd units, plus the edge and email agents' own service checks and GhostParse's health check), firewall, IDS (Suricata), clock sync, and patches (security updates and reboots waiting). Each cell is green, amber, red, or a dash where that server doesn't report the check. Hover over a cell to see why.
- **Network traffic, 1 hour:** the actual traffic in and out of every server, read from each server's own network interface counters once a minute. It shows the platform's total now and its peak this hour, a chart of the hour in (green) and out (blue), and a row for each server: in, out, packets a second and a small chart of its hour. Hover over a figure to see its peak and its usual. A server running at 3 times or more its 24-hour average, and over 20 Mb/s, is marked (for example "Out 15× usual") and turns the headline amber. Unusual *outbound* traffic is worth a look: it can mean a backup or a big deploy, but also data leaving or a compromised server sending. The figures count physical interfaces only (not loopback, containers or bridges), and include the private network, so traffic between your own servers shows on both of them. A server starts reporting once its agent is updated to this release.
- **Edge network, 5 minutes:** each edge's requests a second, the share it stopped, the error rate, p95, bandwidth, CPU and version, or how long it has been silent.
- **Email:** GhostParse's health and response time, the mail queue and deferred mail, any stopped services and the release.
- **Timeline, 6 hours:** alerts opened, taken and resolved, deploys, failed jobs, Under Attack mode, database cluster events and critical security events, newest first, each linked to its page.

The headline at the top is red when a critical alert hasn't been taken, when any alert is past its response time, or when a matrix cell is red. It's amber while alerts are waiting to be taken, and green when nothing needs handling.

**Rotate** (on either screen) switches between Overview and NOC every minute, for a wall screen. The browser remembers the setting. The wall-screen advice above applies here too, with one addition: the NOC can take and hand back alerts as the admin signed in on that screen.

## How emails are sent

- **One digest per minute at most:** everything waiting goes in a single email (new, still open, resolved), worst first, each with a link to the panel page to look at.
- **Recipients:** every active administrator who hasn't switched alert emails off on their *Account* page, plus any addresses in `alerts.recipients` (an on-call mailbox, for example). Up to 50 per email.
- **Hourly limit:** at most `alerts.max_per_hour` (12) emails an hour; anything held back goes in the next one. Mind GhostParse's own limits: 1,000 emails a day per account on its plans, 120 API requests a minute.
- **Failures:** a refused or failed send is recorded on the Alerts page and retried after five minutes, with nothing lost in between.
- **If the worker stops,** the alerts can't run there, so the control server's heartbeat (a separate service) notices and sends the *worker stopped* alert itself.

## Emails to account holders

Alerts go to the team. Separately, each person is emailed about **their own account**: a sign-in from a new browser or country, changes to their password, two-factor and passkeys, people added to or removed from their customer account, SSH keys added to their sites, and every export and download of their databases. These go through the same GhostParse sender (`alerts.from`, named `security.notice_from_name` or `app.name`), from the control worker within a minute, with a person's waiting notices in one email. They are also listed on that person's **Account** page. See [OPERATIONS.md](OPERATIONS.md#telling-people-about-their-account).

## If the alerts themselves stop

Every alert comes from the control server. If it goes down, loses its network, or can't send email, nothing above reaches anyone. Two things cover that.

### Dead-man's switch

Once a minute the control server's heartbeat (its own service, separate from the worker) pings an outside check. If the pings stop, that service alerts you by whatever means you set up there: SMS, a phone call, an app notification, Slack. If something stops alerts working, it pings the check's failure URL with the reason. That covers the worker stopping, the control database not answering, and email or push failing for 15 minutes.

1. Create a check at [healthchecks.io](https://healthchecks.io) (free), or Better Stack or Cronitor, with a period of **1 minute** and a grace time of **5 minutes**, and add the integrations that should reach you there.
2. Put its ping URL in `/etc/managehost/secrets.php` on the control server:

   ```php
   'alerts' => ['deadman_url' => 'https://hc-ping.com/<uuid>'],
   ```

   For healthchecks.io and Better Stack, failures go to the same URL with `/fail`. For other services, set `alerts.deadman_fail_url`. Without one, a failure leaves the ping out, so the check goes late instead.
3. Within a minute, the *Alerts* page shows the switch as **Healthy**. The security checkup warns while it isn't set up, and fails when it stops pinging.

### Push alerts

A second channel for critical alerts, independent of email. Set `alerts.push_url` in `config.php` (or `secrets.php`) to one of:

| Where | URL | Format |
|---|---|---|
| A phone, through [ntfy](https://ntfy.sh) | `https://ntfy.sh/<a long random topic name>` (or your own ntfy server) | worked out from the URL; urgent priority for critical alerts |
| Slack (also Mattermost) | an incoming webhook URL, `https://hooks.slack.com/services/…` | worked out from the URL |
| Anything else | your webhook | JSON: `title`, `text`, `alerts`, `resolved` |

Set `alerts.push_format` (`ntfy`, `slack` or `json`) if the URL doesn't make it obvious. Set `alerts.push_token` if the topic needs an access token; it is sent as `Authorization: Bearer`. Only critical alerts are pushed, and their resolutions follow. Set `alerts.push_severity` to `warning` to push warnings too. Each run sends at most one message, and the channel has the same hourly limit as email. **Send a test alert** on the *Alerts* page sends to both channels.

### Notifications on your devices

Alerts can also arrive as notifications on an administrator's phone or computer, from the installed panel app or the browser. This uses Web Push directly, with no extra service or account to set up.

**Turning them on.** Each administrator does this per device, on *Account → Notifications on your devices*:

1. On an **iPhone or iPad** (iOS 16.4 or later), open the panel in Safari and tap Share → *Add to Home Screen*. Open the panel from the Home Screen icon and sign in. Safari only allows web notifications in an app added to the Home Screen.
2. On **Android, Windows, Mac or Linux**, open the panel in Chrome, Edge, Firefox or Safari. Installing the app (*Install app* in the menu) is optional.
3. Choose what the device gets, then tap **Turn on for this device** and allow notifications when asked. A test notification arrives within a few seconds.

**Levels.** Each device has its own level, which can be changed at any time in the device list:

| Level | What it gets |
|---|---|
| Critical only | A site under attack or Under Attack mode switched on, a server or the control worker down, failed backups, database failovers, critical security events, alerts that can't get out |
| Critical and warnings (default) | The above, plus warnings: a disk filling, Under Attack mode switched off, a failed job, Cloudflare stopping an attack, CIS rules that start failing, and the like |
| Everything | The above, plus information: new customers, shared hosting growing |

Whatever the level, a device also gets its owner's own account notices: a sign-in from a new device or country, or a changed password, second factor or passkey. A notice that isn't yours never reaches your devices.

**How notifications behave**

- Each notification opens the page for its alert when tapped.
- Critical alerts are sent at high urgency and stay on screen until dismissed, on platforms that allow it.
- When a condition clears, a quiet *Resolved* notification replaces the alert.
- If more than three alerts arrive at once, the device gets one summary instead.
- Each device gets at most `alerts.webpush_per_hour` notifications an hour (20 by default). Past that, one summary points to the *Alerts* page.
- Alerts more than an hour old aren't sent; they're on the *Alerts* page and in the email.

**Privacy and security**

- Each message is encrypted to the device (RFC 8291). The push service that carries it (Apple, Google, Mozilla or Microsoft) only ever sees ciphertext.
- The control server signs each request with its VAPID key (RFC 8292), so those services only accept messages for these subscriptions from your control server. The key lives in `/etc/managehost/vapid.key` (root only). It is made by `mh vault --ensure`, which the installer and every update run.
- The control server only sends to those four push services.
- Only active administrators get platform alerts. Turning an administrator off stops their devices at once.
- A device that uninstalls the app, or turns notifications off in its settings, is removed automatically the next time the push service reports it gone.

The *Alerts* page shows how many devices are subscribed and the last delivery problem, if any. Each device in the Account list shows when it last received a notification and any error, with a **Test** button.

**Outbound access.** The control server must be able to reach `web.push.apple.com`, `fcm.googleapis.com`, `updates.push.services.mozilla.com` and `*.notify.windows.com` on port 443.

## Setting it up

1. **In GhostParse**, add your domain under *Domains*, publish the SPF, DKIM and DMARC records it shows, and click *Verify*.
2. **Still in GhostParse,** add the sending address (for example `alerts@yourcompany.co.uk`) under the domain's *Email addresses* with *Send* on.
3. **Create an API key** with the `send` permission. It is shown once.
4. **On the control server**, add the key to `/etc/managehost/secrets.php`:

   ```php
   'mail' => ['ghostparse' => ['api_key' => 'ek_live_…']],
   ```

   The panel's web process can't read `secrets.php`, so email it sends (sign-up, account ready, failed payments, a report sent from the Reports page) is queued in `mail_outbox` and the control worker sends it within a minute. One GhostParse refuses is marked failed; one not sent within 3 days is dropped.
5. **Set the sender and any extra recipients** in `/etc/managehost/config.php`:

   ```php
   'alerts' => [
       'from' => 'alerts@yourcompany.co.uk',
       'recipients' => ['oncall@yourcompany.co.uk'],   // optional
   ],
   ```
6. **Check it:** *Alerts → Send a test email* in the panel, or `sudo mh alerts test`.

The key never reaches the panel's web process (`secrets.php` is root only), so the test runs as a job on the control worker; its result is on the Activity page.

## Settings

| Key | Default | |
| --- | --- | --- |
| `alerts.enabled` | `true` | `false` keeps recording alerts but sends nothing |
| `alerts.from`, `alerts.from_name` | —, `ManageHost alerts` | Sender (must be allowed to send in GhostParse) |
| `alerts.recipients` | `[]` | Extra addresses |
| `alerts.repeat_hours` | `6` | Reminder interval for open conditions |
| `alerts.max_per_hour` | `12` | Email limit |
| `alerts.disk_percent` | `90` | Disk alert threshold |
| `alerts.replication_lag_seconds` | `300` | Standby lag threshold |
| `alerts.webpush` | `true` | Notifications on administrators' devices |
| `alerts.webpush_per_hour` | `20` | Most notifications a device gets an hour |
| `mail.ghostparse.api_key` | — | In `secrets.php` |
| `mail.ghostparse.panel_secret` | — | In `secrets.php`; turns on [Email and Email ops](EMAIL.md) |

## Commands

```bash
sudo mh alerts run    # check now and send anything waiting
sudo mh alerts test   # send a test email to every recipient
```

Alerts and delivery records are kept for 90 days.
