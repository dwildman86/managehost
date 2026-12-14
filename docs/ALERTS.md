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

**Conditions** are emailed when they start, again every `alerts.repeat_hours` (6) while they last, and once more when they clear. A condition that clears before anyone was emailed stays quiet. **Events** are emailed once.

## How emails are sent

- **One digest per minute at most:** everything waiting goes in a single email (new, still open, resolved), worst first, each with a link to the panel page to look at.
- **Recipients:** every active administrator who hasn't switched alert emails off on their *Account* page, plus any addresses in `alerts.recipients` (an on-call mailbox, for example). Up to 50 per email.
- **Hourly limit:** at most `alerts.max_per_hour` (12) emails an hour; anything held back goes in the next one. Mind GhostParse's own limits: 1,000 emails a day per account on its plans, 120 API requests a minute.
- **Failures:** a refused or failed send is recorded on the Alerts page and retried after five minutes, with nothing lost in between.
- **If the worker stops,** the alerts can't run there, so the control server's heartbeat (a separate service) notices and sends the *worker stopped* alert itself.

## Setting it up

1. **In GhostParse**, add your domain under *Domains*, publish the SPF, DKIM and DMARC records it shows, and click *Verify*.
2. **Still in GhostParse,** add the sending address (for example `alerts@yourcompany.co.uk`) under the domain's *Email addresses* with *Send* on.
3. **Create an API key** with the `send` permission. It is shown once.
4. **On the control server**, add the key to `/etc/managehost/secrets.php`:

   ```php
   'mail' => ['ghostparse' => ['api_key' => 'ek_live_…']],
   ```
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
| `mail.ghostparse.api_key` | — | In `secrets.php` |

## Commands

```bash
sudo mh alerts run    # check now and send anything waiting
sudo mh alerts test   # send a test email to every recipient
```

Alerts and delivery records are kept for 90 days.
