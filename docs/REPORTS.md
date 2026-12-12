# Monthly reports

Every customer gets a report on the 1st of each month covering the month before: what the platform did for their sites, in plain words they can forward to their own clients.

## What's in it

For the account as a whole and for each site:

- **Threats stopped:** what Cloudflare's edge blocked and challenged ([edge security analytics](CLOUDFLARE.md#edge-security-analytics)) plus what the web application firewall blocked at the server.
- **Attacks held off:** each time "I'm Under Attack" mode switched on by itself.
- **Scanning caught:** addresses the probe monitor caught looking for weaknesses.
- **Traffic:** requests served, typical response time and the share of server errors.
- **Backups:** how many were taken, whether any failed, the latest one, and restore tests that proved a backup works.
- **Application errors:** how many fatal errors and errors happened, how many were new problems, and how many were fixed ([error tracking](ERRORS.md)).
- **Releases** deployed, **WordPress** core checks against wordpress.org, and **checkout page** checks for card-skimming scripts.
- **Always on:** the protections switched on for the site (firewall, scanning detection, outbound lock, code lock and so on).
- **Across the platform:** updates installed on the servers running the customer's sites, vulnerability scans, and the size of the shared blocklist.

Lines with nothing to report are left out. No addresses, server names or rule names appear, so the report can go to the customer's own clients as it is.

## Where customers find it

- **Email** on the 1st, from `reports.send_hour` (07:00 UTC), to the customer and every team member who hasn't switched it off. It uses GhostParse, like the alerts, and is sent from `reports.from` (or `alerts.from` if that's empty) under the panel's name (`app.name`).
- **Reports** in the panel menu: every month's report, with *Print or save as PDF*. Each person can switch the email off or on there.

A report is kept as it was made, so it reads the same later.

## Administrators

*Reports* lists every customer with their latest report. Under *Make a report*, pick a month to make it again (current month to date included). *Make and email* also sends it. The monthly run sends only once per customer and month. If email failed or isn't set up, the reason shows in the list.

## Where the figures come from

Per-minute traffic and firewall figures are kept for 30 days, so each site's day is rolled up into `site_daily` (kept 400 days) every hour at :17. The first run after installing reaches back 31 days. Edge figures come from `edge_counts` (90 days). Cloudflare samples the events of busy sites, so attack figures are estimates, and the report says so.

## Settings

```php
'reports' => [
    'enabled' => true,
    'email' => true,       // email on the 1st (needs GhostParse)
    'send_hour' => 7,      // UTC
    'from' => '',          // empty: alerts.from
],
```
