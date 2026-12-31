# Monthly reports

Every customer gets a report on the 1st of each month covering the month before: what the platform did for their sites, in plain words they can forward to their own clients.

## What's in it

For the account as a whole and for each site:

- **Threats stopped:** what the edge blocked and challenged plus what the web application firewall blocked at the server. Each site's lines name who stopped it: *the WILDYE Firewall* for what our edge servers stopped ([EDGE.md](EDGE.md)), and *Cloudflare* for what Cloudflare stopped before the site moved or while standing in for the edges ("Cloudflare, standing in" when both did in the same month; [edge security analytics](CLOUDFLARE.md#edge-security-analytics)). Reports made before 0.102.5 hold one figure and still say Cloudflare. A site's protections name the edge in front of it: the WILDYE Firewall (noting monitor mode), Cloudflare, or nothing for a site served directly.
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

## Attacks stopped, on the website (since v0.70.0)

`GET /public/attack-stats` answers, without signing in and outside the panel gate, the attacks stopped across the whole platform in the last 7 days:

| Field | What's counted |
|---|---|
| `edge` | Edge blocks (the WILDYE Firewall's and Cloudflare's), plus challenges nobody got through. "I'm Under Attack" mode's challenges are left out, because it challenges real visitors too |
| `firewall` | Requests the web application firewall blocked on the servers, plus scanners the probe monitor throttled or banned |
| `bans` | Addresses banned platform-wide in the period |
| `total` | `edge` + `firewall` |

Totals only: no site, customer, domain or address is in it, and each figure is rounded down to two significant figures over 100 (12,345 becomes 12,000), so it can't be used to watch one customer's traffic. It's worked out at most every 10 minutes (`src/Reports/AttackStats.php`).

The website's `attack-stats.php` fetches it from `PANEL_URL` on the web server, so visitors' browsers never contact the panel, and the counter on the home and security pages fills in from that. If the panel can't be reached, the last figures are shown for up to a day, then the counter is hidden.
