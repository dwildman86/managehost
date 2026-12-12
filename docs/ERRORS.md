# Errors and endpoint performance

Two views into how a site's application is behaving, collected by the agent on each server every minute, with nothing to install in the application.

## Errors

The **Errors** tab of a site lists its application errors, grouped into issues.

### Where they come from

- **PHP's error log** for the site's pool (`logs/php-error.log`): fatal errors, uncaught exceptions with their stack traces, parse errors, warnings, notices and deprecations, and lines the application writes with `error_log()`.
- **Laravel's logs** in `storage/logs` (under `shared/`, `current/` or the site's home): entries at `WARNING` and above, with the exception and its stack trace. `DEBUG`, `INFO` and `NOTICE` are the application's own logging and are left out.

Like the access log, the first look at a site starts at the end of each log: older errors aren't imported. A log that appears later (Laravel's daily files) is read from the start.

### Grouping

Repeats of the same problem are one issue. Its fingerprint is the level, the exception class, the message with its changing parts taken out (numbers, IDs, UUIDs, hashes, email addresses and quoted data) and the file. The line number and the release directory are left out, so editing the file or deploying doesn't start a new issue. Short quoted names stay in, so `Undefined array key "email"` and `Undefined array key "phone"` are separate issues.

Each issue has its first and last time seen, how many times it happened (and an hourly chart for the last two days), the latest stack trace, and **the page**: the request that failed with a server error (5xx) at that moment, without its query string.

### Releases

Each issue records the release that was live when it first happened. If that was within 7 days of the release going live, it's marked **New in** that release (for example *New in b7e1c0d*), so a problem that started with Tuesday's deploy says so. The issue page also lists the releases deployed since it first happened.

### Resolve and ignore

- **Resolve** when it's fixed. If it happens again it reopens, is marked *Came back*, and an alert goes out.
- **Ignore** for noise you accept. It's still counted but never alerted on.
- **Reopen** puts either back in the open list.

Administrators and the site's owner can do all three.

### Alerts

Administrators get the usual alert emails ([ALERTS.md](ALERTS.md)) for fatal errors and errors (never warnings or notices):

- **New error** on a site, with the file, the page and the release it appeared in.
- **An error came back** after it was marked resolved.
- **Error spike**: an issue happened at least `apm.spike_min` (100) times in the last hour and `apm.spike_factor` (10) times its hourly average over the day before.

New-error alerts start a day after error tracking is installed, so errors that were already happening don't all arrive at once.

### Monthly report

Each site's line in the [monthly report](REPORTS.md) says how many fatal errors and errors were recorded, how many were new problems, and how many were fixed.

### Safety

`logs/` belongs to root, so the site can't swap its error log for a link to another file; it's only opened when it is a plain file owned by the site's user. Laravel's `storage/logs` belongs to the site, so it is read as the site's user, with a time limit and without following a link: it can only ever read what the site could read itself. Each server adds what it finds through its own database account, which can add errors for its own sites and can't read them back.

## Endpoints

Below the charts, the **Metrics** tab groups the site's requests by route and lists:

- **Slowest**: by 95th percentile response time (routes with at least 5 requests in the range), with the median, the time spent in PHP and the share of all the site's request time.
- **Busiest**: by number of requests.
- **Most server errors**: routes answering with 5xx, and how often.

URLs are grouped by shape: numbers become `{id}`, UUIDs `{uuid}`, long hex strings `{hash}`, opaque tokens `{token}`, slugs (`my-first-post`) `{slug}`, and email addresses `{email}`. Query strings are dropped (they are where tokens and personal data are), and static files are grouped by folder and type (`/wp-content/*.jpg`). A site keeps up to 300 routes an hour; any more are counted as `(other)`.

Requests are added up an hour at a time with a latency histogram, so the percentiles are estimates accurate to the band they fall in (under 100 ms, 250 ms, 500 ms, 1 s, 2.5 s, 5 s, 10 s, and slower).

**In PHP** is `$upstream_response_time`: how long PHP-FPM took to answer, including any wait for a free PHP worker. The rest of a request's time is nginx sending the response to Cloudflare. A route that's slow in PHP while the site's CPU is low is usually waiting: on the database, an outside API, or a free PHP worker. This needs the log format from this version, which the update installs; until a server is updated the column is left out.

Route figures are kept for `apm.route_days` (30) days, error counts by hour for 90 days, and issues until they haven't been seen for 90 days.

## Settings

```php
'apm' => [
    'errors' => true,        // read error logs into issues
    'alerts' => true,        // email new errors, errors that come back, and spikes
    'spike_min' => 100,
    'spike_factor' => 10,
    'route_days' => 30,
],
```
