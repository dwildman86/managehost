# AI probe monitor

Automated scanners, increasingly driven by AI agents, don't send one obvious attack. They map a site: dozens of endpoints in a few minutes, the same endpoint tried again and again with mutated parameters, a run of 404s and 403s that turns into hits once something is found, rotating user agents, and machine-regular timing. No single request looks bad, so per-request rules (the WAF, Cloudflare's rules) miss it. The probe monitor looks at the **sequence** of requests from each address to each site.

## How it works

```
nginx (every site) ─▶ /var/log/managehost-probe/requests.jsonl   one JSON line per request
                                     │
            mh-probe (managehost-probe.service, python3) ◀── ModSecurity audit log (WAF matches)
              scores each (site, address) over a 5-minute window
                                     │
                     alerts.jsonl ─▶ agent, every minute ─▶ probe_alerts ─▶ Firewall tab
                                     │
          enforce mode only:  throttle on this server (nginx, 30 requests/minute, 15 minutes)
                              ban tier ─▶ control plane ─▶ Cloudflare IP list (every site, 60 minutes)
```

`bin/mh-probe` runs on every server. Each signal adds to an address's score on a site:

| Signal | What it looks for | Score |
| --- | --- | --- |
| Endpoint enumeration | 12+ distinct endpoints, most requests to a new one | 2.5 |
| Iterative mutation | One endpoint with 4+ different parameter shapes (IDs, quoting, lengths) | up to 3.5 |
| Error-heavy probing | Half or more of 10+ requests answered 4xx | 2.5 |
| Probe → discovery | Mostly errors early in the window, then mostly hits | 2.0 |
| User-agent rotation | 4+ different user agents from one address | 1.5 |
| WAF matches | 2+ WAF rule matches, together with another signal | 2.0 |
| Automated pacing | Very regular gaps between requests, 12+ a minute, together with another signal | 1.5 |

**Apps with one front script.** Many apps send every action through one file and name it in the query:
GhostParse Desk's `api.php?a=files/edit/sync`, `index.php?route=…`, `?action=…`. The action parameter (`a`,
`action`, `route`, `r`, `do`, `op`, `cmd`, `rest_route`) is part of the endpoint when its value looks like a route
(letters, digits, `-`, `_`, `.` and `/`), so `api.php?a=files` and `api.php?a=calls/ringing` are two endpoints, not
one endpoint mutated. A value with quotes, spaces or encodings is still a parameter shape, so payloads in the action
itself, or mutated on one action (`a=message&id=1'`, `id=1 or 1=1`…), still count. Regular pacing only backs up
other signs: an open editor saving every three seconds, or a mailbox asking every few seconds whether a call is
ringing, is just as regular as a script.

At **4.5** an alert is raised with the tier *throttle*; at **7** the tier is *ban*. An address gets at most one alert per site every two minutes.

### Slow probing

Some scanners send one exploit attempt every hour or so, for days: far too slow for the 5-minute window, fail2ban's two minutes or the WAF autoban's ten. The monitor also counts, **per address across every site on the server**, requests refused with 400, 401, 403, 404 or 405 over the last **24 hours**. An address with **10 or more**, spread over **at least 4 different hours**, and **no real page** (a 2xx or 3xx that isn't an asset) in that time gets a *ban* alert with the reason `slow_repeat_probing(errors=…,hours=…,sites=…)`, at most once every six hours.

**Slow probing is banned at Cloudflare's edge for a week, on every site, even from sites that are only observing.** The pattern is unambiguous (a visitor who also loads real pages never matches), and an hour's ban wouldn't outlast it. Turn it off with `probe.slow_ban => false`; change the length with `probe.slow_ban_minutes` (default 10080). The thresholds are `mh-probe`'s `--slow-window`, `--slow-errors` and `--slow-hours`.

### Decoy traps (AI attack agents)

AI attack agents map a site before attacking it: they ask for a page that can't exist (`/zzz-nonexistent-xyz123`) to learn what "not found" looks like, then go through API docs, config files, backups and debug consoles. Real visitors and search engines never ask for these. The monitor treats them as traps:

- **Decoy paths** that answer 404 or 410: `/swagger*`, `/openapi.json`, `/api-docs`, `/v2|v3/api-docs`, `/actuator/*`, `/env.js`, `/config.json`, `/backup.sql`, `/db.sql`, `/dump.sql`, `/backup.zip`, `/id_rsa`, `/config.php.bak`, `/_ignition/execute-solution`, `/_profiler`, `/phpinfo.php`, `/console`, `/admin/backup`, `/admin/config`, dependency lockfiles (`/composer.lock`, `/package-lock.json`, `/yarn.lock`, `/Gemfile.lock`, `/requirements.txt`), Docker and Kubernetes APIs (`/_ping`, `/containers/json`, `/api/v1/namespaces`), cloud metadata paths (`/latest/meta-data`, `/computeMetadata/v1`), and any path containing `nonexistent`, `artex` or `zzz-`. A site that really serves one of these (a 200, or a 401/403 from its own login) never counts.
- **Two different decoys within ten minutes**, from one address on any site, raise a *ban* alert with the reason `trap_paths(n=…: …)`. One on its own is ignored: a mistyped link can't trip it.
- **An attack agent's own user agent** (`artex`, `norma/`, `scopeweaver`, `spa-api-recon`, `reconprobe`, `hexstrike`, `cyberstrikeai`) raises one straight away, as `ai_attack_agent_ua(…)`. Cloudflare blocks these at the edge too (*Block scanners*), so this catches the ones that reach the server directly.

### Scripts dressed as Chrome

Attack tools copy a Chrome user agent onto curl, Python or a scanner so they look like a visitor. Chrome, Edge, Opera and Brave send `Sec-Fetch-Mode` and `Sec-CH-UA` with every HTTPS request; those scripts send neither. nginx logs both headers, and an address claiming to be Chromium without them, refused on **four different pages of one site within ten minutes**, raises a *challenge or throttle* alert, `browser_imposter(paths=…)`. Plain HTTP (where browsers leave the headers out), log lines written before the fields existed and anything not claiming to be Chromium are ignored. `mh-probe --imposter-paths` changes the count. Cloudflare challenges the same requests at the edge (*Challenge fake browsers*, docs/CLOUDFLARE.md).

Dependency lockfiles and changelogs at a site's top folder (`composer.json`/`.lock`, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Gemfile`/`.lock`, `requirements.txt`, `CHANGELOG*`, `CHANGES.txt`) answer 404 on every site: they name each package's exact version, which is what attack tools match against CVEs.

**Traps ban at Cloudflare's edge for a week, on every site, even from sites that are only observing**, like slow probing. Protected addresses are never banned. Turn it off with `probe.trap_ban => false`; change the length with `probe.trap_ban_minutes` (default 10080). `mh-probe --trap-hits` changes how many decoys it takes.

What it ignores:

- **Page assets that loaded fine** (CSS, JS, images, fonts). Most are never logged (nginx serves them with logging off), and the rest are skipped, so an ordinary page view never looks like enumeration.
- **Protected addresses:** private and reserved ranges, the firewall allowlist, this server's own addresses and Cloudflare's ranges. These are never scored, throttled or banned.
- **Sites set to Off.**

**Carrying on after a block.** Once an address has had a 403 or 429 from the platform on a site (the WAF, the throttle: nginx answered without asking the application, `"up"` empty in the request log), it gets 15 more refused requests (any 4xx except 401) within five minutes before it's banned (`--persist-after`, `--persist-window`). People who hit a block stop or go back; tools keep going. The application's own 403s and 429s ("only its owner can do that", "a code was sent less than a minute ago") don't start it: signed-in people meet those in normal use. Enforce mode only.

**Touches for correlation.** An address that gets three refused requests on different paths of a site within ten minutes (or one WAF block) is noted quietly (`--touch-paths`). Nothing happens to it on that site; the control server adds them up across every site and bans addresses and ranges seen on 20 or more ([OPERATIONS.md](OPERATIONS.md#firewall-and-fail2ban)).

## Modes (per site, on the Firewall tab)

| Mode | What happens |
| --- | --- |
| **Observe** (the default for every site) | Alerts are recorded and shown, nothing is blocked, except slow probing and decoy traps (above), which are banned for a week. |
| **Enforce** | Every alert throttles that address on that site to 30 requests a minute (burst 10, then HTTP 429) for 15 minutes, on the server that saw it. *Ban*-tier alerts also ban the address at Cloudflare's edge for an hour, on every site (source `probe` on the admin Firewall page). |
| **Off** | The site isn't watched. |

**Rolling out:** leave a site observing for a week or two. Look at the alerts on its Firewall tab: the address, the score, the reasons and the WAF rules involved. Anything legitimate that shows up (an uptime checker, a partner's integration, your own load tests) belongs on the firewall allowlist (`firewall.allowlist`). Then switch the site to Enforce. Throttles end on their own, or straight away when the site goes back to Observe.

## Settings

```php
'probe' => [
    'enabled' => true,          // false: no monitor on this server, and no request log
    'throttle_minutes' => 15,
    'ban_minutes' => 60,
    'slow_ban' => true,         // ban slow repeated probing, even from observing sites
    'slow_ban_minutes' => 10080, // a week
    'trap_ban' => true,         // ban addresses caught by decoy traps, even from observing sites
    'trap_ban_minutes' => 10080, // a week
    'retention_days' => 30,     // alerts in the panel
],
```

The scoring thresholds and the 5-minute window are in `bin/mh-probe` (`--window` changes the window).

## Privacy

The request log holds each request's time, site, address, method, URI, status, size and user agent: the same as a site's own access log, without the referrer. It is readable by root and `adm` only and rotated daily, with one previous day kept (500 MB at most). The panel stores only alerts: the address, the score, the reasons and the WAF rule numbers.

## Cost

One extra log line per request in nginx, and a Python process on each server (capped at half a CPU and 512 MB, normally far below either). Assets that are served with logging off cost nothing.

## Files

| Path | What |
| --- | --- |
| `/var/log/managehost-probe/requests.jsonl` | One JSON line per request (nginx `log_format managehost_probe`) |
| `/var/log/managehost-probe/alerts.jsonl` | Alerts from `mh-probe`, collected by the agent |
| `/etc/managehost/probe.json` | Each site's mode and the protected addresses (agent, every minute) |
| `/etc/nginx/managehost/probe-throttle.map` | Addresses being throttled, per site (agent) |
| `managehost-probe.service` | The monitor (`journalctl -u managehost-probe` shows its alerts too) |
