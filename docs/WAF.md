# Web application firewall

Every site gets its own web application firewall on the origin: **ModSecurity v3** in nginx, running the **OWASP Core Rule Set (CRS) 3.3**. It inspects each request to PHP for SQL injection, XSS, remote code execution, local/remote file inclusion, PHP injection, protocol abuse and scanners. It sits behind the Cloudflare rules on each zone (blocklist, probes, rate limiting), not in place of them. Cloudflare stops a lot at the edge; the origin WAF sees the full request, request bodies included, and is configured per site.

The WAF judges each request on its own. Probing spread over many harmless-looking requests is caught by the [AI probe monitor](PROBE-MONITOR.md), which also takes the WAF's matches into account.

## How it works

```
request ─▶ Cloudflare (zone rules, platform blocklist) ─▶ nginx on each server
                                                           │
                                     ModSecurity + CRS ◀───┘  (site's own mode, paranoia, threshold, exclusions)
                                           │
                     blocked (403) ◀───────┴───────▶ PHP-FPM
                           │
               JSON audit log ─▶ agent (every minute) ─▶ waf_events + per-minute counts ─▶ Firewall tab
                                                                    │
                                    control plane: repeat offenders ─▶ Cloudflare IP list (banned on every site)
```

- **One rule set, parsed once.** `/etc/managehost-waf/main.conf` loads the CRS at nginx's http level with the engine **off**. 300 sites cost about 10 MB per nginx worker, and `nginx -t` stays fast, because the parsed rules are shared.
- **Per site.** A site whose WAF is on gets `modsecurity on` and its own small file (`/etc/managehost-waf/sites/<domain>.conf`). Its rules run before the CRS initialises, so they set the paranoia level, the blocking threshold and the allowed methods, and switch individual rules off (`ctl:` actions, scoped to a path or a field where asked). Everything written there is validated twice, in the panel and again on the server, because it is configuration.
- **Anomaly scoring.** Each matching rule adds to a request's score (critical 5, error 4, warning 3, notice 2). The request is blocked when the score reaches the site's threshold (5 by default, so a single critical match is enough).
- **APIs.** JSON bodies are parsed (`application/json` and `application/*+json`) and inspected field by field. PUT, PATCH and DELETE are allowed; the CRS default would refuse them.
- **Static files** (CSS, JS, images, fonts) skip inspection: they never reach PHP.

## Modes

| Mode | What happens |
| --- | --- |
| **Detect** (the default for new and existing sites) | Requests the rules would block are recorded but still reach the site. |
| **Block** | Those requests get a 403 (400 for request bodies that can't be parsed). |
| **Off** | No inspection; the site's WAF file is removed. |

**Rolling out:** leave a site in detect mode for a week or two of real traffic. Look at the *Firewall* tab and add exclusions for anything legitimate (see below). Switch to block when the list only shows attacks. Raise the paranoia level the same way: detect first.

## The Firewall tab

On every site, for administrators and the site's customer:

- what was blocked (or would have been) in the last 7 days, and as a share of traffic;
- the most frequent rules, with the path each one mostly fires on;
- the top source addresses, and whether they are banned;
- recent events: time, server, result and score, address, method and URI, user agent, and each rule that matched with the data it matched on. Filter by address or by rule.

Administrators also change the mode, paranoia level, threshold and auto-ban, manage exclusions, and [test requests](#testing-a-request) against the site's real firewall. Next to each rule and event, **Allow…** pre-fills an exclusion for that rule on that path.

### Exclusions

A legitimate request flagged by a rule (an editor posting HTML, an API taking SQL-like filter strings) is handled by switching off **that rule, as narrowly as possible**:

| Scope | Example | Written as |
| --- | --- | --- |
| One field | rule `941100`, field `ARGS:content` | `ctl:ruleRemoveTargetById=941100;ARGS:content` |
| A rule family on some fields | `attack-sqli` for `ARGS:password ARGS:new_password` | `ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password,…` |
| A path | rules `941000-941999` under `/admin/editor/` | `SecRule REQUEST_FILENAME "@beginsWith /admin/editor/" … ctl:ruleRemoveById=…` |
| Some actions of one script | `attack-xss,attack-sqli` on `ARGS:json.html` under `/api.php?a=send,draft` | the path rule, then `&ARGS_GET:a "@eq 1"`, then `ARGS_GET:a "@rx ^(?:send\|draft)$"` |
| The whole site | rule `920350` | `ctl:ruleRemoveById=920350` |

What to switch off is a rule id, a range of ids, or a **rule family**: a Core Rule Set tag such as `attack-sqli`, `attack-xss`, `attack-rce`, `attack-injection-php`, `attack-lfi`, `attack-rfi`, `attack-protocol` or `attack-fixation`. Up to 8 of them can go in one exclusion, separated by commas (`attack-xss,attack-sqli,attack-rce`, `920420,920470`). ModSecurity ignores a *range* for single fields, so a field-level exclusion takes rule ids or families; families are how a free-form field (a rich-text editor, a password) is let through without listing every rule that might fire on it.

**Apps that route everything through one script** (`api.php?a=send`, `index.php?route=…`) can't be told apart by path. Add the query parameter and its values to the path: `/api.php?a=send,draft` limits the exclusion to those two actions. The parameter must appear exactly once in the request, so a second copy (`?a=send&a=delete`, which PHP reads as `delete`) can't borrow one action's exclusions for another. Values are letters, digits and `/ _ . -`; up to 20 of them. JSON request bodies are fields too: `{"html": "…"}` is `ARGS:json.html`, `{"fields": {"text": "…"}}` is `ARGS:json.fields.text`.

Fields can be `ARGS`, `ARGS_GET`, `ARGS_POST`, `ARGS_NAMES`, `REQUEST_COOKIES`, `REQUEST_HEADERS` or `XML`, with an optional `:name` (`ARGS:user[bio]`, `REQUEST_HEADERS:x-signature`). One exclusion can name up to 8 fields, separated by spaces. There is a limit of 200 exclusions per site.

From the command line on the control server (each command is safe to repeat; an exclusion that already exists isn't added twice):

```
mh waf list example.org
mh waf exclude example.org attack-xss --fields="ARGS:content_html ARGS:body_html" --note="Rich-text editor"
mh waf exclude example.org 920000-949999 --path=/stripe-webhook.php --note="Signed by Stripe"
mh waf exclude example.org attack-xss,attack-sqli --path='/api.php?a=send,draft' --fields="ARGS:json.html" --note="Email editor"
mh waf unexclude example.org 12
mh waf preset example.org      # the exclusions the site's application preset needs now
mh waf mode example.org block
```

**Tuning an application before blocking.** Exclusions don't need to wait for real traffic to show up false positives: send the application's own legitimate requests (its forms, editors, uploads, webhooks, sign-in) through the [live tester](#testing-a-request) with the site in detect mode, read which rules fire on which fields, and exclude those. Then check that attacks on the same pages are still blocked, and switch to block.

WordPress sites have their own set of exclusions, tested against WordPress and WooCommerce: see [WORDPRESS.md](WORDPRESS.md#firewall-waf).

### Testing a request

**Test a request**, on the Firewall tab (administrators), sends a request you write through the site's **real** firewall and shows what it does with it. Nothing is simulated: the request goes through the site's own nginx and ModSecurity on one of its servers, with its own rules file, so the mode, paranoia level, threshold and every exclusion apply exactly as they do to visitors.

Write the method, the path with its query string, a body (form, JSON, XML or plain text, up to 64 KB) and up to 10 extra headers (cookies, API keys). Example buttons fill in an SQL injection, an XSS attempt, ordinary JSON and a path traversal. The result shows:

- the verdict: **Blocked** (block mode, over the threshold), **Would be blocked** (detect mode, over the threshold) or **Allowed**;
- the anomaly score against the site's threshold;
- **every rule that matched**, not only those that tipped it over: its id and message, paranoia level and family, the points it added, the field it matched (`ARGS:message`, `ARGS:json.bio`, `REQUEST_COOKIES:session`) and the matched data.

**Exclude…** next to a rule fills in an exclusion for that rule, limited to the request's path and the field it matched. Check it, add it, and send the same request again (the form keeps it) to see it get through, then try an attack on the same page to see it is still stopped.

How it works: each site's vhost has a second server block, listening only on `127.0.0.1:8781` (`waf.test_port`; `0` switches live tests off) with the site's names and the same per-site rules file. The panel queues a `site.waf_test` job on one of the site's servers, which sends the request there with a one-time token header. A marker rule that exists only in that block (id `10990`) makes ModSecurity write an audit entry for the request even when nothing matches; the job finds the entry by its token and records the verdict. That block answers `204` itself once ModSecurity has run, so the request never reaches the site's PHP, and it has no access log. The WAF collector skips any entry carrying the marker, so tests are never counted as attacks, never appear in the events list and never get anyone banned. Vhosts written before this existed get the block on the first test. Tests are kept for 30 days; each site can run 60 an hour.

### Paranoia levels

| Level | Use |
| --- | --- |
| 1 | The default. Few false positives; the right choice for almost every site. |
| 2 | Stricter. For sites handling sensitive data, after a spell in detect mode. |
| 3–4 | Strict and very strict. Expect to write exclusions. |

## PHP lock (planted web shells)

An attacker who gets a file onto a site (through an upload form, a vulnerable plugin or a stolen password) usually drops a small PHP "web shell" and then requests it. The PHP lock stops that file from ever running:

- **Every site, always:** PHP in an `upload` or `uploads` folder is never run (404).
- **With the lock on**, only the PHP files the site shipped with run. The panel lists them when the lock is turned on, and again after each deploy of a site with a repository (the list is part of the release, so a rollback brings its own list back). nginx answers 404 for any other `.php` file, before PHP-FPM sees the request, so a planted `shell.php` never runs, wherever it is. Front-controller routes (`/about` → `index.php`) are unaffected.

Turn it on per site on its **Firewall** tab (*PHP lock*), or with `mh site php-lock <domain> on`. If you add a PHP file to a site without a deploy (SFTP, the file manager), press **Refresh** (`mh site php-lock <domain> refresh`) to take a new list, otherwise the new file answers 404. `off` removes the lock. Hidden folders and upload folders are never listed, and a site can list up to 20,000 files.

Tested against nginx 1.24 and PHP-FPM 8.3: listed files ran; planted files in the root, subfolders and upload folders returned 404, as did `..`, `%2e%2e`, `//`, `/./` and upper-case variants.

The [outbound allowlist](EGRESS.md) covers the next step of the same attack: sending stolen data out.

## Code lock (read-only site code)

The PHP lock stops a planted file from running; the **code lock** stops it being planted at all. With the lock on, a git-deployed site's releases (`releases/<id>`, which `current` points at) belong to root: the site's user and PHP can read and run them but can't change, add or delete a file in them. Only what the site shares between releases (`shared/`: storage, uploads, its `.env`, as listed on the card) stays writable.

- Turn it on per site on its **Firewall** tab (*Code lock*). It's for git-deployed sites only: WordPress sites keep their code in `public/`, which the panel's WordPress manager updates, and rely on the PHP lock instead.
- Every deploy runs its build commands as the site's user first, then seals the release before it goes live. Deploy as usual; nothing else changes.
- An app that writes into its own code folder at run time (a compiled template cache outside `storage/`, say) fails while the lock is on. Point those paths at `shared/` (add them to the site's shared paths) or leave the lock off.
- Turning it off gives the releases back to the site's user straight away.

The security checkup lists git sites with the lock off as *Consider*.

## Less to harvest

Attack tools start by collecting what a site gives away. Two things are closed by default:
- **Source maps** (`*.map`) get a 404, so the app's original source and its API routes aren't handed over. If a site needs them (an error tracker that fetches them, say), turn them on under **Firewall → Source maps**.
- **PHP errors** are never shown to visitors on production sites (`display_errors` off in the pool, which the app can't override). They still go to the site's error log. Staging sites show them.

The security checkup also warns about live sites with `APP_DEBUG`, `WP_DEBUG` and similar set to true in their environment.

## Banning repeat offenders

Once a minute, the control plane looks for addresses with **20 or more blocked requests in 10 minutes** across all sites in block mode that allow auto-ban. It bans them for **an hour** in the platform's Cloudflare IP list, so they are stopped at the edge on every zone. Bans appear on the admin *Firewall* page with source `waf` and expire on their own. A manual ban is never shortened. Detect-mode sites never cause a ban. Private, allowlisted and Cloudflare addresses, and the server's own, are never banned. A site can opt out on its Firewall tab. Thresholds are in the `waf` block of the configuration file:

```php
'waf' => [
    'enabled' => true,              // false: no WAF on this server
    'retention_days' => 30,         // detail events (counts follow metrics retention)
    'autoban' => true,
    'autoban_threshold' => 20,
    'autoban_window_minutes' => 10,
    'autoban_ttl_minutes' => 60,
],
```

## Privacy

The audit log records only requests that matched rules: metadata, request headers and the matched rules, never request or response bodies. It is written to `/var/log/managehost-waf/audit.log` (readable by root and `adm` only) and rotated daily, with two days kept. The agent keeps only requests that were blocked or would have been, and stores the method, URI, user agent and matched rules. **Headers, cookies and bodies are never stored in the database.** Events are kept for 30 days; per-minute counts live in the site's metrics. At most 500 events per site are stored per minute per server, so a flood can't fill the database, but the counts stay exact.

## Cost

About **1.5 ms of CPU per inspected request** at paranoia level 1, measured on a 4-core server (more at higher levels). This is usually small next to the PHP behind it. It is the main reason static files are excluded. Memory is about 10 MB per nginx worker for 300 sites.

## Installation and updates

The installer and `update.sh` install `libnginx-mod-http-modsecurity` and `modsecurity-crs` on every server, control and nodes. They wire the WAF in only when the module loads in that server's nginx:

- If apt would have to replace or downgrade the installed nginx to satisfy the module's build dependency, the packages are skipped.
- If the module doesn't load in that nginx (built for a different version), it is disabled again. If the rule set fails to load, it is left out.

Either way the server keeps serving sites, uninspected. Its heartbeat reports the WAF as unavailable, and each affected site's Firewall tab says so. The update re-renders every site's config (`mh sites refresh-vhosts`), so existing sites start in detect mode.

**Check after installing:** the installer prints `web application firewall ready (ModSecurity + OWASP CRS <version>)`. The nginx module is built for a specific nginx. Ubuntu's package matches Ubuntu's nginx, which the installer uses by default; with `--nginx-ppa` (the ondrej/nginx PPA), the PPA has to carry a matching module. If it doesn't, the WAF stays off on that server until one is available, and nothing else breaks.

Set `MH_WAF=no` in the environment when running the installer to leave it out deliberately.

## Files

| Path | What |
| --- | --- |
| `/etc/managehost-waf/main.conf` | Platform rule set: engine settings, body limits, audit log, CRS (installer) |
| `/etc/managehost-waf/crs-setup.conf` | CRS setup (anomaly scoring) |
| `/etc/managehost-waf/sites/<domain>.conf` | Per-site mode, paranoia, threshold, exclusions (agent) |
| `/etc/nginx/managehost/waf-http.conf` | Loads the rule set at the http level; a comment when unavailable |
| `/var/log/managehost-waf/audit.log` | JSON audit log read by the agent |
