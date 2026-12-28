# Cloudflare setup

ManageHost runs every customer domain through **your platform's own Cloudflare account**. When a customer creates a site, the panel either finds the zone in your account or creates it there. It then points proxied DNS records at the server and issues an Origin CA certificate for the origin.

## 1. Find your account ID

In the Cloudflare dashboard, open any zone (or *Account Home*). The **Account ID** is in the right-hand sidebar.

## 2. Create the API token

Go to *My Profile → API Tokens → Create Token → Custom token*. An account-owned token (*Manage Account → Account API Tokens*) works too, and outlives individual staff accounts.

| Scope | Permission | Access | Why |
| --- | --- | --- | --- |
| Account | Account Settings | Read | Verify the token against the account |
| Zone | Zone | Edit | Create zones for new customer domains |
| Zone | Zone Settings | Edit | Set SSL *Full (strict)*, Always Use HTTPS, minimum TLS 1.2 |
| Zone | DNS | Edit | Manage site and customer DNS records |
| Zone | SSL and Certificates | Edit | Issue and revoke Origin CA certificates; Authenticated Origin Pulls; custom hostnames (Cloudflare for SaaS) for extra domains and GhostParse Desk cloud sites ([DOMAINS.md](DOMAINS.md)) |
| Zone | Cache Purge | Purge | The panel's *Purge cache* button |
| Zone | Zone WAF | Edit | Custom security rules and the login rate-limiting rule |
| Zone | Config Rules | Edit | Optional: extra domains on Cloudflare and GhostParse Desk cloud sites, so other domains reach the origin ([DESK-CLOUD.md](DESK-CLOUD.md)) |
| Zone | Bot Management | Edit | Bot Fight Mode (optional; skipped with a warning if missing) |
| Zone | Analytics | Read | Edge security analytics (optional; the panel says so on the zone and security pages if missing) |
| Account | Account Filter Lists | Edit | The platform-wide IP blocklist that fail2ban and admins add to |
| Account | Load Balancing: Monitors and Pools | Edit | Optional: high availability with Cloudflare Load Balancing |
| Zone | Load Balancers | Edit | Optional: as above (falls back to DNS records per server without it) |

**Resources:** *Account → your account* and *Zone → All zones from an account → your account*. The second is needed because zones created later must also be covered.

Optional hardening: under *Client IP Address Filtering*, restrict the token to the server's IP address.

> **Legacy Origin CA key.** Older setups used a separate "Origin CA Key" (`X-Auth-User-Service-Key`) for the `/certificates` endpoint. ManageHost uses the API token by default. Set `cloudflare.origin_ca_key` (or `--cf-origin-ca-key`) only if your token can't be given *SSL and Certificates: Edit*.

## 3. Add the panel's zone

The panel's own hostname (for example `panel.example.com`) must sit in a zone that already exists in the account, so add `example.com` in Cloudflare before installing. `mh panel-ssl` (run by the installer) then does the following:

- creates a proxied `A` record (and `AAAA` if configured) for the panel hostname
- sets the zone to *Full (strict)*
- enables Authenticated Origin Pulls
- issues the panel's Origin CA certificate

## What happens to each customer zone

When a site's zone is first linked, the worker:

1. **Finds or creates the zone** in the platform account. A newly created zone starts as `pending`, and the panel shows the customer the two Cloudflare nameservers to set at their registrar. *Check status* on the DNS page refreshes this.
2. **Hardens the zone.** It sets SSL mode to *Full (strict)*, turns on Always Use HTTPS and Automatic HTTPS Rewrites, sets the minimum TLS version to 1.2, and turns on TLS 1.3.
3. **Enables Authenticated Origin Pulls** with Cloudflare's own certificate (the *global* setting, `tls_client_auth`), and makes sure the *zone-level* setting is off, since zone-level presents an uploaded certificate and would override it. Nginx then rejects any TLS connection that doesn't present it.
4. **Creates proxied DNS records:** `A` (and `AAAA`) for the site, plus a `CNAME` for `www` when selected. Their IDs are stored so that deleting the site removes exactly those records.
5. **Issues an Origin CA certificate.** An ECDSA P-256 key is generated on the server and only the CSR is sent to Cloudflare. The certificate covers the site's hostnames and is valid for 15 years. It's stored in `/etc/managehost/ssl/` (key mode 0600).

### TLS 1.3 and post-quantum encryption

**TLS 1.3 is on for every zone that serves a site**, including zones whose other settings an admin chose to leave as they were. Only TLS 1.3 is switched on for those: their minimum TLS version isn't changed, and the zone's DNS page warns if it still accepts TLS 1.0 or 1.1. The DNS page shows it under **Encryption**.

- **Visitors ↔ Cloudflare:** over TLS 1.3, Cloudflare agrees keys using the hybrid post-quantum **X25519MLKEM768** with any browser that offers it (current Chrome, Edge, Firefox and Safari). This needs nothing from the origin, so it applies straight away on every server.
- **Cloudflare ↔ origin:** the origin speaks TLS 1.3. Post-quantum key agreement here needs **OpenSSL 3.5 or later** in nginx. Ubuntu 24.04's nginx uses OpenSSL 3.0.13, which doesn't have ML-KEM, so this leg uses X25519 until the server moves to an OpenSSL 3.5+ build. Ubuntu 26.04 LTS ships OpenSSL 3.5, so a server installed on 26.04 negotiates X25519MLKEM768 with Cloudflare, and `mh tls sync --all` then sets origin post-quantum to `preferred`. The installer offers X25519MLKEM768 first as soon as nginx's OpenSSL accepts it, and otherwise writes the classical groups (`/etc/nginx/managehost/tls.conf`).
- `cloudflare.origin_post_quantum` (default `auto`) sets Cloudflare's *origin post-quantum* setting: `preferred` when this server's OpenSSL is 3.5+, otherwise `supported` (Cloudflare still uses it with any origin that can).
- 0-RTT is not turned on: early data can be replayed.

```bash
mh tls status          # TLS 1.3 and minimum version for every zone, and this server's OpenSSL
mh tls sync --all      # turn TLS 1.3 on everywhere (every update runs this)
```

### Ownership rules

- A zone the panel already tracks can only be used by its owner (or an admin).
- A zone that exists in the Cloudflare account but isn't tracked (for example, added by hand) can only be claimed by an **admin**. This stops a customer from taking over DNS for a domain that belongs to the platform.
- Subdomain sites (`blog.example.com`) attach to the parent zone when the same customer owns it.

## Edge security rules

Every zone gets these rules through the Rulesets API when it's first linked, and again whenever its settings are saved on the zone's DNS page. Malicious traffic is stopped at Cloudflare's network and never reaches the server.

| Rule (ref) | Phase | What it does | Default |
| --- | --- | --- | --- |
| `managehost_blocklist` | custom rules | `ip.src in $managehost_blocklist`, or a network blocked platform-wide (`ip.src.asnum in {…}`), then **block** | always on; DigitalOcean (AS14061) blocked platform-wide |
| `managehost_probes` | custom rules | Blocks requests for `.env`, `.git/`, `phpinfo.php`, phpunit `eval-stdin.php`, SQL dumps and similar paths (*Block exploit probes*), WordPress and Joomla paths (*Not WordPress or Joomla*, below), and URLs carrying common attack payloads (*Block attack payloads in URLs*, below) | on |
| `managehost_bots` | custom rules | Blocks by user agent: AI crawlers, self-identified scanners (*Block scanners*, below) and unverified "Googlebot"s | on |
| `managehost_geo_block` | custom rules | `ip.src.country in {…}` or `ip.src.asnum in {…}`: blocked countries and networks; with *Only allow countries*, `not ip.src.country in {…}` (unknown `XX` and verified bots let through) | off |
| `managehost_challenge` | custom rules | Managed challenge for challenged countries and networks, Tor, VPN and hosting networks and, optionally, an empty `User-Agent` (verified bots exempt) | Tencent Cloud (AS132203), Tor and VPN networks on the website profile |
| `managehost_login_ratelimit` | rate limiting | `wp-login.php`, `xmlrpc.php`, `/login` and similar: N requests per 10 s per IP, then block | on, 10 |
| zone settings | — | Security level, Browser Integrity Check, Bot Fight Mode | medium, on, on |

**Attack payloads in URLs.** With *Block attack payloads in URLs* on (the default, on both profiles), the probes rule also blocks any request whose URL (path and query string), URL-decoded and lower-cased, contains one of:

`union select` · `union all select` · `information_schema` · `sleep(` · `benchmark(` · `load_file(` · `into outfile` · `' or '1'='1` · `<script` · `javascript:` · `onerror=` · `/etc/passwd` · `${jndi:` · `base64_decode(` · `eval(`

Each is written as `(lower(url_decode(http.request.uri)) contains "…")`. These are blocked at Cloudflare's edge before reaching any server. Request bodies, other encodings and subtler attacks are left to each site's origin WAF ([WAF.md](WAF.md)). If an application legitimately puts one of these strings in a URL (a search page for SQL tutorials, say), switch the option off for that zone on its DNS page. Updates re-apply the rules to every zone; `mh security sync --all` does it on demand.

**At most five custom rules**, whatever is switched on (the Free plan's limit): blocklist, probes, bots, blocked countries and networks, and one challenge rule. A test keeps each expression under Cloudflare's 4,096-character limit.

**Not WordPress or Joomla** (on for new zones): `/wp-admin`, `/wp-includes/`, `/wp-content/`, `/wp-login.php`, `/xmlrpc.php`, `wlwmanifest.xml`, `/wp-json/`, `/wp-cron.php` and Joomla's `option=com_` query are blocked at the edge. Most of our sites are neither, so these requests are scanners looking for an old plugin. **Zones saved before this option keep it off** (they might run WordPress); tick it on the zone's DNS page.

**Block scanners** (on): internet scanners and attack tools that name themselves in their user agent: Palo Alto Networks Cortex Xpanse, Censys, zgrab, masscan, Nmap, Nuclei, LeakIX, Driftnet, sqlmap, Nikto, WPScan, ffuf, gobuster, DirBuster, Nx-zDHub and similar, and AI attack agents when they announce themselves (`norma/`, ScopeWeaver, `spa-api-recon`, ReconProbe, HexStrike, CyberStrikeAI). Untick for a zone whose own security team scans it with one of these. (Palo Alto also offers an opt-out from its scans; the link is in its user agent.)

**Networks (ASNs).** *Block networks* and *Challenge networks* take AS numbers (`AS132203` or `132203`, up to 100). The website profile challenges **Tencent Cloud (AS132203)** by default: a steady source of bots posing as old iPhones, from addresses that change every visit. A managed challenge lets people through; verified bots are exempt. The API profile never challenges, so it can only block networks.

**Networks blocked platform-wide.** `cloudflare.block_networks` lists AS numbers blocked on **every** zone, on both profiles, whatever the zone's own settings: by default **DigitalOcean (AS14061)**, after an attack from one of its servers put a zone into "I'm Under Attack" mode, and **BestDC (AS216014)**, a network registered to a dormant company, after an attack tool on it swept a zone for backup files. They're checked in the always-on blocklist rule, so they don't use one of the five custom rules. Addresses on `firewall.allowlist` still get through (an office, a monitor, a partner's server on DigitalOcean). The zone's DNS page lists them under *Block networks*. To add a network, put it in `/etc/managehost/config.php` (for example `'cloudflare' => ['block_networks' => [14061, 20473]]`) and run `mh security sync --all`; updates re-apply it to every managed zone. A site on the platform that needs webhooks or API calls from DigitalOcean servers needs those servers' addresses on the allowlist.

**Tor, VPNs and hosting networks.** Two settings, each *Challenge* (the website profile's default), *Block* or *Allow*:

- **Tor** matches Cloudflare's country code for Tor exit nodes, `T1`.
- **The WILDYE firewall** applies the same settings as its own rules for sites behind it, and the settings can be saved for zones whose DNS is at Katapult (EDGE.md, *The zone's security settings on the edge*).
- **Fake browsers** (on by default for websites): a request over HTTPS whose user agent says Chrome (Edge, Opera and Brave say so too) but that carries no `Sec-Fetch-Mode` header, which every one of those browsers sends. Scripts and attack tools that borrow Chrome's name don't. It is a managed challenge, so a real browser passes without noticing; verified bots are exempt, and on plans where Cloudflare can't verify bots the rule is left out (Googlebot's user agent says Chrome too). Untick it if a service you rely on fetches pages pretending to be Chrome.
- **VPNs and hosting networks** matches a list kept in the code (`SecurityManager::VPN_ASNS`). It covers the networks most commercial VPNs and rented servers use: M247, Datacamp/CDN77, NordVPN's and Mullvad's own networks, Proton, GSL, Clouvider, OVHcloud, Hetzner, DigitalOcean, Linode, Vultr, Leaseweb, Contabo, Scaleway, WorldStream and IP Volume. Updates extend the list.

A challenge is a short check that a person passes and a script doesn't; verified search-engine bots are let through. The big clouds (AWS, Google Cloud, Azure) are left out on purpose, because payment providers, uptime monitors and webhooks send from them.

This can't catch everything. A VPN that routes through home broadband addresses looks like any other visitor. Blocking also stops real people on those networks, including office VPNs and some corporate proxies.

If a site on the website profile receives webhooks or API calls from a server on one of these networks, set this to *Allow* for its zone, or use the API profile. On the API profile, *Challenge* counts as *Allow*, because API clients can't solve challenges; *Block* still applies.

Zones saved before this setting existed get the challenge at the next update, which re-applies every managed zone's rules (`mh security sync --all`).

- **Customer rules are preserved.** Only rules whose `ref` starts with `managehost_` are replaced. Ours go first, so the blocklist is checked before anything else.
- **Plan limits.** Free zones allow 5 custom rules and 1 rate-limiting rule with a 10-second period. Each part is applied independently, so if Cloudflare rejects one part (for example, the zone already uses its rate-limit rule), the rest still applies. The warning is shown on the zone page and the Firewall page. Pro and higher can use longer windows via `cloudflare.ratelimit_period` / `ratelimit_timeout`.
- **The blocklist** is one account-level IP list (`managehost_blocklist`) shared by every zone. A ban therefore protects every site at once. Add entries on the *Firewall* page, with `mh firewall ban <ip>`, or automatically from fail2ban.
- **Under attack?** Set the zone's security level to *I'm Under Attack!* on its DNS page, or let ManageHost do it (below).

### Automatic "I'm Under Attack" mode

Once a minute the control server looks at every zone's sites over the last five complete minutes, and switches the zone's security level to *I'm Under Attack!* when any of these hold:

| Signal | Test (defaults) |
| --- | --- |
| Traffic surge | Origin requests at least 600 a minute **and** 10 times the zone's normal rate (its average over the previous day, leaving out the last half hour) |
| Strain | At least 300 a minute and 3 times normal, **while** 20% or more of answers are 5xx or the slowest 5% take 5 seconds or more |
| Distributed attack | 30 or more different addresses tripped the WAF or the probe monitor in 10 minutes |
| Attack at the edge | Cloudflare blocked or challenged at least 500 of the zone's requests in a 15-minute bucket **and** 10 times its normal bucket ([edge security analytics](#edge-security-analytics); challenges from the security level itself don't count, so the mode doesn't keep itself on; nor does a single address making 80% or more of the bucket: that is one attacker the edge is already stopping, and it is banned instead) |

Every visitor then passes Cloudflare's browser check before reaching the site, which stops most automated traffic. **Administrators are emailed** (the platform alerts, [ALERTS.md](ALERTS.md)) when it switches on, with the reason, and again when it switches off.

- **Switching back.** The zone returns to its saved level once it has been held at least 30 minutes **and** the sites have been calm for 20. The hold doubles for every switch-on in the last six hours (30, 60, 120 … up to 360 minutes), so an attack that resumes as soon as the challenge lifts doesn't flap the zone.
- **Saving the zone's settings** during an attack keeps it under attack; the saved level comes back when it ends.
- **Ending it by hand:** *End now* on the zone's DNS page, or `mh attack end <zone or site>`. It isn't switched on again automatically for an hour.
- **Never switched:** API-profile zones (a challenge would break their clients), zones with *Switch to "I'm Under Attack" automatically* unticked, and zones already set to it by hand. An attack on them is still emailed, at most hourly.
- **Webhooks.** Payment and email providers posting to a site are challenged too while it lasts. Stripe, GoCardless and GhostParse retry failed deliveries, so they arrive once the mode ends.
- `mh attack status` lists zones in the mode and recent switches; `mh attack check` shows each zone's numbers now and the verdict. Thresholds are in the `attack_mode` block of the configuration; `'enabled' => false` turns it off everywhere.
- The origin signals see traffic that reached the servers; the edge signal sees what Cloudflare stopped, read every 15 minutes, so it reacts a little later.

### Live threat map

*Security → Live threat map* (`/security/map`, admins): every attack on the platform drawn from its country to our servers, with a running feed, totals for the hour and day, and the busiest countries. Choose a country for its busiest addresses, each with a link to block it.

- **Sources:** Cloudflare's edge (`edge_counts`), WAF blocks (`waf_events`), scanners the probe monitor throttled or banned (`probe_alerts`), and new bans (`blocked_ips`; fail2ban shows as "SSH or sign-in").
- **How live:** the page asks every 10 seconds. Our servers' blocks appear within seconds; each 15-minute Cloudflare batch is replayed over the 15 minutes after it arrives.
- **Countries:** Cloudflare gives them for the edge. For our own servers' events, `GeoIp` looks the address up in DB-IP's free country database ("IP Geolocation by DB-IP", CC BY 4.0). A copy ships in `panel/resources/geoip`; the control server fetches each new month's file into `paths.geoip`. `mh security geoip [status|update|lookup <ip>]`.
- **The website:** `/public/attack-map` (open, like `/public/attack-stats`) gives countries and rounded counts only, for the hour ending 15 minutes ago, worked out at most every 5 minutes. `website/attack-map.php` fetches it server-side for the map on `security.html#attack-map`. No address, site, customer, network or rule is in it.
- The map is Natural Earth (public domain), drawn by `panel/resources/map-source/build-map.py`. `panel/public/assets/threat-map.js` must match `website/assets/threat-map.js` (a test checks); run `website/tools/stamp-assets.sh` after changing it.

### Edge security analytics

Every 15 minutes the control server reads what Cloudflare's edge blocked or challenged on each zone (the platform's custom rules, rate limiting, Bot Fight Mode, the security level and Cloudflare's own protections) from the GraphQL Analytics API, a few minutes after each 15-minute bucket closes. It needs **Zone · Analytics : Read** on the API token; without it the zone and security pages say so, nothing else is affected, and the zone is tried again every six hours.

- **Each zone:** *Stopped at the edge* on the zone's DNS page, and the full view at `/dns/<id>/edge`: blocked and challenged requests over time, by rule, the top addresses, countries and networks, sampled paths and user agents, and the latest events. *Challenges passed* shows only when Cloudflare reports challenge outcomes for the zone.
- **The platform:** *Security → Edge security* (`/security/edge`): every zone together, each zone's totals, new bans by source, and the addresses stopped at the edge that also reached a server and tripped the WAF or probe monitor.
- **Blocklist:** an address the edge **blocked** on 3 or more zones within an hour (at least 10 requests) is banned on every zone (source *edge*), with the doubling bans the other automatic bans have. Challenges don't count (someone on a VPN is challenged everywhere), and neither do blocks by the blocklist itself or by country and network blocking. One zone is enough for an address the exploit-probe rule blocked 50 times or more in that hour (`ban_probe_events`; 0 turns it off): backup files, `.env`, attack payloads. No visitor does that.
- **Alerts:** a zone whose latest bucket is a spike (as for *Attack at the edge* above) raises a warning, which clears by itself once the bucket passes.
- **What's kept:** per-address counts for each rule and action (the busiest 1,000 a bucket) and a sample of up to 200 events a bucket, both for 90 days. Free-plan zones get the raw event list only, so the panel does the counting; at busy times Cloudflare samples the events, so the figures are estimates.
- Settings are in the `edge` block of the configuration (`'enabled' => false` turns it off).

### Watching the account

Whoever controls the Cloudflare account is past the firewall, DNS and certificates, whatever the servers do. So the control server watches it too:

- **Hourly, every zone with a site** is compared with what the panel set. It checks for:
  - SSL weakened. *Off* or *Flexible* is critical; *Full* instead of *Full (strict)* is a warning.
  - *Always Use HTTPS* switched off.
  - TLS 1.0 or 1.1 allowed again.
  - TLS 1.3 switched off.
  - Authenticated Origin Pulls switched off. This is critical, because the servers then refuse Cloudflare and the sites stop loading.

  Zones whose settings you chose to keep as they were (not managed) are only checked for TLS 1.3 and origin pulls. **Apply recommended settings** on the zone's page puts the settings back.
- **Hourly, DNS records that bypass the proxy:** an A or AAAA record pointing at one of our servers with the proxy (orange cloud) off. That publishes the server's address and skips the edge firewall, so it is critical. Records pointing elsewhere, such as mail, are fine.
- **Every five minutes, the account's audit log.** Changes and sign-ins that didn't come from the control server become **security events**, grouped by person and address. That means someone in the dashboard, or an API token used from somewhere else.
  - **Critical:** new members, roles, API tokens, two-factor, SSL and certificates, firewall rules, Workers, Access, tunnels, load balancers, redirects, and deleted zones.
  - **Warning:** other changes, and sign-ins.
  - **Once a day, as a warning:** someone who only blocked or unblocked addresses (IP Access Rules, IP list items), as fail2ban or a blocklist on another server does with the account's token (GhostParse's fail2ban does). One warning per person and address a day, however many blocks; anything else from that address is reported as usual.

  The panel's own calls are recognised by the address Cloudflare sees them come from (it checks both its IPv4 and IPv6 address), and our servers' by theirs. An IPv6 address counts by its /64, as a server's outgoing address within it can change. Add your team's office or VPN addresses, and other servers of yours that use the token (GhostParse's), or their ranges, to `cloudflare.watch_ignore_ips` if their work shouldn't be reported. The first run starts from that moment, so older history isn't reported.

The audit log needs **Account · Account Settings : Read**, which the token already has for verifying itself. If Cloudflare refuses, the security checkup says so, and drift is still checked. Set `cloudflare.watch` to `false` to turn all of this off.

### AI crawlers and automated scanners

On by default on every zone, and switchable per zone on its Security card:

| Setting | What it does |
| --- | --- |
| **Block AI crawlers** | Cloudflare's AI-bot blocking (\`ai_bots_protection\`, plus training, AI search and AI assistants set to block), and the shared block rule also matches the user agents of known AI crawlers (GPTBot, OAI-SearchBot, ChatGPT-User, ClaudeBot, Claude-User, PerplexityBot, Perplexity-User, CCBot, Bytespider, Amazonbot, meta-externalagent and others). Sites won't appear in AI answers. |
| **AI Labyrinth** | AI crawlers that ignore the rules are given a maze of decoy pages (website profile only). |
| **robots.txt: no AI use** | Cloudflare's managed robots.txt, prepended to the site's own: AI crawlers disallowed, Content Signals \`ai-train=no\`. Honest crawlers obey it; the blocks above deal with the rest. |
| **Block fake search-engine bots** | Requests claiming to be Googlebot, Bingbot, Applebot, DuckDuckBot, YandexBot, Baiduspider or Slurp that Cloudflare can't verify (\`not cf.client.bot\`). If a zone's plan refuses verified-bot detection, this part is left out, everything else is applied, and the Security card says so. |

All blocks share the one "probes" custom rule, so a Free-plan zone stays within its five custom rules. A test keeps that expression under Cloudflare's 4,096-character limit.

**Automated scanning** (including AI-driven scanners, which don't identify themselves): besides the edge rules and the origin WAF, the \`managehost-scan\` fail2ban jail bans an IP at Cloudflare's edge, on every zone, for an hour after 40 "not found" answers in two minutes. Favicons, touch icons, source maps and robots.txt don't count.

The token needs **Bot Management: Edit** (zone) for the AI settings and Bot Fight Mode. Without it those parts are reported on the Security card and the rest still applies.

### Website and API profiles

Each zone uses one of two profiles, chosen on its DNS page. For a new zone, the profile comes from the site's *Application* type when it's created.

| | Website | API / app backend |
| --- | --- | --- |
| Blocklist, exploit-probe and attack-payload blocking, country blocking | ✓ | ✓ |
| Challenges (country challenge, empty user agent, fake browsers) | optional | never |
| Bot Fight Mode, Browser Integrity Check | on | off |
| Security level | your choice | *essentially off* |
| Rate limiting | login pages | the API path (default `/`), per client IP |

API clients (servers, mobile apps, webhook senders) can't solve a challenge page, and every security level except *essentially off* challenges IPs with a poor reputation. The API profile therefore never challenges; it relies on blocking and rate limiting. Bot Fight Mode and Browser Integrity Check are zone-wide, so a zone that serves both a website and an API on the same hostname should use the API profile, or put the API on its own zone or hostname.

**Apps that receive webhooks.** Some app presets receive signed requests from other servers on a website-profile zone. For those the panel adds a skip rule straight after the blocklist (the requests skip ManageHost's other custom rules, the security level and the Browser Integrity Check; banned addresses are still blocked) and keeps Bot Fight Mode and AI Labyrinth off, because neither can be switched off for one path. Today that's GhostParse Desk: `POST /webhook.php` (email) and `POST /call.php?a=phone` (phone calls), see [DESK.md](DESK.md#cloudflare-and-webhooks). On a Free-plan zone that already uses all five custom rules, the later rules leave the requests out instead of a skip rule. Zones are checked hourly.

## Why Origin CA and not Let's Encrypt?

With every hostname proxied, Cloudflare terminates TLS for visitors using its edge certificates. The origin only needs a certificate Cloudflare trusts, and Origin CA certificates are:

- free and long-lived (15 years), so there are no renewal jobs to fail
- issued instantly through the API, with no HTTP-01 or DNS-01 challenge
- trusted **only** by Cloudflare, which together with Authenticated Origin Pulls and the firewall means the origin is unusable if Cloudflare is bypassed

The trade-off: a site must stay proxied (orange cloud). If you switch a site's record to *DNS only*, browsers will reject the origin certificate.
