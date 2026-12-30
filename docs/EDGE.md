# What stands in front of a site: Cloudflare or the WILDYE firewall

Each site chooses one of two, on its **Edge** page (*Protect → Edge*, administrators only):

| Choice | Visitors connect to | Firewall in front | Servers' addresses |
| --- | --- | --- | --- |
| **Cloudflare** (default) | Cloudflare | Cloudflare's rules, Under Attack mode, Bot Fight Mode ([CLOUDFLARE.md](CLOUDFLARE.md)) | Hidden |
| **WILDYE firewall** | Our own edge servers (the `wildye-firewall` repository) | Our rule set, the site's own rules, rate limits, bans shared across the platform, our Under Attack check | Hidden |

Every site sits behind one of them, so its servers' addresses are never published. The **direct** choice (no proxy) is retired: it can't be chosen, a site still set to it is shown as *Direct (retired)* on its Edge page so it can be moved off, and the Cloudflare watch reports its records as exposed.

On either choice the site's servers keep ModSecurity, the PHP and code locks, the outbound allowlist and the rest. Switching changes only the records in the site's zone. The zone's DNS is answered by Cloudflare or, once every site in it is on the WILDYE firewall, by Katapult ([DNS-KATAPULT.md](DNS-KATAPULT.md)), which takes Cloudflare out of the path altogether. Records that don't go through Cloudflare's proxy last `edge_firewall.ttl` seconds (120 by default), so a site can be moved back quickly.

Desk cloud can move too: the edges answer for its domain and every organisation's address (`*.domain`), under one wildcard Let's Encrypt certificate (DNS-01), and the wildcard and `customers.` records follow the site to the edges. The edges can't get a wildcard themselves (Let's Encrypt only checks those by DNS), so the panel keeps the one it issues (`/var/lib/managehost/edge-certs/`, root:managehost 0640) and sends it in each edge's config, to edges whose build reports the `cert_pem` feature (older builds refuse unknown fields; they keep fetching a certificate per name). Edges built before wildye-firewall 84772ca need replacing to get it: remove one in Edge servers, press *Build edge firewalls*, wait until the new one is in service, then do the other, so one is always serving. Organisations' own domains still need Cloudflare for SaaS, so a Desk cloud site with any stays on Cloudflare (remove them on its Domains tab to move it), and none can be added while it is on the WILDYE firewall or being moved there. desk-cloud has them off by default (`custom_domains`).

## Edge servers

*Platform → Edge servers* lists them. To add one:

1. Build a small Ubuntu server (Katapult, 2 cores and 2 GB to start). Run at least two, in different zones: browsers try the next address when one doesn't answer.
2. *Add an edge server* with its name and public addresses. The page shows its key **once**, with the commands to run on it (build and install `wildye-firewall`, save the key, point it at the panel).
3. It connects within 30 seconds and shows as *Connected, not in service*. **Put in service** when it is: sites on the WILDYE firewall then point at it too, and every site server is told to trust it.

*Take out of service* removes it from DNS (resolvers let go within `ttl` seconds); the last one in service can't be taken out while sites use the WILDYE firewall. *New key* stops the old key at once. *Retire* removes it for good.

Each edge:

- fetches `https://{panel}/edge/v1/config` every `interval_seconds`. The request and the answer are signed (HMAC-SHA256 with its own key, over the method, path, time and body; 5 minutes of clock difference at most). It keeps the last good config on disk and carries on with it if the panel can't be reached;
- posts `…/edge/v1/report` with what it stopped, what it banned, Under Attack switching on and off, and each site's origins as it sees them;
- gets its own certificates from Let's Encrypt on a site's first visit, and shares the answers with the other edges, so any of them can answer a check.

What the edges stop goes into **Edge security**, the **threat map** and the **HUD** alongside Cloudflare's (as source `wildye`). Addresses an edge bans are banned platform-wide, at Cloudflare too. Bans made anywhere else are sent to every edge.

## Creating edge servers on Katapult

**Platform → Edge servers → Build edge firewalls** builds every edge still missing to reach `edge_firewall.katapult.count` (2 by default), all at once, and puts each in service once it's ready. One more can be built by hand under *Build one more by hand*. Each build goes like this, as the panel does for pool servers:

1. Katapult builds a server in the chosen data centre (or the one with fewest edges), from `edge_firewall.katapult` (`package`, or the smallest package with at least `memory_gb` of memory and `cpu_cores` cores, shared CPU first) on the newest Ubuntu LTS, and adds it to `security_groups`. Its IPv4 and IPv6 go on the address lists in `address_lists` (default `adlst_BoYUifyZeUNG8Dhl`, the list the servers' security group lets in on 80 and 443), named `ManageHost edge <name>`, before it installs anything. If Katapult refuses, the build fails with Katapult's reason, rather than leaving an edge the servers would drop.
2. Its cloud-init script fetches the install package from `https://{panel}/enrol/edge/{id}/{token}/package`: wildye-firewall's program and `deploy/` files, taken from the build in `build_dir`. It installs them (`deploy/install.sh`: service, kernel limits, nftables), then fetches its key and starting config from `…/credentials`. The token is used once, only works from the new server's own address, and expires after `katapult.enrol_timeout_minutes`.
3. It starts fetching its config. Once it has, it shows as ready. It goes in service by itself if it came from *Build edge firewalls* or you ticked *Put it in service once it is ready*; otherwise press *Put in service*.

Progress shows in the table; everything the server does is logged to `/var/log/wildye-bootstrap.log` on it. A build that fails is removed again (`katapult.destroy_failed`) and raises an alert, and the next *Build edge firewalls* replaces it. *Build one more by hand* creates one at a time.

**Remove** takes an edge out of DNS, takes its own entries off the address lists, and deletes its Katapult server. It refuses while the edge is the only one in service and sites use the WILDYE firewall.

Before the first one:

- **The WILDYE Firewall build** comes with ManageHost: `edge-firewall/` holds its source (the wildye-firewall commit is in `edge-firewall/SOURCE`), and the installer and `update.sh` build it into `build_dir` (default `/opt/wildye-firewall`) on the control server, so the release signature covers it and the server needs no access to the wildye-firewall repository. It is only rebuilt when the source changes. It needs Go (at least the version in `edge-firewall/go.mod`); if there's none, the update installs Ubuntu's `golang-go`, and if that's too old it warns and carries on (install Go from go.dev and re-run the update). A failed build never fails the update. If `build_dir` is a git checkout of your own, it is left alone for you to build. To take a new firewall version into ManageHost: `sh tools/sync-edge-firewall.sh`, then commit.
- **A security group for the edges** at Katapult, allowing ports 80 and 443 from anywhere and 22 from your admin addresses only, and its ID in `security_groups`. Don't put the edges in the site servers' group: that group only lets 80 and 443 in from the allowlist, so visitors couldn't reach the edges. Edges don't need the database port either.
- **The data centre** in `data_centers`: Katapult has one, London (`uk-lon-01`). Create two edges there at least, so one can fail or be updated while the other serves. They still share the data centre, so an outage of all of London takes both down; if Katapult adds a data centre, list it too and new edges go to the one with fewest.
- **Cloudflare Access**: WILDYE's panel is behind it, and `/edge/v1/*` and `/enrol/*` are among the paths its machine-paths application lets through (OPERATIONS.md, Cloudflare Access in front of the panel). Keep them there: without them edges can't join or fetch their config.

Edge servers set up by hand are still added with *Add an edge server you set up yourself*.

## Katapult's allowlist

At Katapult, the security group in front of the site servers and the panel lets web traffic (80, 443) in only from the addresses on allowlist `adlst_BoYUifyZeUNG8Dhl`. Edges the panel builds are added to that list and taken off it when removed (above). **An edge you set up yourself** has to be added by hand, IPv4 and IPv6, before it goes in service, and removed when it is retired. Until then Katapult drops its traffic, so a site moved to it fails its checks and goes back to Cloudflare.

The API token needs permission to manage address lists, as it does for the SSH list.

## Switching a site

Choose on the site's Edge page. Visitors keep getting through throughout. The steps, shown on the page as they happen:

1. **Certificate.** Moving off Cloudflare, the site's servers get a Let's Encrypt certificate (Cloudflare's Origin CA is trusted by Cloudflare only). The control server proves the names through the site's Cloudflare zone (DNS-01), so nothing needs to reach the servers. Certificates renew 30 days before they expire; a failed renewal raises an alert.
2. **Let the new way in.** Each server trusts the edges' addresses for the visitor's address (`CF-Connecting-IP`, which the edge always sets itself) and keeps accepting the old way in. Cloudflare's client certificate is no longer required while the site moves.
3. **Edges load the site** (WILDYE only). The switch waits until every edge in service reports the site loaded; after 10 minutes it stops with DNS unchanged.
4. **DNS.** New records are created before the old ones are removed, so the name always resolves.
5. **Close the old way in**, once resolvers have let go of the old records (the TTL plus a minute, at least 6 minutes when leaving Cloudflare). On the WILDYE firewall the servers then answer only requests that carry the edge key (`X-WFW-Key`): anyone going round the edge to the servers' addresses gets a 403. Back on Cloudflare, Cloudflare's client certificate is required again.

A switch can be cancelled until DNS changes; the site stays where it was.

The servers' own firewall (when installed with `--firewall`) lets in Cloudflare's ranges and the edges only (or everyone, while a site on that server is still set to the retired direct choice).

## The WILDYE firewall settings of a site

- **Mode:** *Normal* (blocks), *Monitor* (logs what would be blocked, blocks nothing: start here), *Under Attack* (every visitor passes a browser check first) or *Off*. Under Attack also switches itself on when the site is flooded (`edge_firewall.attack_rps`) and off 15 minutes after. APIs are never asked for a browser check.
- **Rule set strictness** (1–3), and **requests a second per address** (0 for the edge's default of 100, bursts of 400).
- **The site's rules**, checked in order before the rule set; the first that matches decides. Each can match path prefixes, addresses or ranges, methods and a User-Agent pattern (RE2, no look-arounds), and *Block*, ask for a *Browser check*, *Rate limit*, *Allow* (skip the firewall) or *Log*. Everything filled in must match. For example, to keep `/wp-login.php` to the office: an *Allow* rule for the office's range, then a *Block* rule for the path.

Changes reach the edges within `interval_seconds`.

## The zone's security settings on the edge

The security settings on each domain's DNS page (the same ones applied at Cloudflare) also become rules on the WILDYE firewall for every site in that zone behind it, so a site keeps its protection when it moves off Cloudflare's proxy. For zones whose DNS is at Katapult the settings are saved for the edge only. Each site's own rules are checked first (an *Allow* there skips the rest), then any learned rules, then these:

| Setting | On the WILDYE firewall |
|---|---|
| Desk's webhooks (Desk and Desk cloud zones) | *Allow* `POST /webhook.php`, `POST /call.php?a=phone`, `POST /stripe-webhook.php`, before anything else |
| Platform-blocked networks (`cloudflare.block_networks`) | *Block* by network |
| Exploit probes, CMS probes, attack payloads | *Block* by path, query and decoded URL (the same lists as at Cloudflare); every `.sql` and `.bak` |
| AI crawlers | *Block* by user agent. With blocking off and AI Labyrinth on: the **maze**, generated decoy pages that link only to more decoys (marked `noindex`), and any request into it counts towards a ban |
| Scanners (Xpanse, Censys, ARTEX, Norma, ScopeWeaver, HexStrike…) | *Block* by user agent |
| Fake search-engine bots | *Block* Googlebot, Bingbot, Applebot, YandexBot, Baiduspider and Slurp unless the address checks out (reverse and forward DNS, cached six hours) |
| Blocked countries, **only these countries**, blocked networks, Tor and VPN networks set to block | *Block*. Countries come from DB-IP's country database, networks from its ASN database, Tor from the Tor Project's exit list (`T1`, as at Cloudflare) |
| Challenged countries and networks, Tor and VPN networks set to challenge, empty user agents (and Browser Integrity Check), fake browsers (Chrome without `Sec-Fetch-Mode`), Bot Fight Mode (automation libraries and headless browsers) | *Browser check*, website profile only |
| Security level | *Browser check* for addresses banned recently: on *Low*, 3+ times in 30 days; *Medium* 2+; *High* once. *I'm Under Attack!* puts the site in Under Attack mode |
| Login rate limit / API rate limit | *Rate limit* per address on each edge: the login paths, or the API path prefix (requests per 10 seconds, as at Cloudflare) |
| robots.txt: no AI use | The edge puts the AI rules and Content Signals in front of the site's robots.txt (and serves them when it has none) |

Search engines that check out are never blocked or challenged by the country, network, Tor, VPN or bot rules, wherever they crawl from.

**Only allow countries** (new in 0.87) blocks every other country, at Cloudflare too. Addresses whose country isn't known are let through.

The control server keeps the country (monthly), network (monthly) and Tor exit (every six hours) data in `paths.geoip`, and each edge fetches it from `/edge/v1/data/{country,asn,tor}`: signed like the config, and only taken when its SHA-256 matches the one in the config. The Edge servers page shows which data each edge has loaded. Until it has the data, an edge treats every country and network as unknown: country and network rules match nothing, and "only these countries" lets everyone in.

## Learned rules

Every hour the control server reads what the edges and Cloudflare stopped (**Platform → Edge servers → Learned rules**):

- **By themselves, on every site behind the WILDYE firewall:** a user agent that isn't a browser, seen attacking 2+ sites from 5+ addresses (30+ requests in a day), and a path only attack tools ask for (a dump, backup, archive, config or hidden file) asked for on 3+ sites by 5+ addresses. Link previews, uptime monitors, payment providers, app frameworks and verified search engines are never learned. Each new rule *logs* for 24 hours first. If everything it matched came from addresses with a history of attacks (banned, or stopped at the edge in the last week), it starts blocking, and admins get a notice. If it also matched addresses with no such history, it waits on the page for an administrator. A blocking rule lapses after 30 days without a match.
- **Suggested, for an administrator:** a country or network that most of one zone's stopped traffic came from in the last day (country: half of it, 300+ requests, 20+ addresses; network: 30%, 200+ requests, 10+ addresses). *Apply* adds it to the zone's security settings (challenged on websites, blocked on APIs), at Cloudflare and on the edge.

*Remove* stops a learned rule, and it isn't learned again for 30 days; *Dismiss* does the same for a suggestion. Every decision is in the audit log. The thresholds are in `edge_firewall.learn`:

```php
'learn' => ['enabled' => true, 'trial_hours' => 24, 'expire_days' => 30, 'ua_min_ips' => 5, 'ua_min_zones' => 2, 'path_min_ips' => 5, 'path_min_zones' => 3,
            'country_share' => 0.5, 'asn_share' => 0.3],
```

## Moving sites over: the roll-out

**Platform → Edge servers → Roll-out** moves sites from Cloudflare onto the WILDYE firewall one at a time, so a problem only ever touches one site and is undone in minutes:

1. Tick the sites to move. They wait in the order added. Start with your own sites, then quiet customer sites, the busiest last.
2. The worker takes the first one, but only when no other site is switching or being watched, no switch of any kind is under way, at least one edge is in service and the roll-out isn't paused.
3. The site is fetched through Cloudflare first. A site that already fails (no answer or a 5xx) isn't moved: fix it, then add it again.
4. It switches to the WILDYE firewall in **monitor mode**: the edge logs what it would have stopped and lets everything through. The zone's DNS stays at Cloudflare, so going back is only a record change (records last `ttl` seconds).
5. For `rollout_monitor_hours` it is fetched over HTTPS through **every** edge server in service every `rollout_check_minutes`. After `rollout_fail_after` failures in a row (no answer, or a 5xx from one edge) it goes straight back to Cloudflare by itself, and admins get an alert.
6. When the monitor period ends cleanly, the site is *ready to promote*, and the next site in the queue starts. The roll-out page lists what the edge would have stopped for each site, grouped by rule, with examples. Real visitors or services in that list (payment webhooks, uptime monitors, an app's API clients) need an *Allow* rule on the site's Edge page. Then press **Promote**, and the edge starts blocking. With `rollout_auto_promote` on, a site with no failed checks is promoted by itself.

At any point, **Back to Cloudflare** puts a site back. **Pause** stops new sites from starting, but sites already on the edge are still checked and still rolled back if they fail. **Keep in monitor mode** takes a ready site out of the roll-out and leaves it as it is.

While a site is in the roll-out, its zone's DNS can't be moved to Katapult: Cloudflare is the way back. Promote it first.

Monitor-mode hits (and *Log* rules) are kept for 30 days and are also shown on the site's Edge page, under *Would have stopped*.

## Automatic fallback when an edge goes down

Every minute the control worker fetches a few of the sites on the WILDYE firewall through each edge server's own address. Any HTTP answer, even an error page, counts as up: a failing site is the site's problem, not the edge's. After `fallback_fail_after` misses in a row (3 by default) the edge is marked **not answering**:

- **One edge down.** Its addresses leave DNS for every site whose DNS we host (Cloudflare or Katapult), so visitors only go to the edges that answer. Records last `ttl` seconds, so new visitors move within about two minutes. The edge stays in service, and its addresses go back into DNS on the first answer.
- **Every edge down.** Sites whose DNS is at Cloudflare move onto Cloudflare's proxy straight away, with the zone's security settings. Their servers already accept Cloudflare: while a site is on the edge, its servers also let in requests carrying Cloudflare's origin-pull client certificate (when the zone has *authenticated origin pulls* on), so nothing on them has to change first. Sites on Katapult DNS, sites on a customer's own DNS, sites mid-switch or mid-roll-out, and zones without origin pulls stay where they are. While no edge answers, all of them stay in DNS, which is no worse than taking them out.
- **Back.** Once every edge in service has answered for `failback_minutes` (15 by default), the sites the fallback moved go back to the WILDYE firewall through the normal switch, five a minute. The switch waits for the edges to load each site before DNS changes.

Admins get an alert for each edge that isn't answering (*Edge server … isn't answering visitors*) and one listing the sites on Cloudflare. **Platform → Edge servers** shows *Not answering visitors* on the edge, and *on Cloudflare while the edge is down* next to those sites. Switching a site by hand at any point ends its fallback. Set `fallback_enabled` to false to keep the DNS part but never move sites to Cloudflare.

## Sites on the customer's own DNS

A customer can keep a domain's DNS with their own provider and point it at the WILDYE edge. When creating the site, choose **Keep my own DNS** (it needs an edge server in service). Then:

- The site gets a zone with DNS provider *external* and no Cloudflare zone. It starts on the WILDYE firewall and can't move to Cloudflare, because Cloudflare can only proxy DNS it answers. The panel writes no records. Cloudflare's zone settings, security sync, analytics, drift checks and Under Attack switching skip the zone. The zone's security settings still apply on the edge.
- The site's page and its Edge page list the records to set: an A and an AAAA record for each edge in service, for the domain and for `www` if the site serves it. Public DNS is looked up every 10 minutes from the control server, and on **Check now**. A name pointing anywhere but an edge in service raises an admin alert (*…: its DNS doesn't point at the WILDYE edge*). A missing edge address is only advised.
- **Certificates.** The edges get the public certificate themselves from Let's Encrypt, with an HTTP check that reaches them through the customer's records and is shared between edges. The site's servers get a certificate from the platform's own CA (`paths.origin_ca`, default `/etc/managehost/origin-ca`, made on first use; the key is root-only). It lasts a year and is renewed with the Let's Encrypt ones. Only the edges trust it, and only for these sites: the panel sends the CA in each site's `origin_ca_pem`. Edges older than wildye-firewall 6ebafab don't report `origin_ca_pem` and are left without these sites until they're updated.
- **Replacing an edge.** Our DNS changes in the same step, but the customer's can't. If any domain on its owner's DNS still resolves to the old edge, it is put *out of service* instead of retired: out of our DNS, still serving. Its owners are emailed the new records once, and the removal job checks again every hour. When nothing points at it, it is removed as usual. Removing an edge by hand works the same way. Admins see *Edge server … is kept running for customers' own DNS*.
- **No Cloudflare fallback.** Automatic fallback needs DNS we host. On the customer's own DNS, the backup is the other edges: browsers try the next address when one doesn't answer.

Apps that need a wildcard certificate (Desk cloud) can't use this.

## The ManageHost agent on edge servers

Each edge can run the ManageHost agent (`managehost-edge-agent`) beside the edge program. It's added **in place**: nothing is rebuilt and the edge keeps serving. The edge program isn't restarted.

On the control server, as root:

```
sudo mh edge agent edge-1
```

It prints one command to run on that edge:

```
curl -fsS https://panel.example.com/enrol/<id>/<token>/agent | sudo bash
```

That command works once, only from the edge's own address, for 24 hours. It installs PHP's command line and the agent, joins the control database over TLS (opened to that edge's address only), and approves itself. The Edge page shows the same instructions under **ManageHost agent**, and the edge's status once it reports.

**What the agent does:**
- The edge appears under **Servers** as a *WILDYE edge server*: health, CPU, memory and disk, with the usual alerts.
- It checks each minute that `wildye-firewall` and `nftables` are running and the kernel rules are loaded. It alerts if not.
- **Security updates install by themselves.** Edges set up before late December 2026 never had `unattended-upgrades` turned on. The installer turns it on, and the agent turns it back on if it finds it off. It alerts if it can't, or if updates haven't run for 3 days. They never reboot the edge by themselves. When a restart is needed, use Restart under Updates on the edge's page: it goes out of DNS first, one edge at a time.
- OS updates run from the panel like any server's, in each server's own window, never with a reboot.
- Administrators' logins (Account → Server login) reach the edges too.
- Its logs go to the control server: the edge program's journal, `auth.log`, unattended upgrades and auditd.

**What it never does:** change the edge's config, keys or nftables rules, or restart the edge program on its own. Those stay with wildye-firewall and ManageHost's signed config. Sites can't be placed on an edge, and vulnerability scans, CIS scans and server backups leave edges out.

**When an edge is retired,** its agent's server is retired too. The control worker takes away its database access and its MySQL firewall rule within a minute.

To update the agent on an edge to control's version, after updating control: run `sudo mh edge agent <name> --update` on control, then the one-line `curl … | sudo bash` it prints on the edge. It works once, only from that edge's addresses, for 24 hours. Only the agent restarts; the edge keeps serving. Do the edges one at a time.

Edges built from now on by **Creating edge servers on Katapult** still need `mh edge agent` once they're in service. Adding the agent during the build is the next step.

## Settings

```php
'edge_firewall' => [
    'acme_email' => 'ops@example.com',  // Let's Encrypt's contact address
    'interval_seconds' => 30,          // how often edges fetch their config
    'ttl' => 120,                      // seconds for records not proxied by Cloudflare
    'attack_rps' => 400,               // requests a second to one site that switch on Under Attack
    // 'control_url' => 'https://panel.example.com/edge/v1', // when not https://{app.panel_domain}/edge/v1
    'rollout_monitor_hours' => 48,     // roll-out: hours in monitor mode before a site can be promoted
    'rollout_check_minutes' => 5,      // roll-out: minutes between checks through every edge
    'rollout_fail_after' => 3,         // roll-out: failed checks in a row that put a site back on Cloudflare
    'rollout_auto_promote' => false,   // roll-out: promote a site by itself after a clean monitor period
    'fallback_enabled' => true,        // every edge down: sites whose DNS is at Cloudflare go onto its proxy
    'fallback_fail_after' => 3,        // missed checks in a row (one a minute) before an edge leaves DNS
    'failback_minutes' => 15,          // minutes every edge must answer before sites go back
    'katapult' => [                    // edge servers created from the panel
        'data_centers' => ['uk-lon-01'],  // Katapult data centre permalinks; new edges go to the one with fewest
        'memory_gb' => 2,              // the smallest package with at least this much memory…
        'cpu_cores' => 2,              // …and at least this many cores; or 'package' => '<permalink>'
        'security_groups' => ['sg_…'], // ports 80/443 from anywhere, 22 from admins
        'build_dir' => '/opt/wildye-firewall',  // dist/wfw-linux-amd64 and deploy/
    ],
],
```

The Let's Encrypt account key is kept at `paths.acme_key` (`/etc/managehost/acme-account.key`, root only).

## Alerts

- *WILDYE firewall now blocks …* / *suggested edge rule: …*: a learned rule started blocking by itself, or is waiting for an administrator.
- *Edge server … isn't checking in*: an edge in service hasn't fetched its config for 5 minutes.
- *Edge server … isn't answering visitors*: fetching sites through it failed `fallback_fail_after` times in a row; its addresses were taken out of DNS.
- *N site(s) moved to Cloudflare: the WILDYE edge is down*: every edge stopped answering and the fallback moved these sites; they go back on their own.
- *…: certificate expires …*: a Let's Encrypt certificate on a site's servers is within 14 days of expiring (critical within 3).
- *… was put back on Cloudflare* / *… wasn't moved to the WILDYE firewall*: the roll-out rolled a site back after failed checks, or couldn't start it (shown for three days).

## Edge server pages: performance, updates, what was stopped

**What the WILDYE edge stopped.** The Edge servers page shows the same breakdown as Cloudflare's edge security view (Security › Edge security), for the WILDYE edges alone: blocks and challenges over time, by rule, address, country, network, host and path, and the latest events. It covers 24 hours to 90 days, in 15-minute buckets. Security › Edge security still shows both together, by zone.

**Each server's page** (click its name) shows:

- **Health** (from each report, every 30 seconds; builds from wildye-firewall 10ea3b9): CPU, load, memory, disk, network in and out, uptime, OS and kernel.
- **Performance**: requests and requests stopped per second, and how quickly the origins answer through the edge (p50 and p95 to the first byte, plus 5xx and origin errors). Charts cover the last hour, 24 hours or 7 days. Measurements are kept 14 days (`edge_node_metrics`).
- **Updates**: the firewall build compared with the newest one on the control server (`edge_firewall.katapult.build_dir/.source`), packages waiting (security ones counted, checked hourly with an apt simulation), and whether a restart is needed. Security fixes install by themselves each day (unattended-upgrades), without automatic restarts.

**Security group.** Edges go in the edges' own Katapult security group, `sg_ULbidAC51vNqLHge` (80/443 from anywhere), plus any in `edge_firewall.katapult.security_groups`. They never join the site servers' group (`katapult.security_groups`), which only lets the edges and admins in. Every 10 minutes the panel puts each edge in the edges' group and takes it out of the site servers' group if it's there.

**Site certificates.** The panel gets each site's Let's Encrypt certificate itself, by a DNS check, and sends it to every edge (`paths.edge_certs`). A new edge serves it from the start: it doesn't have to ask Let's Encrypt for each name, which waits on DNS pointing at it and counts against Let's Encrypt's limits (5 identical certificates a week). Certificates issued before this are fetched again, 5 sites a minute. Sites on the customer's own DNS are the exception: the edges still get those themselves.

When an edge doesn't answer, its page and the alert say why (refused, timed out, or the TLS handshake failed).

**Restarts are limited.** An edge restarts itself at most once an hour for update requests, and says why it refused one (the panel then marks that update failed). With `updates.auto` on, the panel asks an edge to restart by itself at most once a day, even if the server keeps saying it needs one.

**Update in place** is how an edge takes a new firewall build, or a restart after kernel updates. The server and its addresses stay the same, so customers' own DNS never needs changing. It works on builds from wildye-firewall bf9dc85 that were installed with ManageHost's update key: edges built earlier need one fresh build (below) first, and the page says so.

1. **Queued.** Use *Update in place* or *Update and restart* on the server's page, or *Update all in place* on Edge servers. Edges are updated one at a time, and only while another edge is in service and answering.
2. **Out of DNS.** The edge leaves DNS (sites whose DNS we host), and the panel waits `updates.drain_seconds` (twice the TTL by default) for resolvers to let go. Customers' own DNS still points at it. The restart takes a few seconds, and browsers try the other edge meanwhile.
3. **Updating.** The edge's config carries the request. The edge downloads the build package from `/edge/v1/build` and checks it against the config. A root-only unit on the edge then checks the package's signature against the platform's update key. It refuses builds signed before the one installed, installs the package with its own `deploy/install.sh`, and watches the service for 15 seconds. If the new build stops, the previous one goes back. If a restart was asked for, the server restarts once the install has worked.
4. **Checking.** The edge must report the new build (or a fresh boot), and the minute-by-minute fallback check must reach sites through it.
5. **Back into DNS.**

If the edge refuses the package, puts its old build back, or doesn't finish within `updates.timeout_minutes`, it goes back into DNS on its old build. The alert *Edge server … couldn't be updated in place* says why. *Clear* on its page dismisses it. If it doesn't answer at all, the fallback check keeps it out of DNS.

**The update key.** Packages are signed with an Ed25519 key that the control server makes the first time it's needed: `paths.edge_update_key`, default `/etc/managehost/edge-update`. `sign.key` there is root-only. Each new edge is given the public half when it's built, in `/etc/wildye-firewall-update.pub`. The edge process itself can't install anything: even if it were compromised, it couldn't install a build we didn't sign, or go back to an older one. For an edge you set up yourself, install with `WFW_UPDATE_PUB="$(cat /etc/managehost/edge-update/sign.pub)" sh deploy/install.sh …`.

**Automatic updates.** With `updates.auto` on, edges that are behind the control server's build, or need a restart, are queued by themselves. That happens after each panel update that brings a new firewall build, and after kernel updates. It's off by default.

**Replace with a fresh build** (Katapult edges) is still there for an edge that's broken, needs a new operating system, or predates updates in place. It builds a new server, so the addresses change:

1. A new edge is built in the same data centre with the newest build.
2. The old edge keeps serving until the new one is in service.
3. In the same DNS change, the new edge goes in and the old one comes out.
4. The old edge's server is deleted 15 minutes later, once resolvers stop handing out its address.

One edge is built at a time.

Older builds don't report health. Their page says so until they're replaced.
