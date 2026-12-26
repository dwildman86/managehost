# What stands in front of a site: Cloudflare, the WILDYE firewall, or direct

Each site chooses one of three, on its **Edge** page (*Protect → Edge*, administrators only):

| Choice | Visitors connect to | Firewall in front | Servers' addresses |
| --- | --- | --- | --- |
| **Cloudflare** (default) | Cloudflare | Cloudflare's rules, Under Attack mode, Bot Fight Mode ([CLOUDFLARE.md](CLOUDFLARE.md)) | Hidden |
| **WILDYE firewall** | Our own edge servers (the `wildye-firewall` repository) | Our rule set, the site's own rules, rate limits, bans shared across the platform, our Under Attack check | Hidden |
| **Direct** | The site's servers | ModSecurity on the servers ([WAF.md](WAF.md)), the probe monitor and bans | Public |

On every choice the site's servers keep ModSecurity, the PHP and code locks, the outbound allowlist and the rest. Switching changes only the records in the site's zone. The zone's DNS is answered by Cloudflare or, once every site in it is on the WILDYE firewall or direct, by Katapult ([DNS-KATAPULT.md](DNS-KATAPULT.md)), which takes Cloudflare out of the path altogether. Records that don't go through Cloudflare's proxy last `edge_firewall.ttl` seconds (120 by default), so a site can be moved back quickly.

Desk cloud sites (wildcard or customers' own domains) stay on Cloudflare: they rely on Cloudflare for SaaS.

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

**Platform → Edge servers → Create an edge server on Katapult** does the whole setup, as the panel does for pool servers:

1. Katapult builds a server in the chosen data centre (or the one with fewest edges), from `edge_firewall.katapult` (`package`, or the smallest package with `memory_gb`) on the newest Ubuntu LTS, and adds it to `security_groups`.
2. Its cloud-init script fetches the install package from `https://{panel}/enrol/edge/{id}/{token}/package`: wildye-firewall's program and `deploy/` files, taken from the build in `build_dir`. It installs them (`deploy/install.sh`: service, kernel limits, nftables), then fetches its key and starting config from `…/credentials`. The token is used once, only works from the new server's own address, and expires after `katapult.enrol_timeout_minutes`.
3. It starts fetching its config. Once it has, it shows as ready. It goes in service by itself if you ticked *Put it in service once it is ready*; otherwise press *Put in service*.

Progress shows in the table; everything the server does is logged to `/var/log/wildye-bootstrap.log` on it. A build that fails is removed again (`katapult.destroy_failed`) and raises an alert. Only one edge is created at a time.

**Remove** takes an edge out of DNS and deletes its Katapult server. It refuses while the edge is the only one in service and sites use the WILDYE firewall.

Before the first one:

- **Build wildye-firewall on the control server**, where the panel can read it:
  ```sh
  git clone git@github.com:dwildman86/wildye-firewall.git /opt/wildye-firewall
  cd /opt/wildye-firewall && sh deploy/build.sh      # needs Go 1.24+; or copy dist/ and deploy/ from a build elsewhere
  ```
  Run the same again (`git pull` first) to update: edges created later get the new build.
- **A security group for the edges** at Katapult, allowing ports 80 and 443 from anywhere and 22 from your admin addresses only, and its ID in `security_groups`. Edges don't need the database port, so don't reuse the pool servers' group.
- **Two data centres** in `data_centers`, so the two edges are in different zones.
- **Cloudflare Access**, if the panel is behind it: `/edge/v1/*` and `/enrol/*` must bypass it (see OPERATIONS.md).

Edge servers set up by hand are still added with *Add an edge server you set up yourself*.

## Switching a site

Choose on the site's Edge page. Visitors keep getting through throughout. The steps, shown on the page as they happen:

1. **Certificate.** Moving off Cloudflare, the site's servers get a Let's Encrypt certificate (Cloudflare's Origin CA is trusted by Cloudflare only). The control server proves the names through the site's Cloudflare zone (DNS-01), so nothing needs to reach the servers. Certificates renew 30 days before they expire; a failed renewal raises an alert.
2. **Let the new way in.** Each server trusts the edges' addresses for the visitor's address (`CF-Connecting-IP`, which the edge always sets itself) and keeps accepting the old way in. Cloudflare's client certificate is no longer required while the site moves.
3. **Edges load the site** (WILDYE only). The switch waits until every edge in service reports the site loaded; after 10 minutes it stops with DNS unchanged.
4. **DNS.** New records are created before the old ones are removed, so the name always resolves.
5. **Close the old way in**, once resolvers have let go of the old records (the TTL plus a minute, at least 6 minutes when leaving Cloudflare). On the WILDYE firewall the servers then answer only requests that carry the edge key (`X-WFW-Key`): anyone going round the edge to the servers' addresses gets a 403. Back on Cloudflare, Cloudflare's client certificate is required again.

A switch can be cancelled until DNS changes; the site stays where it was.

The servers' own firewall (when installed with `--firewall`) lets in Cloudflare's ranges and the edges only, or everyone while a site on that server is direct.

## The WILDYE firewall settings of a site

- **Mode:** *Normal* (blocks), *Monitor* (logs what would be blocked, blocks nothing: start here), *Under Attack* (every visitor passes a browser check first) or *Off*. Under Attack also switches itself on when the site is flooded (`edge_firewall.attack_rps`) and off 15 minutes after. APIs are never asked for a browser check.
- **Rule set strictness** (1–3), and **requests a second per address** (0 for the edge's default of 100, bursts of 400).
- **The site's rules**, checked in order before the rule set; the first that matches decides. Each can match path prefixes, addresses or ranges, methods and a User-Agent pattern (RE2, no look-arounds), and *Block*, ask for a *Browser check*, *Rate limit*, *Allow* (skip the firewall) or *Log*. Everything filled in must match. For example, to keep `/wp-login.php` to the office: an *Allow* rule for the office's range, then a *Block* rule for the path.

Changes reach the edges within `interval_seconds`.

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
    'katapult' => [                    // edge servers created from the panel
        'data_centers' => ['uk-lon-01', 'uk-man-01'],  // Katapult data centre permalinks, one edge in each
        'memory_gb' => 2,              // or 'package' => 'rock-2'
        'security_groups' => ['sg_…'], // ports 80/443 from anywhere, 22 from admins
        'build_dir' => '/opt/wildye-firewall',  // dist/wfw-linux-amd64 and deploy/
    ],
],
```

The Let's Encrypt account key is kept at `paths.acme_key` (`/etc/managehost/acme-account.key`, root only).

## Alerts

- *Edge server … isn't checking in*: an edge in service hasn't fetched its config for 5 minutes.
- *…: certificate expires …*: a Let's Encrypt certificate on a site's servers is within 14 days of expiring (critical within 3).
- *… was put back on Cloudflare* / *… wasn't moved to the WILDYE firewall*: the roll-out rolled a site back after failed checks, or couldn't start it (shown for three days).
