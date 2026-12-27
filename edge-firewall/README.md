# WILDYE firewall

Our own edge for the sites we host: it takes visitors' connections in front of the hosting servers, and only good requests get through. It does the jobs we used Cloudflare's proxy for, with rules we write and no per-feature fees.

```
visitor ──HTTPS (post-quantum)──▶ edge nodes (2+, Katapult) ──HTTPS──▶ hosting servers (nginx + their own WAF)
                                        ▲ │
                         config, bans   │ │ events, counts
                                        │ ▼
                                    ManageHost
```

## What it does

- **Verifies the site's servers.** The edge talks to the site's servers over HTTPS and checks their certificate for the site's name. That certificate is publicly trusted, or comes from a CA that ManageHost sends for that site alone (`origin_ca_pem`), for sites whose DNS the customer keeps.
- **Reports its health.** Every report carries origin response times (p50/p95/p99, statuses, origin errors) and the server's own health: CPU, load, memory, disk, network, uptime, OS and kernel, pending apt updates (security ones counted) and whether a reboot is needed. Security fixes install by themselves (unattended-upgrades); reboots are left to ManageHost, one edge at a time.
- **HTTPS for every site.** Let's Encrypt certificates, fetched and renewed by itself. A site can also bring its own (`cert_pem`/`key_pem` from ManageHost, or `cert_file`/`key_file`): a wildcard such as `*.desk.example.com` covers every name under it, which the edge can't get by itself. TLS 1.2 and 1.3 only. Post-quantum key exchange (X25519MLKEM768) is preferred for every browser that offers it; current Chrome, Edge, Firefox and Safari all do. HTTP/2. Port 80 redirects to HTTPS.
- **Our own firewall rules.** [25 managed signatures](docs/RULES.md#the-managed-set) for the attacks that matter on PHP and MySQL sites: SQL injection, XSS, path traversal, PHP wrappers and code injection, shell injection, Log4Shell, Shellshock, XXE, template injection, secret files, attack tools. They are scored like OWASP CRS, so one weak signal on its own doesn't block. There are three paranoia levels, and per-site exclusions.
- **Per-site rules.** Allow, block, challenge, log or rate-limit by address, path, method, query, header or user agent. See [docs/RULES.md](docs/RULES.md).
- **Countries, networks and bots.** Block or challenge by country, network (AS number), Tor or address list, allow only some countries, and tell real search engines from fake ones by checking their address. AI crawlers can be blocked or sent into a maze of decoy pages, and robots.txt gets the AI rules. ManageHost turns each domain's Cloudflare security settings into the same rules here, and adds rules it learns from what the edges stop.
- **Rate limits.** Per address across the edge, per address per site, and per rule.
- **Bans.** From ManageHost, and earned here. Repeat offenders are banned for twice as long each time, up to a week.
- **Under Attack mode.** Switched on by hand or automatically when a site is flooded. Visitors' browsers solve a small proof-of-work puzzle (about a second) and get a pass that works on every edge node. Floods pay for every request. API and webhook paths can be left out.
- **Monitor mode.** Run a site's rules and log what would have been blocked, without blocking anything. Use it before switching a site over.
- **Origins.** Several per site, taken in turn. One that can't be reached is skipped and checked again in the background. Visitors see a clear page if all are down.
- **Kernel limits.** nftables caps new and open connections per address before the program sees them, and drops banned addresses outright. sysctl settings handle SYN floods.
- **Visibility.** Each node keeps its own JSON event log, Prometheus metrics and a local admin page. It also reports to ManageHost (the threat map, firewall pages and HUD).

What it does **not** do: absorb a volumetric DDoS of many gigabits. That needs a network far bigger than ours. Katapult filters at its network edge, and the plan covers what we do above that ([docs/PLAN.md](docs/PLAN.md#what-it-cant-do)).

## Running it

```sh
sh deploy/build.sh 0.1.0            # dist/wfw-linux-amd64, arm64 and SHA256SUMS
sh deploy/install.sh dist/wfw-linux-amd64    # on the edge server, as root
wfw check -config /etc/wildye-firewall/config.json
systemctl start wildye-firewall
systemctl reload wildye-firewall    # re-read the config; a bad one is refused and the old one stays
curl -s localhost:9180/status       # each site, its mode and its origins
```

[`deploy/config.example.json`](deploy/config.example.json) shows every setting. In production ManageHost writes the config; see [docs/PLAN.md](docs/PLAN.md#talking-to-managehost).

## Updating in place

ManageHost updates an edge without rebuilding the server. It takes the edge out of DNS first, then sends an `update` request in the edge's signed config:

1. The edge (user `wfw`) downloads the build package from ManageHost (`/edge/v1/build`), checks it against the SHA-256 in the signed config, and stages it with the request in `/var/lib/wildye-firewall/update`.
2. `wildye-firewall-update.path` notices the request and runs `wfw apply-update` as root. That checks the package's Ed25519 signature against ManageHost's update key in `/etc/wildye-firewall-update.pub` (root-owned), refuses a build signed earlier than the one installed, and checks the new program says it's the version signed. It then installs it with the package's own `deploy/install.sh`, and watches the service for 15 seconds. If the new build stops, the previous program goes back.
3. The result goes to `/var/lib/wildye-firewall-update/result.json`, which only root can write. The edge sends it in its next report.

A request can also ask for the server to restart, after a successful install or on its own (kernel updates). Each request is handled once, so a restart doesn't loop.

The edge process can't install anything ManageHost didn't sign, and it can't go back to an older build, even if it's compromised. Edges installed before this need one last fresh install (or `WFW_UPDATE_PUB=<key> sh deploy/install.sh …`).

## Development

```sh
go test -race ./...
```

The tests cover the rules against attacks and against ordinary traffic. They also make real TLS connections (including a client that offers only the post-quantum exchange), proxy to a real origin, solve the Under Attack puzzle, test origin failover, share ACME answers between nodes, and exchange signed config with a fake ManageHost.
