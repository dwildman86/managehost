# Plan: our own edge in place of Cloudflare's proxy

Prospective customers have raised the same concern: Cloudflare is a single point of failure, and every feature beyond the basics is another fee. This edge puts the proxy, certificates and firewall in our hands. ManageHost runs it the same way it already runs everything else.

## Stages

| Stage | What | State |
|---|---|---|
| 1 | The edge itself: TLS (post-quantum), proxying, our rule set, site rules, rate limits, bans, Under Attack mode, kernel limits, install files | **Done**, in this repository |
| 2 | ManageHost: *Platform → Edge servers*, the signed config and report endpoints, reports into Edge security, the threat map and the HUD, per-site *Edge: Cloudflare / WILDYE firewall / Direct* with the site's own rules | **Done** in ManageHost 0.83.0 (its `docs/EDGE.md`) |
| 3 | The hosting servers trust the edge: Let's Encrypt certificates at the origin (DNS-01, issued by the control server), nginx taking the visitor's address from `CF-Connecting-IP` only from Cloudflare and edge addresses, `X-WFW-Key` checked, origins' firewall open to Cloudflare and the edges only | **Done**, with stage 2 |
| 4 | DNS without Cloudflare: a zone's DNS at Katapult once its sites are on the edge or direct, moved without a gap (records copied and checked at Katapult's nameservers, written to both until the registrar changes) | **Done** in ManageHost 0.84.0 (its `docs/DNS-KATAPULT.md`) |
| 5 | Move sites over one at a time: monitor mode first, then normal, with Cloudflare left in place for a quick switch back | **Tooling done** in ManageHost 0.85.0 (*Edge servers → Roll-out*: a queue, checks through every edge, automatic switch back, review of what monitor mode would have stopped, then promote). The moves themselves start once two edge servers are in service |
| 6 | Edge servers created from ManageHost on Katapult: built in the chosen data centre, installed from the control server's build with a single-use token that only works from the new server's address, put in service once it has its config, and removed the same way | **Done** in ManageHost 0.86.0 (*Edge servers → Create an edge server on Katapult*) |
| 7 | Cloudflare's protection on our edge: country, network, Tor and address-list rules, only-allowed countries, verified search engines, fake-bot, AI-crawler and scanner blocking (ARTEX included), fake browsers, Bot Fight Mode, the security level, rate limits, the AI maze and robots.txt, all from each domain's security settings; geo data from the control server; rules learned from what the edges stop | **Done** in ManageHost 0.87.0 (its `docs/EDGE.md`, *The zone's security settings on the edge* and *Learned rules*) |

## How it fits together

- **Two edge nodes at least**, in different Katapult zones. Each site's name points at all of them (A and AAAA records). One node failing leaves the others serving, and browsers retry the next address. A single node would be a new single point of failure.
- **Certificates.** Each node gets its own from Let's Encrypt. Let's Encrypt checks whichever node the name sends it to. A node that is asked about another node's request fetches the answer from the nodes listed in `peers`.
- **Shared key.** Every node gets the same `challenge_secret` from ManageHost (or, without one, the same `secret_file`), so a visitor who passes the Under Attack check on one node isn't asked again on another.
- **Origins.** The hosting servers keep nginx and its ModSecurity rules, a second layer behind the edge. They will accept ports 80 and 443 only from the edge addresses, and check `X-WFW-Key`.

## Talking to ManageHost

The edge always starts the conversation, so it has no admin port open to the internet. The base address is `control.url`, for example `https://panel.example.com/edge/v1`.

Every request carries:

```
X-WFW-Node: edge-lon-1
X-WFW-Time: <unix seconds>
X-WFW-Signature: hex(HMAC-SHA256(node key, METHOD \n PATH \n TIME \n hex(SHA256(body))))
```

PATH is the request's path, for example `/edge/v1/config`. The node key is in `control.key_file`, and it's a different key from the shared secret. ManageHost refuses a request if the signature is wrong or the time is more than 5 minutes off.

**`GET /config`**: the node's whole config as JSON, in the format of [`deploy/config.example.json`](../deploy/config.example.json).
- The response carries `X-WFW-Time` and an `X-WFW-Signature` over `200 \n /config \n TIME \n hex(SHA256(body))`. The edge ignores a config whose signature doesn't match.
- Send an `ETag`; the edge sends it back as `If-None-Match`, and `304` means nothing changed.
- The edge checks the config, switches to it and saves it, so it restarts with it even if ManageHost is unreachable. If the config is invalid or for another node, the edge refuses it and keeps running the old one.

**`POST /report`**: every `control.interval_seconds` (30), the edge sends:

```json
{ "node": "edge-lon-1", "version": "0.1.0", "at": "…",
  "events": [{ "at": "…", "site_id": 12, "ip": "192.0.2.1", "verdict": "block", "rule": "WFW-SQLI-UNION",
               "reason": "SQL injection: UNION SELECT", "score": 5, "method": "GET", "host": "shop.example.com",
               "uri": "/?id=…", "ua": "…", "request_id": "…" }],
  "counts": { "requests": 1234, "pass": 1200, "12|block": 3 },
  "sites": [{ "id": 12, "hosts": ["shop.example.com"], "mode": "normal", "under_attack": "auto", "origins": { "10.0.0.21:443": true } }] }
```

- `verdict` is one of: `block`, `rate_limited`, `challenge`, `banned`, `ban` (a new autoban, with `until`), `logged`, `attack_on` or `attack_off`.
- If a report fails, its events are kept (up to 20,000) and sent with the next one.

On ManageHost's side (0.83.0):
- Events go into its edge analytics (source `wildye`), so Edge security, the threat map and the HUD show them with Cloudflare's.
- `ban` events become platform-wide bans (Cloudflare too), sent to every node in the next config.
- `attack_on` and `attack_off` are recorded with the zone's Under Attack history and alert the team.
- An edge in service that stops checking in for 5 minutes raises an alert.

The edge sets `CF-Connecting-IP` (always its own value, never the visitor's), so hosting servers set up for Cloudflare read the visitor's address the same way from either.

## What it can't do

The edge stops attacks at the application level: floods of requests, scanners, injection attempts, password guessing. It does this well, and our rules are our own.

It can't absorb a volumetric attack that fills the network link to the server (tens of gigabits, which is what Cloudflare's network is built for). Against that we have three things:

1. Katapult's own network filtering upstream. We need to confirm with Katapult what it covers, and what happens to a server under a large attack.
2. Several edge nodes, so one swamped node doesn't take every site down. More nodes can be added in a few minutes during an attack.
3. Cloudflare kept as an option. A site's DNS can be pointed back at Cloudflare's proxy in front of the edge (Cloudflare → edge → origin), for customers who want both. It's a choice, no longer a dependency.

## Open decisions

- **DNS.** Decided: Katapult's DNS (stage 4). A second provider at the same time (two sets of nameservers) isn't done; Katapult answers alone once a zone has moved.
- **HTTP/3.** Not yet: it's switched off at the firewall (UDP 443 dropped). Go's standard library doesn't have it, and HTTP/2 is fine.
- **Caching static files at the edge.** Not done. Do we want it? It would mean the edge stores some responses, and the rules for that need care (cookies, logged-in pages).
- **Country rules.** The edge doesn't block by country yet. ManageHost already has a GeoIP database (for the threat map), and it could send country ranges as `ip` rules.
