# Extra domains

Any site can answer for other domains besides its own: an old name, another spelling, a campaign domain. Each
one either **redirects** to the site's domain (the default: a permanent 301 that keeps the path and query) or
**serves** the same site under its own name. They are managed by administrators on the site's **Domains** tab
(`/sites/{id}/hostnames`). *Add its www. name too* adds `www.` as a second row with the same choice.

On a Desk cloud site, the same tab lists organisations' own domains instead (always served; see
[DESK-CLOUD.md](DESK-CLOUD.md)).

## How a domain reaches the site

It depends on the site's edge when the domain is added (`ExtraDomains::route`):

| Site on | Route | Visitors reach it through | Certificate | Proof of ownership |
|---|---|---|---|---|
| WILDYE firewall | `edge` | A/AAAA to the edges in service (or a CNAME to the site's domain, for a subdomain) | The edge gets it from Let's Encrypt (TLS-ALPN/HTTP), on the first request | TXT `_wildye-verify.{name}` = the token shown, unless we host its DNS |
| Cloudflare | `cloudflare` | CNAME to `domains.{domain}` (proxied; the zone's Cloudflare for SaaS fallback origin) | Cloudflare's, for the custom hostname | Cloudflare's TXT records |

A site moving between edges can't have domains added until the move has finished. While it has extra domains of
one route it can't move to the other edge: remove them, move the site, add them again (`ExtraDomains::blocksMove`,
part of `EdgeConfig::unsupported`). Automatic edge failover still happens. Edge-route domains whose DNS points at
the edges stop working while every edge is down, but their own DNS can't follow the site to Cloudflare.

**DNS we host.** If the name is in a zone of the same account (on Cloudflare or Katapult DNS), the panel writes
its records itself. A CNAME to the site's domain for a subdomain on the edge route, A/AAAA at the zone's top,
and the CNAME and TXT records on the Cloudflare route. Nothing more is needed and it is live in a minute or two.
It never overwrites a record it didn't write. If one is in the way, the Domains tab says so. Records it wrote
go when the domain is removed, or the site is deleted (`site_hostnames.record_ids`). On the Cloudflare route, a
name in a zone on **our Cloudflare account's DNS** is refused, because Cloudflare won't attach it to another
zone. Move that zone's DNS to Katapult or put the site on the WILDYE firewall.

**DNS elsewhere.** The tab lists the records to add. The worker checks waiting names every couple of minutes for
two weeks (or **Check now**), and live ones daily. On the edge route a name is live once the TXT token is there
and every A/AAAA record points at an edge in service. A live name whose records later change stays live (a short
mistake shouldn't take it off), and the tab says what's wrong.

## Refused

The site's own domain and anything under it, another site's domain or `www.`, a name already added (anywhere),
a name in a zone of another account, and more than `extra_domains.max_per_site` (20) per site.

## What serves it

- **nginx** (`NodeProvisioner::writeVhost`): live names join `server_name`. Redirect names also get
  `if ($host ~* "^(?:…)$") { return 301 https://{domain}$request_uri; }`, placed after the edge and origin checks
  so nobody goes around the edge, even to be redirected. Going live, and removing a live name, rewrites the
  vhost on every server serving the site (`site.vhost`).
- **WILDYE edges** (`EdgeConfig::build`): live edge-route names join the site's `hosts`. An edge that serves the
  panel's certificate for the site (`cert_pem`) needs the `host_acme` feature (wildye-firewall 6707232). It then
  gets names that certificate doesn't cover from Let's Encrypt. Older builds don't get the names until they're
  updated: *Update all in place* on Edge servers, after a panel update brings this build ([EDGE.md](EDGE.md)).
  The edge sends the extra name as SNI to the origin and accepts the site's certificate there.
- **Cloudflare** (`CustomHostnames`): the custom hostname, the `domains.{domain}` fallback (removed with the
  last one) and the `managehost_saas_ssl` configuration rule that sets SSL to Full for names outside the zone.
  Needs Cloudflare for SaaS on the zone and the token permissions in [CLOUDFLARE.md](CLOUDFLARE.md).

Schema: `site_hostnames` (`mode`, `route`, `verify_token`, `zone_id`, `record_ids`, migration 089). Servers
read `mode` through their access view, refreshed by `mh` after each update.
