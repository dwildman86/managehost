# Plan: sites stay up if Cloudflare or the WILDYE Firewall goes down

Status: **partly built.** The edge-down half is in (see *Automatic fallback when an edge goes down* in [EDGE.md](EDGE.md)): edges that stop answering leave DNS, and when every edge is down sites whose DNS is at Cloudflare move onto its proxy and come back on their own. The rest below is still a plan.

## The goal

No single provider outage should take our sites down. Each site can be reached by two independent paths:

| Path | Visitors connect to | Fails when |
| --- | --- | --- |
| **WILDYE Firewall** (primary) | Our edge servers | Our edges fail: software, a bad config, an attack that fills them, or their data centre |
| **Cloudflare** (standby) | Cloudflare's network | Cloudflare has an outage |

If one path fails, the panel moves every affected site to the other within a couple of minutes. It moves them back once the failed path has been healthy for a while. Cloudflare stays only as the standby. Day to day, sites run on the WILDYE Firewall, in line with phasing Cloudflare out.

## Decided: the WILDYE Firewall is primary, Cloudflare the standby, and customers don't choose

**Why the WILDYE Firewall is primary.** Failover only works cleanly in that direction, because of DNS:

- **Cloudflare as primary would fail over badly.** When Cloudflare's proxy fails, its nameservers usually keep answering, and they keep sending visitors to the broken proxy. Changing those answers needs Cloudflare's API, which is often down in the same outage. Only Katapult's answers could change, so about half of visitors would keep landing on the dead proxy until Cloudflare recovered.
- **With the WILDYE Firewall as primary, a Cloudflare outage has no effect:** sites don't use Cloudflare, so there's nothing to fail over.
- **If our edges fail, the failover is clean:** Cloudflare and Katapult are both healthy, so the panel can update both providers' records, and visitors follow within about a minute.
- **It's where we're heading anyway.** Traffic stays on our own setup, the learned rules and analytics see everything, and Cloudflare can be removed later without changing how anything works.

**What it asks of us:**

- **Capacity.** Every visitor and every attack goes through our edges. The network provider's 4 Tbps filtering handles floods on the network itself, and Under Attack mode handles floods of requests. A request flood too big for the edges moves **just the attacked site** to Cloudflare (stage 4), not the whole platform.
- **Proving the edges first.** Sites move one at a time through the existing roll-out, monitor mode first, so problems show up on a few sites, not all of them.

**No choice for customers.** Which path a site runs on is a platform decision. Every site runs on the WILDYE Firewall, Cloudflare is only the emergency path, and the panel moves sites between them. Customers see a status on their site's page, not a setting:

- *Protected by the WILDYE Firewall*, normally;
- *Running on the standby network*, during a failover, with when it started;
- the history of failovers in their monthly security report.

The site's Edge page loses the choice of path for everyone. Administrators keep the Failover page (stage 4) for drills and emergencies. Per-site security settings, rules and Under Attack mode stay as they are, because they apply on whichever path the site is on.

## Why DNS is the hard part

The switch between paths is a DNS change, and we answer the DNS ourselves. That makes DNS the one thing that must survive either outage.

- **DNS only at Cloudflare:** a Cloudflare outage can take the DNS down with it. Sites on the WILDYE Firewall would also stop resolving, and we couldn't change records to fail over.
- **DNS only at Katapult:** Katapult's DNS is anycast, answered from several locations, so a problem in the London data centre doesn't take it down. The remaining risk is a problem across Katapult as a whole, such as its DNS platform or our account, which could affect both the DNS and the edges. Cloudflare also can't proxy a site whose DNS it doesn't answer.

**So every zone is answered by both providers at once.** The registrar lists both sets of nameservers: two from Cloudflare and two from Katapult. Resolvers ask whichever answers, so either provider alone keeps every domain resolving. That includes mail (MX, SPF, DKIM), which keeps email flowing whichever side is down.

The panel already writes every record to both providers while a zone moves between them (`Dns::forZone` during a move; see [DNS-KATAPULT.md](DNS-KATAPULT.md)). This plan makes that the permanent state, not just a step in a move.

## How each failure plays out

### Cloudflare goes down

- Sites on the WILDYE Firewall carry on: their records point at our edges at both providers, and Katapult's nameservers keep answering.
- Any site still on Cloudflare's proxy is moved to the WILDYE Firewall. The panel writes the edge addresses at Katapult. Cloudflare's nameservers may not accept writes during the outage, and that's fine: whichever of them still answers only serves for the record's short TTL.
- Bans and security settings already apply on the edges ([EDGE.md](EDGE.md)), so nothing is lost in protection.

### The WILDYE Firewall goes down

The panel moves sites to Cloudflare's proxy:

1. **At Cloudflare:** the site's records point at its servers again, with the proxy on.
2. **At Katapult:** the records get the addresses Cloudflare's nameservers now give for the site. The panel reads them from Cloudflare's nameservers directly, so both providers answer the same. Proxied hostnames are served by Cloudflare's shared addresses, which still needs confirming (see the checks below).
3. **The servers** already accept Cloudflare (stage 1), so visitors get through as soon as their resolvers pick up the change: within the record TTL of 60 seconds.

### Katapult's DNS or Cloudflare's DNS goes down

Nothing to do. The other provider's nameservers answer. The panel queues writes for the failed provider and replays them once it is back, then compares the two copies.

### What this does not cover

The edges and the customer servers are all in Katapult's London data centre. If that whole data centre goes down, the servers behind both paths are down too, and switching paths doesn't help. Covering that needs servers in a second location, which is a separate project (see stage 7).

## Stages

### Stage 0: checks before building (about a day)

- [ ] Cloudflare: confirm our plan lets a zone keep **Cloudflare's nameservers alongside Katapult's**. Cloudflare calls this multi-provider DNS. Check which plans have it, and whether Universal SSL stays issued.
- [ ] Cloudflare: confirm a proxied hostname is served on any of the addresses Cloudflare's nameservers give for the zone, so Katapult can answer with those addresses.
- [ ] Katapult: confirm API rate limits for writing many records at once during a failover.
- [ ] DNSSEC: none of our zones use it today. Signing with two providers needs both to support multi-signer DNSSEC, so leave it off for now.
- [ ] Registrars: check each one accepts four nameservers from two providers.
- [x] Katapult certificates: Katapult's SSL certificates only work on Katapult's own services, such as its load balancers. They can't be installed on our edges or servers, so Let's Encrypt stays the certificate source, with renewals checked through both DNS providers (stage 1).

### Stage 0.5: Katapult's allowlist lets the edges in (needed before any site moves)

At Katapult, the security group in front of the servers and the panel accepts web traffic (80, 443) only from the addresses on allowlist **`adlst_BoYUifyZeUNG8Dhl`**, which holds Cloudflare's ranges today. The servers' own firewall (ufw) already lets the edges in ([EDGE.md](EDGE.md)), but Katapult drops their traffic before it gets there.

- **Done by the panel (v0.88.0).** *Build edge firewalls* puts each edge's **IPv4 and IPv6** on `adlst_BoYUifyZeUNG8Dhl` before it installs, and *Remove* takes them off. Only an edge set up by hand needs adding by hand ([EDGE.md](EDGE.md)).
- **Until that's done, no site can move to the edge:** the roll-out's checks would fail and put the site back on Cloudflare. That's safe, but the move fails.
- **Optional check for hand-built edges:** before one goes into service, the panel could read the list and warn if its addresses aren't on it. Edges the panel builds don't need this.
- **Edges calling the panel.** Edges fetch their config and send their reports to the panel's address, which Cloudflare fronts today. If Cloudflare is down, the edges keep their last config but can't report or take changes. Because the panel's group uses the same list, it already accepts 443 from the edges. They then only need to reach the panel directly (`edge_firewall.control_url` pointing at an address that isn't proxied). The panel still checks each edge's signature and address.
- **The panel behind the WILDYE Firewall too**, once failover is in place, so it doesn't depend on Cloudflare either. Cloudflare Access, which gates the panel today, then needs a replacement: the panel's own address allowlist and passkeys already cover sign-in.
- **The Cloudflare ranges stay on the list** while Cloudflare is the standby. Cloudflare rarely changes its ranges, but when it does they need adding there too.

### Stage 1: servers accept both paths at all times

At present a site's servers accept *either* Cloudflare *or* the edges, and switching rewrites the site's nginx config. For a failover that takes seconds, they must accept both all the time:

- In each site's nginx config, a request passes if it carries the edge key (`X-WFW-Key`) **or** Cloudflare's client certificate (Authenticated Origin Pulls). Anything else gets a 403, as now.
- Every site has a **Let's Encrypt** certificate, which both the edges and Cloudflare (Full strict) accept. Cloudflare Origin CA certificates are phased out.
- **Certificate renewals don't depend on Cloudflare.** The panel proves each domain to Let's Encrypt with a DNS record (`_acme-challenge`). Today it writes that record through the Cloudflare zone. Once every zone is on both providers (stage 2), renewals work like this:
  - The challenge record is written at **both** Cloudflare and Katapult, because Let's Encrypt may ask either provider's nameservers.
  - If one provider's API is down, the record is written at the one that works and the check goes ahead. If the check then fails because Let's Encrypt asked the other provider's nameservers, the renewal is retried every 6 hours.
  - Certificates renew 30 days before they expire, so a provider outage of hours or days never reaches visitors. If a renewal is still failing 14 days before expiry, a critical alert goes out.
  - The challenge record is removed from both providers once the certificate is issued.
- The servers' firewall (ufw) and Katapult's security group both always allow Cloudflare's ranges and the edges (stage 0.5), and never everyone.

### Stage 2: every zone on both DNS providers

- Each zone is created at both providers, and every record write goes to both. A write that fails at one provider is queued and retried, and raises an alert if it's still failing after 10 minutes.
- A check every 15 minutes compares the two copies, record by record, and puts back any difference. This extends the drift check in the Cloudflare watch.
- Site records use a **60-second TTL**. Mail and other records keep longer TTLs.
- The **DNS** page in the panel shows both nameserver sets, with the instructions for the registrar.
- Existing zones move to the new setup one at a time, copy first and check after, as zone moves work today.

### Stage 3: watching both paths

Each path is checked every 30 seconds by loading a test page on every site's servers through it:

- **WILDYE path:** through each edge in service.
- **Cloudflare path:** through Cloudflare, connecting to Cloudflare's addresses directly so the check doesn't depend on DNS.
- **From two places:** the panel, plus a small independent checker outside Katapult (stage 5). This means one network blip, or a problem near the panel, doesn't trigger a failover.

A path counts as **down** after 3 failed checks in a row from both places, for most of its sites. A problem with one site is a problem with that site, not with the path.

### Stage 4: the failover itself

- **When a path fails, every site moves at once,** and only from a down path to a healthy one. If both paths look down, nothing moves and the engineers are alerted, because the problem is probably the servers or the checks.
- **A single site moves on its own** when a flood of requests at it is more than the edges can absorb. This happens when the site has been in Under Attack mode for 10 minutes and the edges are still overloaded, or when its traffic is causing other sites' checks to fail. Only that site goes to Cloudflare, so everyone else stays on the edges. It moves back once the flood has been over for an hour.
- **Moves back automatically** once the failed path has been healthy for 30 minutes, outside a flood, one site at a time as the roll-out does now. An engineer can hold it.
- **No flapping:** at most one failover and one move back per hour without an engineer.
- **One critical alert** each time (push, email and the second alert channel), and a line in each customer's security report.
- A **Failover** page shows each path's health, which path every site is on, the history, and two buttons: *Move everything to Cloudflare* and *Move everything to the WILDYE Firewall*. These are for drills and for engineers who see a problem first.

### Stage 5: a checker outside London

The panel itself runs at Katapult. If Katapult has a problem, the panel may not be able to detect a failover or carry it out.

- A small checker runs at a different provider, outside Katapult. It runs the stage 3 checks and holds API tokens limited to editing DNS records at both providers.
- If the panel goes quiet *and* the WILDYE path is down from the checker's side, it carries out the move to Cloudflare by itself. It then records what it did for the panel to pick up when it's back.
- The dead-man's switch ([ALERTS.md](ALERTS.md)) already covers telling a human that the panel has gone quiet.

### Stage 6: drills, docs, then the default

- **Monthly drill:** move a test site to each path and back. Record the time from failure to recovery; the target is under 3 minutes.
- **Before switching it on for everyone:** a full drill on our own sites, then on one customer site with their agreement.
- Then every new site starts on the WILDYE Firewall, existing sites move over through the roll-out, and the choice of path is removed from the site's Edge page.
- Update [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md), [EDGE.md](EDGE.md), [DNS-KATAPULT.md](DNS-KATAPULT.md), the website and the firewall overview.

### Stage 7, later: a second location

To cover the loss of the London data centre:

- Edge servers in a second location: another Katapult region if one becomes available, or another UK provider.
- Servers able to run every site there: the auto-recovery work ([RECOVERY.md](RECOVERY.md)) already restores a site onto another server.

With a second location for the WILDYE Firewall, Cloudflare could be removed completely, because the two locations would cover each other.

## Still to be decided

1. **Cloudflare plan cost.** Hosting zones at Katapult costs nothing, so the second DNS provider adds no cost. The only open cost is on Cloudflare's side: whether keeping Cloudflare's nameservers alongside Katapult's (multi-provider DNS) needs a paid Cloudflare plan. If it does, decide whether the standby is worth that per zone, or whether to run DNS at Katapult alone and accept that Cloudflare can't be the standby for those zones.
2. **The independent checker.** Where it runs (another provider, outside Katapult) and who can reach it.
3. **Telling customers.** A failover happens without asking them. Decide whether they're also emailed when it happens, or only see it on their site's page and in their monthly report.
4. **Desk cloud.** It stays on Cloudflare for now, because customers' own domains depend on Cloudflare for SaaS. Moving it is a separate stage.

## Order and rough effort

| Stage | Effort | Can ship alone |
| --- | --- | --- |
| 0 Checks | 1 day | Yes |
| 0.5 Edges on the Katapult allowlist | Done (v0.88.0) | Yes: needed before the roll-out moves any site |
| 1 Servers accept both | 2 to 3 days | Yes: no visible change |
| 2 Both DNS providers | 1 week | Yes: zones become resilient to one provider's DNS failing |
| 3 Watching both paths | 3 to 4 days | Yes: alerts only |
| 4 Failover | 1 week | After 1 to 3 |
| 5 Outside checker | 3 to 4 days | After 4 |
| 6 Drills, default | 2 to 3 days | After 5 |
| 7 Second location | Separate project | |

Stages 1 to 3 are worth doing on their own: they make DNS survive either provider and tell us the moment a path fails, before anything moves automatically.
