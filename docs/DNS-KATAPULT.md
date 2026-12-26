# DNS at Katapult

Since v0.84.0 a zone's DNS can be answered by **Katapult** instead of Cloudflare. With the WILDYE firewall in front of the sites ([EDGE.md](EDGE.md)), that takes Cloudflare out of the path for the domain altogether: no Cloudflare proxy, no Cloudflare DNS.

Each zone has one provider:

| Provider | What it can do |
| --- | --- |
| **Cloudflare** (default) | Everything as before: proxied records, Cloudflare's security rules, Under Attack mode, cache, analytics ([CLOUDFLARE.md](CLOUDFLARE.md)) |
| **Katapult** | DNS only. Nothing can be proxied by Cloudflare, so every site in the zone is on the WILDYE firewall |

## When a zone can move

A zone moves to Katapult only when every site in it is on the **WILDYE firewall**, and none is moving. A site on Cloudflare's proxy needs Cloudflare's DNS: move it first on its Edge page. Desk cloud sites (Cloudflare for SaaS) can't move.

Once a zone is at Katapult:

- a site can't be switched to Cloudflare until the zone moves back (its Edge page says so);
- a new site added to the zone starts on the WILDYE firewall; with no edge server in service it isn't created, so its servers' addresses are never published;
- the DNS page has no proxy toggle, and hides Cloudflare's settings (they come back with the DNS);
- Let's Encrypt checks (DNS-01) are written to Katapult;
- the domain watch expects Katapult's nameservers.

## Moving a zone

ManageHost can't change a domain's nameservers: they are set at its registrar. So a move has three steps, and nothing goes offline in any of them.

1. **On the zone's DNS page, *DNS provider → Move DNS to Katapult*** (administrators). The control server makes the zone at Katapult if it isn't there, copies every record (A, AAAA, CNAME, MX, TXT, CAA, SRV and NS below the apex) and then asks Katapult's nameservers directly that they answer each one the same. If they don't, it stops and says what's wrong, before anyone touches the registrar.
2. **The page shows Katapult's nameservers for this domain. Set them at the registrar.** Katapult gives each domain its own pair (`something.katapultdns.com`), shown in its console but not by its API, and **serves nothing for a domain until it has verified it**. So if Katapult hasn't verified the zone, the page says to set the nameservers Katapult's console shows, in place of Cloudflare's (not beside them). Once public DNS shows them, the panel uses those, asks Katapult to verify the zone, checks its answers and finishes. If the registrar lists Cloudflare's beside Katapult's, the page says which to remove. Before then it uses what the API gives (the zone's details or apex NS records), and the organisation's list only as a last resort. They are written to the job log and saved on the zone (`katapult_ns`), and the zone's DNS page always shows them, with copy buttons. Zones already at Katapult are checked daily, which also corrects any saved by older versions. Until then every change (a site's records, a record added on the DNS page, a certificate check) is written to both providers, so whichever one a resolver asks has the same answer.
3. **Every five minutes the control server copies the zone again and looks up the domain's nameservers in public DNS.** Once they are Katapult's, the move is done: the zone is written to Katapult alone, Katapult is asked to verify it, and each site's records are found again there.

*Cancel the move* stops it at any point before step 3. If the registrar has already been changed, change it back first.

Moving back to Cloudflare works the same way (*Move DNS to Cloudflare*). If Cloudflare removed the zone while its DNS was elsewhere, it's made again first; the page then shows Cloudflare's nameservers for the registrar.

The time a move takes is mostly the registrar's and the TLD's: often an hour, up to two days for the old nameservers to expire from resolvers' caches. Both providers answer the same all that time.

## Setting it up

1. **In Katapult, give the API token the `dns` scope** (in addition to those in [KATAPULT.md](KATAPULT.md); a token used only for DNS needs nothing else).
2. **In `/etc/managehost/config.php`** the organisation must be set:
   ```php
   'katapult' => [
       'organization' => 'acme',       // your organisation's sub-domain
   ],
   'dns' => [
       'katapult_default_ttl' => 300,  // TTL for records Cloudflare would have set to "automatic"
   ],
   ```
   `katapult.enabled` isn't needed for DNS: it is for cloud servers.
3. **A DNS-only token for the panel's pages.** `katapult.api_token` lives in root-only `secrets.php`, so the worker can use it but the DNS pages (records, the move) can't. Make a second Katapult API token with **only the `dns` scope** and put it in `config.php`:
   ```php
   'katapult' => [
       'organization' => 'acme',
       'dns_token' => '...',           // dns scope only: the panel reads and edits Katapult DNS with it
   ],
   ```
   Everything DNS uses it (worker included); servers and edges keep using `api_token`. Without it, a zone at Katapult (or moving there) shows "The panel can't read Katapult DNS" on its page.

## Checks before production use

Katapult's API documentation doesn't say exactly how a record's content is nested, or how the zone apex is named, when a record is created. ManageHost tries the documented form first (`content: {"A": {"ip_address": …}}`, apex `@`), falls back to the other (`content: {"ip_address": …}`, apex empty) if Katapult refuses it, and remembers what worked. Before moving a customer's zone:

1. Move a test zone you own, and look at its records in Katapult's own console: names, TTLs, MX priorities, TXT and CAA values should all match the DNS page.
2. `dig @ns1.katapult.io <name> <type>` for a few of them (step 1 of the move does this too).
3. Move the test zone back to Cloudflare, and check its records there.

## What isn't moved

- **Apex NS records**: each provider has its own.
- **DNSSEC**: Katapult's API doesn't offer it. If the registrar has DS records for Cloudflare's DNSSEC, **remove them at the registrar before changing the nameservers**, or resolvers that check DNSSEC will refuse the domain.
- **Proxied records**: there is no proxy at Katapult. The copy stops and names them; turn their proxy off (or move their site to the WILDYE firewall) first.
- **Cloudflare's own features**: page rules, cache, Workers and the like stay in the Cloudflare zone, unused while the DNS is elsewhere.
