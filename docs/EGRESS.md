# Outbound allowlist

An attacker who gets code running on a site (a web shell, a vulnerable plugin, a stolen deploy key) almost always sends what they find to a server of their own. AI attack agents such as ARTEX post it to services like webhook.site. The outbound allowlist stops that: per site, its code can connect only to the outside services it really uses.

It is off for every site until you turn it on, on the site's **Firewall** tab (*Outbound connections*), or with `mh site egress`.

## What a site can reach

With the allowlist on, the site's PHP, queue workers, scheduler and SSH sessions can connect to:

- **The services you tick**, and their subdomains:

  | Service | Hosts |
  | --- | --- |
  | Stripe | `stripe.com` |
  | TrueLayer | `truelayer.com`, `truelayer-sandbox.com` |
  | GhostParse | `ghostparse.com` |
  | Anthropic (Claude) | `anthropic.com` |
  | Cloudflare Turnstile | `challenges.cloudflare.com` |
  | WordPress.org | `wordpress.org`, `w.org` (added by the WordPress presets: update checks, translations) |
  | WooCommerce | `woocommerce.com`, `wordpress.com`, `wp.com` |
  | PayPal | `paypal.com`, `braintreegateway.com` (PayPal and Braintree) |
  | Web push (VAPID) | `fcm.googleapis.com` (Chrome, Edge on Android), `push.services.mozilla.com` (Firefox), `push.apple.com` (Safari), `notify.windows.com` (Edge on Windows) |

- **Other hosts** you type in (one per line; `api.example.com` also allows `eu.api.example.com`). Up to 100.
- **Always:** the server itself, private networks (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7), this platform's own servers (databases, Redis, storage), and anything in `egress.always_allow`.
- **Never:** cloud metadata addresses (169.254.169.254), even though they look private: they hand out the server's credentials.

Anything else is refused at once (a TCP reset, so the code fails quickly rather than waiting for a timeout) and recorded.

Builds and release commands during deploys, and commands from the site console, are exempt, so `composer install` and `npm ci` keep working.

## Modes

| Mode | What happens |
| --- | --- |
| **Off** (default) | The site connects anywhere. |
| **Observe** | Nothing is refused. Every outside destination not on the list is recorded on the Firewall tab: the name it looked up, the address and port, how many minutes it was seen in, and when last. |
| **Enforce** | Destinations not on the list are refused and recorded. |

**Rolling out:** tick the services, switch to **Observe** and leave it a few days, long enough for scheduled jobs, webhooks and the less-used pages to run. Anything legitimate that shows up under *Outside the list* gets an **Allow** button (it adds the name to *Other hosts*). Then switch to **Enforce**. Keep an eye on the list after deploys that add an integration.

From the command line:

```
mh site egress scouts.example observe --services=stripe,truelayer,ghostparse,anthropic,turnstile,webpush
mh site egress scouts.example                      # show the mode, the list and what was recorded
mh site egress scouts.example --allow=api.example.com
mh site egress scouts.example --remove=api.example.com
mh site egress scouts.example enforce
```

## How it works

Every site's code runs as its own Linux user (uid 100000 + the site's id), so each server can tell whose connection is whose.

- **nftables** (table `inet managehost_egress`) sends each new outbound connection from a site user with the allowlist on through that site's own chain: always-allowed addresses, then the addresses of its allowed hosts, then record (and, enforcing, refuse).
- **A small resolver** (`managehost-egress-dns`, dnsmasq on 127.0.0.1:5354) answers those users' DNS lookups: their queries to port 53 are redirected to it. When it answers for an allowed host, it adds the addresses to the site's set. That's how the rules follow services whose addresses change (Stripe, Cloudflare, Google). Addresses stay in the set for a week after the last lookup. Allowed names pinned in `/etc/hosts` are allowed by address.
- **Builds and the console** run in the `mh-egress` group, which the rules let through.
- **The agent** applies the rules once a minute, and straight away when you save. It also collects what was refused (or would have been) into the panel, named from the resolver's log. The rules are saved to `/etc/managehost/egress.nft` and loaded at boot (`managehost-egress.service`) before the network and PHP start, so an enforcing site is never briefly open.

## Limits

- **Shared addresses.** The rules work on addresses, and big providers share them. Allowing `challenges.cloudflare.com` allows the Cloudflare addresses it resolves to, and other sites behind Cloudflare can sit on the same ones. That narrows an attacker's choice of destination a long way, but it's not a guarantee for hosts on shared CDNs.
- **DNS.** Lookups themselves are not restricted, so data can still leak, slowly, through DNS queries to a domain the attacker controls. It's slow and leaves a trail in the resolver log.
- **Email.** Mail handed to the server's own mail system is not covered (it isn't sent by the site user).
- **Other users.** Only the site's own processes are restricted. The platform's services (backups, the agent, nginx, PHP-FPM's master process) are not.

## Settings

```php
'egress' => [
    'enabled' => true,          // false: no outbound rules on this server, whatever the sites say
    'always_allow' => [],       // extra addresses or CIDRs every site may reach
    'dns_port' => 5354,         // the resolver, on 127.0.0.1 and ::1
    'retention_days' => 30,     // recorded destinations in the panel
],
```

## Files

| Path | What |
| --- | --- |
| `/etc/managehost/egress.nft` | The rules, loaded at boot (agent) |
| `/etc/managehost/egress-dns.conf` | The resolver's allowed hosts per site (agent) |
| `/var/log/managehost-egress/dns.log` | Lookups by sites with an allowlist (rotated daily) |
| `/etc/systemd/system/managehost-egress.service` | Loads the rules at boot |
| `/etc/systemd/system/managehost-egress-dns.service` | The resolver |
