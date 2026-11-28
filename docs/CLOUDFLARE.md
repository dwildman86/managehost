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
| Zone | SSL and Certificates | Edit | Issue and revoke Origin CA certificates; Authenticated Origin Pulls |
| Zone | Cache Purge | Purge | The panel's *Purge cache* button |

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
2. **Hardens the zone.** It sets SSL mode to *Full (strict)*, turns on Always Use HTTPS and Automatic HTTPS Rewrites, and sets the minimum TLS version to 1.2.
3. **Enables Authenticated Origin Pulls** (zone-level, using Cloudflare's shared origin-pull certificate). Nginx then rejects any TLS connection that doesn't present it.
4. **Creates proxied DNS records:** `A` (and `AAAA`) for the site, plus a `CNAME` for `www` when selected. Their IDs are stored so that deleting the site removes exactly those records.
5. **Issues an Origin CA certificate.** An ECDSA P-256 key is generated on the server and only the CSR is sent to Cloudflare. The certificate covers the site's hostnames and is valid for 15 years. It's stored in `/etc/managehost/ssl/` (key mode 0600).

### Ownership rules

- A zone the panel already tracks can only be used by its owner (or an admin).
- A zone that exists in the Cloudflare account but isn't tracked (for example, added by hand) can only be claimed by an **admin**. This stops a customer from taking over DNS for a domain that belongs to the platform.
- Subdomain sites (`blog.example.com`) attach to the parent zone when the same customer owns it.

## Why Origin CA and not Let's Encrypt?

With every hostname proxied, Cloudflare terminates TLS for visitors using its edge certificates. The origin only needs a certificate Cloudflare trusts, and Origin CA certificates are:

- free and long-lived (15 years), so there are no renewal jobs to fail
- issued instantly through the API, with no HTTP-01 or DNS-01 challenge
- trusted **only** by Cloudflare, which together with Authenticated Origin Pulls and the firewall means the origin is unusable if Cloudflare is bypassed

The trade-off: a site must stay proxied (orange cloud). If you switch a site's record to *DNS only*, browsers will reject the origin certificate.
