# GhostParse Desk cloud

Hosted GhostParse Desk for many organisations on one site: `acme.desk.example.com`, `globex.desk.example.com`, and
organisations' own domains (`desk.acme.com`). It is Desk (the `webmail` repository) in hosted mode, with
**desk-cloud** (a private repository) deciding which organisation each address is, and holding sign-up, billing
(Stripe), the operator console and per-organisation backups. desk-cloud's README covers those; this page covers
what ManageHost sets up for it.

For one Desk for one organisation, use the plain [GhostParse Desk](DESK.md) preset instead.

## What the preset sets up

Choose **Application → GhostParse Desk cloud** on the site's **Deployments** tab, with the `webmail` repository.
On top of everything the [Desk preset](DESK.md#what-the-preset-sets-up) does (private paths, no-cache app shell,
the WAF's narrow exclusions):

| | |
| --- | --- |
| Addresses | The site answers for `*.{domain}`: one proxied wildcard DNS record, one Origin CA certificate covering `{domain}` and `*.{domain}`, and nginx's `server_name`. Switching an existing site to the preset re-issues its certificate and updates its DNS |
| Billing site | `billing.{domain}` is desk-cloud's own web app (`shared/desk-cloud/code/public`): every path is its `index.php`, except Stripe's webhook. Nothing else in that folder is served |
| Own domains | `customers.{domain}` (a proxied record) is the zone's Cloudflare for SaaS fallback origin; organisations' domains are added on the site's **Domains** tab (below) |
| desk-cloud | `~/shared/desk-cloud/`, the site's own and outside every release: the checkout in `code/`, `config.php`, `admin.php`, `platform.key` and the organisations' files (`orgs/`) |
| PHP | `DESK_HOSTED=~/shared/desk-cloud/code/resolver.php`, `DESK_CLOUD_CONFIG=~/shared/desk-cloud/config.php`, `DESK_CLOUD_DIR`, `DESK_UPDATES=git`. No `WEBMAIL_CONFIG`: each organisation's settings come from the registry |
| Scheduler | `php "$DESK_CLOUD_DIR/bin/desk-cloud" due` every minute: every organisation's `due.php`, the hourly billing sweep, and the nightly per-organisation backups |
| Edge and WAF | Stripe's signed webhook (`POST /stripe-webhook.php`) gets past Cloudflare's bot checks and the WAF, like GhostParse's deliveries |

## Setting it up

1. Create the site (`desk.example.com`) and a database for the registry, linked to the site. Each organisation
   gets a database of its own, made by desk-cloud with a MySQL account that may create databases and users
   (ask an administrator for one on the site's database server, `CREATE`, `CREATE USER`, `GRANT OPTION`).
2. Deployments: the `webmail` repository, **Application → GhostParse Desk cloud**, and deploy.
3. The site's **Console** (administrators), as the site user:
   ```
   git clone git@github.com:<you>/desk-cloud.git ~/shared/desk-cloud/code
   ```
   (a deploy key of its own for desk-cloud, added at GitHub). Update it later with `git -C ~/shared/desk-cloud/code pull`.
4. Settings in `~/shared/desk-cloud/`, from desk-cloud's `config/*.example.php`: `base_domain` is the site's domain,
   `webmail_dir` is `~/current`, `storage_root` is `~/shared/desk-cloud/orgs`, `key_file` is
   `~/shared/desk-cloud/platform.key` (from `desk-cloud key:new`), `billing.url` is `https://billing.{domain}/`.
   **Keep a copy of `platform.key` apart from the backups**: without it no organisation's secrets or backups open.
5. `php ~/shared/desk-cloud/code/bin/desk-cloud migrate`, then `billing:sync` once Stripe is set.
6. Stripe's webhook: `https://billing.{domain}/stripe-webhook.php`.

Everything runs as the site user, so `admin.php` (Stripe, GhostParse's reseller key, the MySQL account) is
readable by the PHP that serves Desk. Keep the site to Desk cloud alone, with the code lock and the WAF on.

## Organisations' own domains

On the site's **Domains** tab (administrators), with Cloudflare for SaaS:

1. **Add a domain** (`desk.acme.com`, with a note of whose it is). ManageHost adds it to the zone as a custom
   hostname, sets the zone's fallback origin to `customers.{domain}` the first time, and shows what the customer
   adds at their DNS host: a **CNAME** to `customers.{domain}`, and two **TXT** records Cloudflare checks
   (ownership, and its certificate).
2. The panel checks every couple of minutes (or **Check now**). Once Cloudflare has both the name and its
   certificate active, the domain is **Live**: every server serving the site answers for it.
3. Tell desk-cloud whose it is (`desk-cloud org:domain acme desk.acme.com`, or the console), and once it's Live,
   make it primary (`--primary`) so Desk links to it.

**Remove** takes it off Cloudflare and nginx. Deleting the site removes every one.

How it reaches the origin: Cloudflare sends the customer's name as SNI, which an Origin CA certificate can't cover
(Origin CA only signs names in your own zones). So a configuration rule (`managehost_saas_ssl`) sets SSL to
*Full* for names outside the site's domain; the zone's own names stay *Full (strict)*. The origin still only
answers Cloudflare: Authenticated Origin Pulls, and the WAF, apply to these requests as to any other.

Needs: Cloudflare for SaaS on the zone (Cloudflare dashboard → SSL/TLS → Custom Hostnames; the first 100 custom
hostnames are included), and the API token's **SSL and Certificates: Edit** and **Config Rules: Edit**
([CLOUDFLARE.md](CLOUDFLARE.md)). Up to `custom_hostnames.max_per_site` (1000) per site.

## Backups

ManageHost's own site backups keep the registry database and `~/shared/desk-cloud` (settings, key, files) as for
any site. desk-cloud adds a backup per organisation, nightly, encrypted with that organisation's own key, to the
S3-compatible bucket set in `admin.php` (`backup.s3`): one organisation can be put back as it was without touching
any other (`desk-cloud backup:restore`). Give it a bucket of its own, not ManageHost's backup bucket.
