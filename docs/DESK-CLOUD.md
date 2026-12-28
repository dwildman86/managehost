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
| Billing site | `billing.{domain}` is desk-cloud's own web app (`~/desk-cloud/code/public`), in desk-cloud's own PHP pool: every path is its `index.php`, except Stripe's webhook. Nothing else in that folder is served |
| Own domains | `customers.{domain}` (a proxied record) is the zone's Cloudflare for SaaS fallback origin; organisations' domains are added on the site's **Domains** tab (below) |
| Two accounts | The site's (`mh_siteN`) runs Desk; desk-cloud's (`mh_dcN`) runs the billing site, the platform's scheduler and `desk-cloud` console commands. Only desk-cloud's can read `admin.php` ([below](#two-accounts)) |
| desk-cloud | `~/desk-cloud/`, root's, outside every release: the code in `code/`, `config.php`, `admin.php`, `platform.key` (all put there from the site's **Desk cloud** tab) and the organisations' files (`orgs/`) |
| PHP | `DESK_HOSTED=~/desk-cloud/code/resolver.php`, `DESK_CLOUD_CONFIG=~/desk-cloud/config.php`, `DESK_CLOUD_DIR`, `DESK_UPDATES=git`. No `WEBMAIL_CONFIG`: each organisation's settings come from the registry |
| Scheduler | Every minute, two lines: `desk-cloud due --orgs` as the site (every organisation's `due.php`), and `desk-cloud due --platform` as desk-cloud (the hourly billing sweep, the nightly per-organisation backups and their checks, alerts to `mail.notify`), logged to `~/logs/desk-cloud.log` |
| Code lock | Switched on, and kept on: desk-cloud's account runs Desk's code when it sets organisations up |
| Edge and WAF | Stripe's signed webhook (`POST /stripe-webhook.php`) gets past Cloudflare's bot checks and the WAF, like GhostParse's deliveries |

## Setting it up

1. Create the site (`desk.example.com`). Desk cloud gives organisations addresses one level under it
   (`acme.desk.example.com`), which Cloudflare's free certificate covers only when the site's domain is a zone of its
   own: use a domain of its own (`deskexample.com`), not a subdomain of another site's domain.
2. Deployments: the `webmail` repository, **Application → GhostParse Desk cloud**, and deploy.
3. **Databases**: create the registry, linked to the site.
4. The site's **Desk cloud** tab (administrators):
   - **Database accounts**: choose the registry and **Create accounts**. On the registry's database server, its own
     user (read-write, for desk-cloud) gets a new password, and two accounts are made: `dc<site>_ro`, which can only
     read the registry (Desk finds organisations with it), and `dc<site>_admin`, which creates each organisation's
     database and user (`desk_o1`, `desk_o2` …: `CREATE USER`, and everything on `desk\_o%` with grant option, nothing
     else). `config.php`'s `reader` line (and `org_db`'s host) are filled in; the `db` and `mysql_admin` lines for
     `admin.php` are shown once. Pressing it again gives all three new passwords. desk-cloud 0.8.1 or later is needed
     (earlier versions grant in a way an account limited like this may not).
   - **Code**: desk-cloud's repository and branch, then add the deploy key shown there at the repository
     (read-only) and **Update code**. ManageHost fetches it onto every server serving the site, swaps it in whole
     and runs `desk-cloud migrate`. **Update code** again whenever desk-cloud changes.
   - **Settings**: `config.php` starts filled in with the paths ManageHost chose (`base_domain`, `key_file`,
     `storage_root`, `webmail_dir`, `billing.url`) and the reader from Database accounts. Paste `admin.php` from
     desk-cloud's `config/admin.example.php` with the two lines Database accounts showed, GhostParse's
     reseller key (**Email → API keys** for the reseller account, as an administrator, with *Manage sub-accounts*),
     Stripe, email and backups. The platform key is made the first time you save.
5. The site's **Console**: `desk-cloud migrate` (if the code came before the settings), then `desk-cloud billing:sync`
   once Stripe is set, and `desk-cloud console:link --as=you` for the operator console.
6. Stripe's webhook: `https://billing.{domain}/stripe-webhook.php`.

## Two accounts

Desk is the large part: it renders email from anyone, takes uploads and runs for every organisation's users. If
anything ever got into it, it mustn't find the keys that run the platform. So:

| | Site's account (`mh_siteN`) | desk-cloud's account (`mh_dcN`) |
| --- | --- | --- |
| Runs | Desk's PHP, every organisation's `due.php` | the billing site (its own PHP pool), `due --platform`, console commands starting `desk-cloud` |
| `config.php`, `platform.key`, `code/` | reads | reads |
| `admin.php` (Stripe, GhostParse's reseller key, the MySQL account that creates databases, backup storage) | **can't read** | reads |
| `orgs/` (organisations' files) | reads and writes | reads and writes (backups, restores) |
| Can change desk-cloud's code or settings | no | no (root's; changed only from the panel) |

`~/desk-cloud` sits directly in the site's home, which belongs to root, so the site's account can't move it aside
and put a folder of its own in its place. Desk's releases are read-only to the site (the code lock), so the
Desk code desk-cloud's account loads when it sets an organisation up can't have been changed by Desk either.

The panel keeps `admin.php` and the platform key sealed to its vault, like secret environment variables: it can
replace them but never shows them again. Each server gets them sealed to its own key.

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

desk-cloud backs each organisation up nightly, encrypted with that organisation's own key, to the S3-compatible
bucket set in `admin.php` (`backup.s3`): one organisation can be put back as it was without touching any other
(`desk-cloud backup:restore`). Each night it also checks a few organisations' newest backups (fetched, checksum
compared, opened and listed) without restoring anything. Give it a bucket of its own, not ManageHost's backup bucket.

ManageHost's own site backups cover the registry database (as for any site's database). `~/desk-cloud` isn't in
them: its code comes from its repository, its settings and platform key are kept (sealed) by the panel, and the
organisations' files are in desk-cloud's own backups.

## When a customer leaves with their email

Desk isn't a mailbox server, so another provider can't copy email out of it with IMAP. The customer's administrators
can download each mailbox's folders as .mbox files themselves (Desk → Settings → Export email), or you can write the
whole organisation out for them, on the desk-cloud server, as the platform account:

```
desk-cloud org:export-mail <slug> /var/tmp/<slug>-email             # every mailbox
desk-cloud org:export-mail <slug> /var/tmp/<slug>-email sales@…     # one
```

It writes `<address>/Inbox.mbox`, `Sent.mbox` and so on (empty folders are skipped), readable only by that account,
and notes it in the organisation's history (`org:show`) and in Desk's own list of exports. Hand the files over the
way you'd hand over a backup, then delete them. Google Workspace, Microsoft 365, Thunderbird and Apple Mail import
.mbox. This needs Desk 1.49.0 or newer. Terms 4.3 and 8.3 promise this export.

## Alerts

desk-cloud emails `mail.notify` when something needs looking at, once and then daily while it lasts, and again when
it's fixed: Desk's scheduled work not running (the site's scheduler) or failing for an organisation, a backup
failing, missing for more than 36 hours or not checking out, an organisation stuck setting up or restoring.
`desk-cloud health` on the Console lists the same.
A sign-up held for review (its name looks like someone else's brand, a bank or a sign-in page) is on it too, until
someone approves or rejects it on the operator console's **Sign-ups** page.

## Limits and load

Each organisation's plan limits its sending (an hour, a day, people per email) and its signed-in requests a minute,
so one can't slow the others down or harm the reputation they share (desk-cloud's README, Limits; `desk-cloud
org:limits` or the console changes one organisation's). Desk 1.48.0 or newer enforces them.

ManageHost installs PHP's **APCu** on every server (the addresses' answers are shared by every PHP worker, and the
request limit is exact across them) and raises **MySQL's table caches** (`table_open_cache` 16000,
`table_definition_cache` 8000, `thread_cache_size` 64): every organisation has its own database of ~60 tables, and
MySQL's defaults run out at a few dozen organisations; this is done on every database server. Updates raise them on
existing servers (never lowering a larger value). Measured on 4 CPUs with 40 organisations (desk-cloud's
`docs/LOAD-TEST.md`): about 2,400 Desk pages and 450–500 signed-in requests a second, signed-in requests twice as
fast with the larger caches, and pages half as fast again with APCu. For more organisations, raise the caches (about
60 table definitions per organisation) and add servers to the site before the database.

## Selling Desk from the panel

Customers buy hosted Desk in the panel (**Desk** in the menu), and pay for it on their ManageHost invoice. The panel
asks desk-cloud to make and run each organisation over desk-cloud's API (its README, Sold through ManageHost), and
keeps what it bills in `desk_orgs`.

**Set up:**

1. On the desk-cloud site, `desk-cloud api:secret` (the site's Console tab) prints a secret. Add it to desk-cloud's
   `admin.php` on its Desk cloud tab: `'managehost' => ['secret' => '…', 'allow_ips' => '<control server address>']`,
   and save (it's sent to every server).
2. In `/etc/managehost/config.php`:
   ```php
   'desk' => [
       'api_url' => 'https://billing.desk.example.com/',   // desk-cloud's billing site
       'api_secret' => '…',                                // the same secret
       'base_domain' => 'desk.example.com',                // shown on the order form
   ],
   ```
3. `mh billing sync-catalogue` adds Desk's prices to Stripe.

**What customers do** (Desk → Get Desk): choose the organisation's name and address, Essentials or Business, how
many people and any extra storage, and who runs it. Setting it up takes a few seconds; the first administrator's
password is shown once. From the Desk's page they change the plan, people or storage (never fewer people than use
it: desk-cloud checks), open Desk, or cancel it. Desk's own **Settings → Billing** brings its administrators back
to that page. Admins see every customer's Desks under Desk, buy one for a customer (from the customer's page), and
can confirm a name that looks like another brand's.

**Billing:** each Desk is an item on the customer's subscription, per person, from the moment it's set up:

| Item | Price (ex-VAT) |
| --- | --- |
| Desk Essentials | £4 a person a month: email, calendar, contacts, tickets, files, data requests; 10 GB a person |
| Desk Business | £8 a person a month: everything, with meetings, calls, e-signatures and Stripe; 50 GB a person |
| Desk extra storage | £2 a month per 100 GB |
| Calls (Business) | 1p a connected minute, on the customer's own SIP trunk and numbers |
| Meetings of more than 6 (Business) | 12p a person-hour; up to 6 people are free (peer to peer) |

Calls and large meetings are measured by GhostParse for each organisation's GhostParse account (desk-cloud's API gives
it as `ghostparse_account_id`) and billed by the minute, in arrears (docs/BILLING.md, Calls and meetings): hand
desk-cloud's GhostParse account to ManageHost once, under Email ops. Changes are prorated, like the site add-ons. Buying needs a subscription that's being paid (with billing on); with
billing off, the panel sets Desks up and you invoice them yourself. Prices change with `billing.prices.desk_essentials`,
`desk_business` and `desk_storage`, then `mh billing sync-catalogue`.

**When payments fall behind**, Desk follows the customer's account:

| ManageHost | Desk |
| --- | --- |
| A payment fails | past due: everything works, Desk's administrators see a warning |
| Add-ons paused (14 days unpaid) | read-only: signing in, reading and downloading work; sending and changes wait |
| Paid | active again, by itself |
| Subscription ended | cancelled (read-only), listed in desk-cloud for deletion after 30 days |

A cancelled Desk stops being billed straight away and can be reopened until desk-cloud's operator deletes it
(`desk-cloud org:delete`, after `billing.delete_after_days`). If desk-cloud doesn't answer when a state changes, the
change is kept and sent again every minute by the control server (shown on the Desk's page to admins).

Desks that customers buy here never use desk-cloud's own Stripe checkout or trial; organisations that signed up
directly with desk-cloud carry on as before, and the panel can't see or change them.
