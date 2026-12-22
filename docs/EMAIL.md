# Email (GhostParse)

GhostParse sends and receives email for WILDYE's customers. Its dashboard and operator console now live in the panel:

- **Email** (in the menu): a customer's own GhostParse account. Domains with their DNS records and **Check DNS now**,
  addresses (who may send and receive), receiving on or off per domain, API keys (shown once), where received mail
  goes (webhook, backup webhook, spam and virus handling, a test post and replacing the signing secret), **Phone**,
  the delivery log, suppressed addresses (bounced or marked as spam, with **Remove**) and DMARC reports. Admins see
  the same pages for any customer by choosing them at the top.
- **Email ops** (admins): platform health, sign-ups, accounts (link to a customer, billing, parent account and
  sub-accounts, the account's people with **Unlock**, **Reset two-step** and **Resend verification**, its SIP trunks
  with an operator off switch, suspend, pause sending, delete), clearing out unused accounts, errors, deliverability,
  status page incidents, protection and the operator log.

GhostParse keeps the API (`/v1`), inbound mail (MX), DNS records, MTA-STS and its status page. The panel calls
GhostParse's own dashboard and console APIs, so nothing is copied and there's one source of truth.

## Setting it up

1. Make a shared secret: `openssl rand -hex 32`.
2. On GhostParse, in `.env`, then restart it:

   ```
   MANAGEHOST_SECRET=<the secret>
   MANAGEHOST_ALLOWED_IPS=<this panel's public address>   # optional but recommended
   ```

3. In the panel's `/etc/managehost/config.php` (not `secrets.php`: that file is root only, and the panel's web
   pages are what sign these requests, so they must be able to read it):

   ```php
   'mail' => ['ghostparse' => ['api_url' => 'https://api.ghostparse.com', 'panel_secret' => '<the secret>']],
   ```

   If `config.php` already has a `'mail' =>` entry, add these inside it rather than a second one (a second replaces
   the first). The two files are merged, so alerts' `api_key` stays in `secrets.php`. `api_url` is probably set
   already for [alerts](ALERTS.md). **Email ops** appears in the admin menu once both are set.
4. Link the accounts that belong to customers: **Email ops → Accounts**, open the account, choose the customer under
   **ManageHost customer**. A customer sees **Email** in their menu once their account is linked. A customer has one
   GhostParse account, and an account belongs to one customer.
5. Clear out the rest (below).
6. When you're happy, set `DASHBOARD_URL=https://<this panel>` on GhostParse. Its old `/app` and `/ops` then send people
   here, and the old dashboard's API is switched off (sending, receiving and DNS carry on).

## Billing

ManageHost bills email customers itself (docs/BILLING.md): no charge by the email, and calls on their own SIP trunk (1p a
minute) and meetings of more than 6 people (12p a person-hour) by the minute. On each account ManageHost bills, use
**Email ops → the account → Billing → Bill from ManageHost**: GhostParse cancels the account's own subscription (invoiced
now), gives it the Business plan as "Billed by ManageHost", lifts its email allowance, lets its calls and large meetings
through, and reports their minutes to the panel. Do it for WILDYE's, the Scouts' and desk-cloud's accounts (desk-cloud's
covers every hosted Desk organisation). **Hand back to GhostParse billing** undoes it.

## Moving an account under another

**Email ops → the account → Parent account** puts an existing GhostParse account under another one (a reseller, such
as WILDYE), or back on its own. Nothing about its email changes: its domains, DKIM keys, addresses, webhooks, logs and
API keys stay with it, so there are no DNS or code changes and no gap in sending or receiving. From then on:

- it runs on its parent's plan and limits (one pool of call minutes, for example) and is billed through the parent;
- its own API keys carry on working. The parent's keys with the "accounts" permission can also act for it, with the
  `email-parser-account: <its account id>` header;
- the ManageHost customer linked to it still manages it under **Email**, and its calls and meetings are still billed
  to that customer.

The parent needs reseller features (the **Turn reseller features on** button on its page) and a plan: billed by
ManageHost, or a GhostParse plan. GhostParse refuses to move an account that is a reseller, looks after accounts of its
own, or still pays for its own GhostParse subscription (handing it to ManageHost billing first cancels that). Made a
standalone account again, an account taken from a parent billed by ManageHost stays billed by ManageHost. Each move is
recorded in both accounts' logs.

## Clearing out unused accounts

**Email ops → Clean up.** Tick the accounts to keep (linked accounts are ticked already; **Find** looks up others by
name, email or domain), then **See what would be deleted**. Kept accounts keep their sub-accounts too, so desk-cloud's
hosted Desk organisations stay as long as desk-cloud's own account is kept. Check the list, type `delete <n>`, and
confirm it's you.

Each account goes the way a customer's own deletion does: its Stripe subscription is cancelled, and its people,
domains, addresses, API keys and logs are removed. Nobody is emailed. If the number of accounts to delete has changed
since you looked (someone signed up), nothing happens and you're asked to look again. Accounts that can't be deleted
(for example one still holding sub-accounts) are listed afterwards.

Before running it, make sure these are kept: WILDYE's own account, GhostParse's, any customer's (the scout group), the
reseller account whose key desk-cloud uses (GhostParse's `HOSTED_DESK_ACCOUNT`; it holds the hosted Desk organisations), and the one whose API key
the panel uses to send alerts (`mail.ghostparse.api_key`). To stop more spam accounts, pause GhostParse sign-ups on
**Email ops → Overview**: new customers sign up through ManageHost.

## Security

- Every request is signed with HMAC-SHA256 over the time, a random nonce, the method, the path and the body.
  GhostParse refuses requests more than 5 minutes out and any signature it has seen before, and with
  `MANAGEHOST_ALLOWED_IPS` set, answers 404 to anywhere else.
- A customer's requests name their own linked account; they can't reach another account's domains or keys, and
  `?customer=` is ignored for anyone but admins.
- GhostParse records who did what as "ManageHost: <name> (WILDYE admin)" or "(customer #N)" in its logs, and the panel
  records each ops change in its own activity log.
- Deleting an account, the clean-up and removing a domain ask the person to confirm it's them first.

## Phone

**Email → Phone** is where a customer brings their own SIP trunk and numbers from any provider: add a trunk (the
provider's SIP server, username and password; TLS when GhostParse's voice server offers it), **Check** that it
registers, add the numbers that ring in Desk, and turn calls out on (the first time, they confirm their provider bills
them for calls). It also sets the monthly call-minute limit (2,000 by default; at the limit calls stop until next
month) and the monthly cap on meetings of more than 6 people (at the cap, meetings go back to 6 people), and shows
the latest calls. Minutes and large meetings are billed by the minute on the customer's ManageHost subscription (see
Billing above). An admin can turn any trunk off from the account's page in Email ops (abuse, a provider complaining),
and back on.

## Not here yet

GhostParse's parsers and inspector, routing rules and destinations, team members, storage settings and support
pages are still only in its old dashboard. Nobody here uses them today (clients don't get logins of their own), so
`DASHBOARD_URL` can be set once the people using the old dashboard have moved over; leave it unset until then.
