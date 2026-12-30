# Customer billing (Stripe)

The panel bills customers through **Stripe Billing**. Each customer has a plan and one subscription. The subscription holds the plan, a quantity for each add-on, and a metered price for burst server-hours. Fixed items are charged monthly in advance; burst hours are charged in arrears. Both arrive on one invoice, with 20% UK VAT. Customers pay by **Bacs Direct Debit** (cards as a fallback) and manage their payment details in Stripe's Customer Portal. The panel never sees bank or card details.

The prices and rules come from the pricing decision ("Customer pricing and billing for add-ons").

## What is billed

| Item | Price (ex-VAT) | How it's counted |
| --- | --- | --- |
| PHP App / Production / Scale / Critical plan | £69 / £195 / £595 / £1,650 a month | The customer's plan. Stable keys (`billing_plan`, Stripe `mh_plan_<key>`): `app`, `essential`, `production`, `critical`: since v0.69.0 `essential` is sold as Production and `production` as Scale; `mh billing sync-catalogue` renames the Stripe products |
| Autoscaling | £99 a month per site | Sites with autoscaling on (included on Critical) |
| Warm standby | £49 a month per site | Sites with autoscaling and a warm standby (Critical includes one) |
| Frequent backups | £29 a month per site | Sites on the frequent backup schedule |
| Extended retention | £19 a month per site | Sites with extended backup retention |
| Backup storage beyond 10 GB | £5 per 10 GB | Set by an admin |
| Extra staging environment | £35 each | Set by an admin |
| Load balancing | £25 per site | Set by an admin |
| Network file storage | £20 per 100 GB | Set by an admin |
| Burst server-hours | £0.15 an hour beyond the allowance | Measured: 200 hours a month included on Critical, 100 on Scale |
| Desk Essentials / Business | £4 / £8 a person a month | Each hosted Desk that's set up and not cancelled (docs/DESK-CLOUD.md, Selling Desk from the panel) |
| Desk extra storage | £2 per 100 GB | Chosen with each Desk |
| Calls | 1p a connected minute, in or out | Measured by GhostParse on the customer's own SIP trunk and numbers (Email, or a Desk Business organisation) |
| Meetings of more than 6 people | 12p a person-hour (0.2p a person-minute) | Measured by GhostParse's media server; up to 6 people are peer to peer and free |

**The site add-ons follow the sites' settings.** Whoever switches them on (the customer on their Billing page, or an admin on the site), the subscription is updated straight away, prorated. A deleted site stops being billed.

**Burst hours** are minutes each server that autoscaling *added* spends taking traffic. A site's own servers and warm standbys don't count. They are counted every minute on the control server, kept per site per day, and sent to a Stripe meter once a day. Stripe applies the plan's free hours and prices the rest. A site's maximum servers setting is the spend cap: billing never refuses a burst server mid-spike.

**Email isn't charged by the message.** Customers pay for it through their plan and hosted Desk (seats and storage);
GhostParse lifts its own email allowance for accounts ManageHost bills, and keeps its sending limits and abuse checks.

**Calls and meetings** are measured by GhostParse per account and day: the customer's own GhostParse account (Email),
and each of their hosted Desk organisations' (desk-cloud gives the panel each one's GhostParse account). Customers bring
their own SIP trunk and numbers; we don't supply numbers or charge for trunks. Meetings of up to 6 people go peer to peer
and cost nothing; beyond that they go through GhostParse's media server and every person-minute is billed, from the
first. Hourly, the control worker copies the last five days from GhostParse (`GET /ops/api/usage`) into `voice_usage`;
once a day is two days old (calls that end after midnight are in by then) it goes to the two Stripe meters, once, with
an identifier per account and day, and isn't changed again. GhostParse's own caps still apply: 2,000 call minutes a
month unless raised, 4 hours a call, 60 calls out an hour, and its large-meeting spending cap.

Both prices go on a customer's subscription once they have email or hosted Desk with us (and stay, so usage waiting to
be invoiced is never dropped). GhostParse only reports accounts handed to ManageHost for billing: **Email ops → the
account → Billing → Bill from ManageHost** (once for desk-cloud's account, which covers every hosted Desk organisation,
and once for each customer's own account). The hourly job logs any account GhostParse says isn't handed over.

**Minimum terms:** Critical runs for 12 months from the start of its subscription. The other plans are monthly. Customers can't cancel in the portal: cancellations go through us. An admin cancels at the end of a period, and before the end of a minimum term only with an explicit override. When the period ends, the customer's sites follow the cancellation timeline below.

**Engineer time** and other one-off charges are added to the next invoice from the Stripe dashboard.

## Customers' Billing page

With billing on, customers with panel access get a **Billing** page:

- their plan, the next invoice date, the minimum term, and what they pay each month (itemised, with VAT);
- **add-ons for each site**: warm standby, frequent backups and extended retention can be switched on or off. Each switch shows the new monthly price and the prorated amount for the rest of the period *before* the customer confirms (from Stripe's invoice preview). Autoscaling is shown as "ask us", because it needs servers and thresholds planned with the customer;
- burst server-hours this month, against the allowance, with the cost so far;
- with email or hosted Desk, call minutes and large-meeting person-hours this month (each Desk organisation and their own
  email separately), with the cost so far;
- invoices, with links to pay, view or download each one;
- **Set up payment** (Stripe Checkout) before the subscription exists, and **Payment details & invoices** (the Stripe Customer Portal) afterwards.

## Self-service sign-up

People can buy **PHP App**, **Production** or **Scale** online, with no call. Critical stays a conversation, because of its 12-month term and the autoscaling planned with each customer.

1. On the website they choose **Start now** on a plan. `start.php` sends them to the panel's `/signup?plan=…`.
2. They give their name, company, email and a password, and accept the terms (`legal.terms_url`). Nothing is created yet. We email a link to confirm the address, which works for 24 hours.
3. The link asks for one click (so a mail scanner opening it doesn't use it up). That confirms the address, and the sign-up waits for review: they see *we look at every new account before it's opened, usually within one working day*, and admins get an alert, *Sign-up to review*.
4. On **Customers → Sign-ups** (`/customers/signups`; the Customers page shows how many are waiting), an admin sees each request: name, company, email, plan, the network address and country, and anything worth a second look (declined before from this email or address, other emails from the same address this week, no company, or a company with a personal email address).
   - **Create account** makes their customer account with the plan chosen, closed until the first payment clears, and their Stripe customer. They're emailed a link to sign in with the password they chose and set up payment.
   - **Decline** emails them that we can't open an account online and to reply if they'd like to talk it through. Their password is forgotten; the request is kept 90 days so a repeat is flagged.

   With `billing.signup.review => false` there's no review: confirming the email makes the account and signs them in on their **Billing** page.
5. They press **Set up payment** and pay on Stripe Checkout. Until the first payment clears, the account is **closed**: they see only Billing and their own account settings, and every other page sends them back to Billing.
   - **Card:** the payment clears at once, and the account opens when they come back from Checkout.
   - **Bacs Direct Debit:** the account opens when the first collection clears (`invoice.paid`), usually a few working days later. A failed first payment leaves it closed and emails them, as with any failed payment.
6. When it opens they get a welcome email, and admins get an alert: *New customer: Company (Plan)*. Their sites go on the shared hosts, which grow by themselves (docs/KATAPULT.md, Shared hosting that grows).

On their customer page, admins see *Signed up online* with the date, and **Open now** for an account still waiting (for example, when they paid some other way).

**What stops abuse:**
- An admin approves every account before it exists (unless review is switched off).
- An address has to be confirmed before an account exists, so nobody can hold someone else's address. The form says the same thing whether or not the address already has an account (the email tells the owner to sign in instead), so it can't be used to find out who our customers are.
- Five sign-ups a day per network address (`billing.signup.per_ip_per_day`), three emails a day to one address, and a hidden field that bots fill in.
- Nobody gets servers until we've been paid. A card on the shared blocklist, or one stopped as fraud, keeps the account closed for an admin to look at.
- New accounts get `billing.signup.max_sites` sites (5) and `max_databases` (10). Change them per customer as usual.

**To switch it on:**
1. Billing must be working (below), and GhostParse set up for email (`mail.ghostparse.api_key` and `alerts.from`), which sends the confirmation and welcome emails.
2. Set `billing.signup.enabled => true` and `legal.terms_url`.
3. If the panel gate is on (`panel.allowed_ips` or Cloudflare Access), give customers their own address: set `panel.customer_host` (WILDYE uses `my.wildye.com`) and run `sudo mh panel-ssl` (docs/OPERATIONS.md, The customers' address). Sign-up, sign-in and every customer page work there from anywhere; admin pages and admin accounts don't. Links in customer emails and Stripe's return addresses use it.
4. On the website, set `PANEL_URL` to the customers' address (`https://my.wildye.com`), or the panel's if there's none, in the site's Environment tab. Until then, **Start now** opens the quote form.
5. Stripe webhooks need `invoice.paid` and `checkout.session.completed`, which the setup below already includes.

Unconfirmed sign-ups are kept for a week, then deleted. Ones waiting for review stay until an admin decides; decided ones are kept 90 days.

## Failed payments and cancellation

Stripe retries failed payments and emails the customer. The panel follows the timeline in the terms (clauses 6.4 and 7.7), emailing the customer at each step through GhostParse:

| Unpaid invoice | Cancelled | What happens |
| --- | --- | --- |
| Straight away | | A red banner on every page for the customer, and an email |
| 7 days | | A reminder email with the suspension date. Admins get an alert ("<customer> has an unpaid invoice") until it's paid |
| 14 days | End of the paid period | **Sites suspended** (visitors see a holding page; files, databases and backups are untouched). Warm standbys and frequent backups paused and credited. Hosted Desk read-only |
| 23 days | 23 days after the end | A **final notice** email with the deletion date |
| 30 days | 30 days after the end | A **final backup** of each site, then its sites and their databases are deleted. The final backups are kept for 90 days, then deleted |
| Paid, or subscribed again | | Sites suspended for non-payment come back, add-ons switch back on and are charged again from that day |

Safeguards:

- **Hold.** Tick *Hold* on the customer's edit page to stop the clock, for example while you're sorting out a disputed invoice. Untick it to carry on from where it was.
- Nothing is deleted less than 3 days after the final notice went out, even if the clock was held and restarted late.
- Each site needs a backup taken **after** the final notice before anything is deleted. Until then the panel keeps trying, and its log says it's waiting.
- Sites an admin suspended by hand stay suspended when the customer pays; only ones suspended for non-payment come back.
- Databases that don't belong to a site are left for an admin to deal with. So are servers of the customer's own (their sites on them follow the timeline; the servers aren't removed).
- Team members and admins are never affected; nor are customers without a Stripe subscription.

**Never paused:** the WAF, edge rules and other security features, backups already taken (extended retention is kept), and autoscaling while the site is live. An admin can resume paused add-ons by hand from the customer's page.

Settings (`billing.*`): `remind_after_days` (7), `suspend_after_days` (14), `final_warning_days` (7 before deletion), `delete_after_days` (30; 0 means sites are never deleted automatically), `final_backup_days` (90). The emails say the same numbers, so if you change them, change the terms too.

## Card fraud

When a card's bank tells Stripe Radar a hosting payment was fraud (an **early fraud warning**), the panel:

1. refunds the payment, which avoids the chargeback and its fee that usually follow;
2. blocks the card, by Stripe's card fingerprint, and removes it from the customer;
3. alerts the administrators and shows it on the customer's Billing card.

A **chargeback for fraud** does the same without the refund (a disputed payment can't be refunded). Other chargebacks, and payments Radar **holds for review**, are alerted only. A blocked card that comes back is removed: added through the portal, it's detached; used for a new subscription in Checkout, the payment is refunded as well.

**Sites keep running.** Cancelling the subscription is an admin's decision.

### Sharing a Stripe account with GhostParse

GhostParse bills through the same Stripe account, so both platforms receive every webhook. Each acts only on its own customers' payments. A Stripe customer is ours if it's linked to a panel customer, or carries `managehost_user_id` in its metadata (every customer the panel creates or links does). Everything else is GhostParse's, and the panel leaves it alone.

Blocked cards are shared both ways, so a stolen card is refused on both. Set the same secret on both (`openssl rand -hex 32`) and point each at the other:

```php
'billing' => [
    // …
    'blocklist' => [
        'secret' => '…',                                                   // CARD_BLOCKLIST_SECRET on GhostParse
        'peer_url' => 'https://<ghostparse domain>/v1/billing/blocked-cards',
    ],
],
```

On GhostParse, set `CARD_BLOCKLIST_PEER_URL=https://<panel domain>/hooks/blocked-cards`. That address stays reachable when the panel is limited to some IP addresses, like Stripe's webhook, because each request is signed: an HMAC-SHA256 of the body with a timestamp, refused after five minutes. Only the card's fingerprint and the reason are sent, never a customer.

If the other side doesn't answer, the change is kept and sent again every minute until it does, in order. A block GhostParse made can only be lifted on GhostParse (`npm run admin -- card:unblock <fingerprint>`), and one made here only here (`mh billing card-unblock`). With either setting empty, blocks stay on the platform that made them.

## Setting it up

1. **In Stripe** (start in test mode):
   - Turn on **Bacs Direct Debit** (Settings → Payment methods), and cards if you allow them.
   - Add your company name, address and **VAT number** to your account and invoice settings, so Stripe's invoices are valid VAT invoices.
   - Create a **restricted API key** with write access to: Customers, Products, Prices, Subscriptions, Invoices, Tax rates, Checkout Sessions, Customer portal, Billing meters, Meter events, Refunds and Payment methods, and read access to Charges and Payment intents. It needs nothing else, and no payouts. (Refunds, charges and payment methods are for [card fraud](#card-fraud).)
   - Add a **webhook endpoint** at `https://<panel domain>/hooks/stripe` for these events:
     - `checkout.session.completed`
     - `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`
     - `invoice.paid`, `invoice.payment_failed`
     - `radar.early_fraud_warning.created`, `charge.dispute.created`, `review.opened`, `payment_method.attached` (card fraud)

     Copy its signing secret.
2. **On the control server**, in `/etc/managehost/config.php`:
   ```php
   'billing' => [
       'enabled' => true,
       'stripe' => [
           'secret_key' => 'rk_live_…',     // the restricted key
           'webhook_secret' => 'whsec_…',
       ],
   ],
   ```
   The panel's web process reads these, because it shows price previews and opens Checkout and the portal. This is why the key should be a restricted one.
3. **Create the catalogue in Stripe:**
   ```bash
   mh billing sync-catalogue
   ```
   This creates a product and monthly GBP price for each plan and add-on (found again by lookup key, so it's safe to run any time). It also creates the burst meter with its three tiered prices, the 20% VAT rate and the Customer Portal configuration.
4. **For each customer,** open them in the panel → **Billing** → set their plan. This creates their Stripe customer. Then either:
   - the customer presses **Set up payment** on their Billing page, approves a Direct Debit in Stripe Checkout, and the subscription starts with everything they currently have; or
   - for a subscription you already made by hand in Stripe, paste its `sub_…` ID into **Link subscription**, then press **Update subscription** to bring its items in line.

### Commands

```bash
mh billing status              # catalogue IDs and each customer's plan, status and problems
mh billing sync <id|all>       # bring subscriptions in line with the panel now
mh billing report-usage        # send finished days' burst minutes, calls and meetings to Stripe now
mh billing sync-catalogue      # (re)create prices, meters, VAT rate and portal settings
mh billing card-list           # cards blocked for fraud (here and by GhostParse), and changes waiting to be sent
mh billing card-block <fingerprint> <reason>
mh billing card-unblock <fingerprint>
```

The control worker reports usage (burst hours, and calls and meetings from GhostParse), applies the 14-day pause, retries failed syncs and checks every subscription once a day, at 13 minutes past each hour.

### Settings

| Setting | Default | |
| --- | --- | --- |
| `billing.enabled` | `false` | Master switch |
| `billing.stripe.secret_key` / `webhook_secret` | — | Restricted key and webhook signing secret |
| `billing.vat_percent` | `20` | UK VAT on every price (UK companies only) |
| `billing.allow_cards` | `true` | Offer cards as well as Bacs in Checkout |
| `billing.alert_after_days` / `pause_after_days` | `7` / `14` | Admin alert, and pausing optional add-ons |
| `billing.email_failed_payments` | `true` | Email the customer when a payment fails |
| `billing.blocklist.secret` / `peer_url` | — | Share blocked cards with GhostParse (see [Card fraud](#card-fraud)) |
| `billing.signup.enabled` | `false` | Self-service sign-up at `/signup` (see [Self-service sign-up](#self-service-sign-up)) |
| `billing.signup.plans` | `['essential', 'production']` | Plans people can buy online |
| `billing.signup.max_sites` / `max_databases` | `5` / `10` | Limits for accounts made by signing up |
| `billing.signup.per_ip_per_day` | `5` | Sign-ups a day from one network address |
| `billing.signup.review` | `true` | An admin approves each confirmed sign-up before its account is made (Customers → Sign-ups) |
| `billing.prices.<key>` | — | Price review: e.g. `'warm_standby' => 5900`, `'plan_production' => 62500`, `'burst_per_minute' => '0.3'` |

**Price reviews** (twice a year): change `billing.prices`, then run `mh billing sync-catalogue`. A changed amount gets a new Stripe price that takes over the lookup key, and each subscription moves to it at its next sync (within a day, or straight away with `mh billing sync all`), prorated. Review add-ons, not plans.

## How it fits together

```
customer / admin switches an add-on ──▶ site setting saved ──▶ subscription items updated (prorated)
control worker, every minute ──▶ burst minutes per site per day
control worker, hourly ──▶ yesterday's minutes ──▶ Stripe meter event (one per site and day, idempotent)
Stripe ──▶ /hooks/stripe (signed) ──▶ subscription status, period, plan; payment failed / paid
```

- **Webhooks** are checked against the signing secret, with a 5-minute window against replays. Each event is applied once, and a failed one is retried by Stripe.
- **Items that aren't ours** (added by hand in the Stripe dashboard) are never changed by a sync.
- **Stripe being down** never blocks a setting: the change is saved, the admin sees a warning, and the sync is retried every hour.

## Checks before production use

The client follows Stripe's documented API (version `2025-03-31.basil`) and was tested against an in-memory fake, not against Stripe itself. Before charging real customers, run the whole flow in **test mode**:

1. `mh billing sync-catalogue`.
2. A test customer: set a plan, then **Set up payment** with the test Bacs account details from Stripe's testing documentation.
3. Switch an add-on on and off, and compare the preview with the next invoice.
4. Let a site autoscale, then check the meter's events the next day (`mh billing report-usage`).
5. A failed payment: use Stripe's test account that fails collection, and check the banner and the 7- and 14-day steps.
