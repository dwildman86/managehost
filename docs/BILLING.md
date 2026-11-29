# Customer billing (Stripe)

The panel bills customers through **Stripe Billing**. Each customer has a plan and one subscription. The subscription holds the plan, a quantity for each add-on, and a metered price for burst server-hours. Fixed items are charged monthly in advance; burst hours are charged in arrears. Both arrive on one invoice, with 20% UK VAT. Customers pay by **Bacs Direct Debit** (cards as a fallback) and manage their payment details in Stripe's Customer Portal. The panel never sees bank or card details.

The prices and rules come from the pricing decision ("Customer pricing and billing for add-ons").

## What is billed

| Item | Price (ex-VAT) | How it's counted |
| --- | --- | --- |
| Essential / Production / Critical plan | £195 / £595 / £1,650 a month | The customer's plan |
| Autoscaling | £99 a month per site | Sites with autoscaling on (included on Critical) |
| Warm standby | £49 a month per site | Sites with autoscaling and a warm standby (Critical includes one) |
| Frequent backups | £29 a month per site | Sites on the frequent backup schedule |
| Extended retention | £19 a month per site | Sites with extended backup retention |
| Backup storage beyond 10 GB | £5 per 10 GB | Set by an admin |
| Extra staging environment | £35 each | Set by an admin |
| Load balancing | £25 per site | Set by an admin |
| Additional dedicated server (8 GB) | £149 each | Set by an admin |
| Network file storage | £20 per 100 GB | Set by an admin |
| Burst server-hours | £0.15 an hour beyond the allowance | Measured: 200 hours a month included on Critical, 100 on Production |

**The site add-ons follow the sites' settings.** Whoever switches them on (the customer on their Billing page, or an admin on the site), the subscription is updated straight away, prorated. A deleted site stops being billed.

**Burst hours** are minutes each server that autoscaling *added* spends taking traffic. A site's own servers and warm standbys don't count. They are counted every minute on the control server, kept per site per day, and sent to a Stripe meter once a day. Stripe applies the plan's free hours and prices the rest. A site's maximum servers setting is the spend cap: billing never refuses a burst server mid-spike.

**Minimum terms:** Critical runs for 12 months from the start of its subscription. The other plans are monthly. Customers can't cancel in the portal: cancellations go through us. An admin cancels at the end of a period, and before the end of a minimum term only with an explicit override.

**Engineer time** and other one-off charges are added to the next invoice from the Stripe dashboard.

## Customers' Billing page

With billing on, customers with panel access get a **Billing** page:

- their plan, the next invoice date, the minimum term, and what they pay each month (itemised, with VAT);
- **add-ons for each site**: warm standby, frequent backups and extended retention can be switched on or off. Each switch shows the new monthly price and the prorated amount for the rest of the period *before* the customer confirms (from Stripe's invoice preview). Autoscaling is shown as "ask us", because it needs servers and thresholds planned with the customer;
- burst server-hours this month, against the allowance, with the cost so far;
- invoices, with links to pay, view or download each one;
- **Set up payment** (Stripe Checkout) before the subscription exists, and **Payment details & invoices** (the Stripe Customer Portal) afterwards.

## Failed payments

Stripe retries failed payments and emails the customer. In the panel:

| When | What happens |
| --- | --- |
| Straight away | A red banner on every page for the customer, and an email through GhostParse (if alerts are configured) |
| 7 days | An alert to administrators ("<customer> has an unpaid invoice") until it's paid |
| 14 days | **Warm standbys and frequent backups are paused**, and the subscription is credited for them |
| Paid | Paused add-ons switch back on by themselves, and are charged again from that day |

**Never paused:** the WAF, edge rules and other security features, daily backups, backups already taken (extended retention is kept), and autoscaling, because the site's availability depends on it. **Suspending a site is always an admin's decision.** An admin can also resume paused add-ons by hand from the customer's page.

## Setting it up

1. **In Stripe** (start in test mode):
   - Turn on **Bacs Direct Debit** (Settings → Payment methods), and cards if you allow them.
   - Add your company name, address and **VAT number** to your account and invoice settings, so Stripe's invoices are valid VAT invoices.
   - Create a **restricted API key** with write access to: Customers, Products, Prices, Subscriptions, Invoices, Tax rates, Checkout Sessions, Customer portal, Billing meters and Meter events. It needs nothing else: no refunds, payouts or charges.
   - Add a **webhook endpoint** at `https://<panel domain>/hooks/stripe` for these events:
     - `checkout.session.completed`
     - `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`
     - `invoice.paid`, `invoice.payment_failed`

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
mh billing report-usage        # send finished days' burst minutes to Stripe now
mh billing sync-catalogue      # (re)create prices, meter, VAT rate and portal settings
```

The control worker reports usage, applies the 14-day pause, retries failed syncs and checks every subscription once a day, at 13 minutes past each hour.

### Settings

| Setting | Default | |
| --- | --- | --- |
| `billing.enabled` | `false` | Master switch |
| `billing.stripe.secret_key` / `webhook_secret` | — | Restricted key and webhook signing secret |
| `billing.vat_percent` | `20` | UK VAT on every price (UK companies only) |
| `billing.allow_cards` | `true` | Offer cards as well as Bacs in Checkout |
| `billing.alert_after_days` / `pause_after_days` | `7` / `14` | Admin alert, and pausing optional add-ons |
| `billing.email_failed_payments` | `true` | Email the customer when a payment fails |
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
