<?php
declare(strict_types=1);

namespace ManageHost\Billing;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * Customer billing through Stripe Billing.
 *
 * Each customer has one subscription: their plan, a quantity for each add-on,
 * and a metered price for burst server-minutes. The panel works out what a
 * customer should be paying for from their plan, their sites' settings and the
 * extras an admin has set, and keeps the subscription's items in step,
 * prorated. Burst minutes are counted every minute and sent to a Stripe meter
 * once a day. Stripe's webhooks tell the panel about payments.
 *
 * Billing never switches off a security feature, and never refuses a burst
 * server mid-spike: a site's maximum servers setting is the spend cap.
 */
final class Billing
{
    /** Add-ons switched off after this many days of non-payment (never security, never data). */
    public const PAUSABLE = ['warm_standby', 'frequent_backups'];

    private ?StripeClient $stripe;

    public function __construct(private readonly Database $db, ?StripeClient $stripe = null, private readonly ?CardBlocklist $cards = null, private readonly ?Signup $signups = null)
    {
        $this->stripe = $stripe;
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('billing.enabled', false) && StripeClient::configured();
    }

    public function stripe(): StripeClient
    {
        return $this->stripe ??= StripeClient::fromConfig();
    }

    // ------------------------------------------------------------ catalogue

    public function catalogueId(string $name): ?string
    {
        $id = $this->db->scalar('SELECT stripe_id FROM billing_catalogue WHERE name = ?', [$name]);
        return $id !== null ? (string) $id : null;
    }

    private function remember(string $name, string $stripeId, ?string $amount = null): void
    {
        $this->db->query(
            'INSERT INTO billing_catalogue (name, stripe_id, amount, updated_at) VALUES (?, ?, ?, UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE stripe_id = VALUES(stripe_id), amount = VALUES(amount), updated_at = VALUES(updated_at)',
            [$name, $stripeId, $amount],
        );
    }

    /**
     * Create or update everything in Stripe the panel sells with: a product and
     * monthly GBP price per plan and add-on (found by lookup key, so it is safe
     * to run again), the burst meter and its three tiered prices, the 20% VAT
     * rate and the Customer Portal configuration. A changed amount gets a new
     * price that takes over the lookup key; existing subscriptions move to it
     * at their next sync.
     * @return list<string> what was done
     */
    public function syncCatalogue(): array
    {
        $s = $this->stripe();
        $log = [];
        $existing = [];
        $keys = array_keys(Catalogue::fixedPrices());
        $keys = [...$keys, 'mh_burst_critical', 'mh_burst_production', 'mh_burst_essential', Catalogue::CALLS_KEY, Catalogue::MEETINGS_KEY];
        foreach (array_chunk($keys, 10) as $chunk) {
            foreach ((array) ($s->get('/v1/prices', ['lookup_keys' => $chunk, 'active' => 'true', 'limit' => 100, 'expand' => ['data.product']])['data'] ?? []) as $p) {
                $existing[(string) $p['lookup_key']] = $p;
            }
        }

        foreach (Catalogue::fixedPrices() as $key => $def) {
            $price = $existing[$key] ?? null;
            // A renamed plan or add-on: the product keeps its prices and takes the new name (invoices, the portal).
            if ($price !== null && is_array($price['product']) && isset($price['product']['name']) && $price['product']['name'] !== $def['name']) {
                $s->post('/v1/products/' . $price['product']['id'], ['name' => $def['name']], 'mh-product-name-' . $key . '-' . md5($def['name']));
                $log[] = "renamed {$key} to {$def['name']}";
            }
            if ($price !== null && (int) $price['unit_amount'] === $def['amount'] && ($price['currency'] ?? '') === 'gbp') {
                $this->remember($key, (string) $price['id'], (string) $def['amount']);
                continue;
            }
            $product = $price !== null ? (string) (is_array($price['product']) ? $price['product']['id'] : $price['product']) : $this->product($key, $def['name']);
            $new = $s->post('/v1/prices', [
                'product' => $product, 'currency' => 'gbp', 'unit_amount' => $def['amount'],
                'recurring' => ['interval' => 'month', 'usage_type' => 'licensed'],
                'tax_behavior' => 'exclusive', 'lookup_key' => $key, 'transfer_lookup_key' => $price !== null,
                'metadata' => ['managehost' => $key],
            ], 'mh-price-' . $key . '-' . $def['amount']);
            $this->remember($key, (string) $new['id'], (string) $def['amount']);
            $log[] = ($price !== null ? 'repriced ' : 'created ') . "{$key} at " . Catalogue::money($def['amount']) . '/month';
        }

        $meter = $this->catalogueId('meter');
        if ($meter === null) {
            foreach ((array) ($s->get('/v1/billing/meters', ['status' => 'active', 'limit' => 100])['data'] ?? []) as $m) {
                if (($m['event_name'] ?? '') === Catalogue::METER_EVENT) {
                    $meter = (string) $m['id'];
                }
            }
            if ($meter === null) {
                $meter = (string) $s->post('/v1/billing/meters', [
                    'display_name' => 'Burst server-minutes', 'event_name' => Catalogue::METER_EVENT,
                    'default_aggregation' => ['formula' => 'sum'],
                    'customer_mapping' => ['type' => 'by_id', 'event_payload_key' => 'stripe_customer_id'],
                    'value_settings' => ['event_payload_key' => 'value'],
                ], 'mh-meter')['id'];
                $log[] = 'created the burst meter';
            }
            $this->remember('meter', $meter);
        }

        $rate = Catalogue::burstPencePerMinute();
        foreach (['critical', 'production', 'essential'] as $plan) {
            $key = Catalogue::burstKey($plan);
            $free = Catalogue::BURST_INCLUDED_MINUTES[$plan];
            $amount = "{$free}+{$rate}";
            $price = $existing[$key] ?? null;
            if ($price !== null && ($price['metadata']['managehost_tiers'] ?? '') === $amount) {
                $this->remember($key, (string) $price['id'], $amount);
                continue;
            }
            $product = $price !== null ? (string) (is_array($price['product']) ? $price['product']['id'] : $price['product']) : $this->product($key, 'Burst server-hours (' . Catalogue::PLANS[$plan]['name'] . ')');
            $tiers = $free > 0
                ? [['up_to' => $free, 'unit_amount' => 0], ['up_to' => 'inf', 'unit_amount_decimal' => $rate]]
                : [['up_to' => 'inf', 'unit_amount_decimal' => $rate]];
            $params = [
                'product' => $product, 'currency' => 'gbp', 'tax_behavior' => 'exclusive',
                'recurring' => ['interval' => 'month', 'usage_type' => 'metered', 'meter' => $meter],
                'lookup_key' => $key, 'transfer_lookup_key' => $price !== null,
                'metadata' => ['managehost' => $key, 'managehost_tiers' => $amount],
            ];
            if (count($tiers) > 1) {
                $params += ['billing_scheme' => 'tiered', 'tiers_mode' => 'graduated', 'tiers' => $tiers];
            } else {
                $params['unit_amount_decimal'] = $rate;
            }
            $new = $s->post('/v1/prices', $params, 'mh-price-' . $key . '-' . md5($amount . $meter));
            $this->remember($key, (string) $new['id'], $amount);
            $log[] = "created {$key} (" . ($free / 60) . " hours included, then {$rate}p a minute)";
        }

        // Calls and large meetings: a meter each, and one price each, from the first minute.
        foreach ([
            [Catalogue::CALLS_KEY, Catalogue::CALLS_METER_EVENT, 'Call minutes (your own SIP trunk)', Catalogue::callsPencePerMinute(), 'Calls, a minute'],
            [Catalogue::MEETINGS_KEY, Catalogue::MEETINGS_METER_EVENT, 'Meetings of more than 6 people (person-minutes)', Catalogue::meetingPencePerMinute(), 'Large meetings, a person-minute'],
        ] as [$key, $event, $meterName, $rate, $productName]) {
            $meterId = $this->catalogueId("meter:{$key}");
            if ($meterId === null) {
                foreach ((array) ($s->get('/v1/billing/meters', ['status' => 'active', 'limit' => 100])['data'] ?? []) as $m) {
                    if (($m['event_name'] ?? '') === $event) {
                        $meterId = (string) $m['id'];
                    }
                }
                if ($meterId === null) {
                    $meterId = (string) $s->post('/v1/billing/meters', [
                        'display_name' => $meterName, 'event_name' => $event,
                        'default_aggregation' => ['formula' => 'sum'],
                        'customer_mapping' => ['type' => 'by_id', 'event_payload_key' => 'stripe_customer_id'],
                        'value_settings' => ['event_payload_key' => 'value'],
                    ], "mh-meter-{$key}")['id'];
                    $log[] = "created the {$key} meter";
                }
                $this->remember("meter:{$key}", $meterId);
            }
            $price = $existing[$key] ?? null;
            if ($price !== null && ($price['metadata']['managehost_rate'] ?? '') === $rate) {
                $this->remember($key, (string) $price['id'], $rate);
                continue;
            }
            $product = $price !== null ? (string) (is_array($price['product']) ? $price['product']['id'] : $price['product']) : $this->product($key, $productName);
            $new = $s->post('/v1/prices', [
                'product' => $product, 'currency' => 'gbp', 'tax_behavior' => 'exclusive', 'unit_amount_decimal' => $rate,
                'recurring' => ['interval' => 'month', 'usage_type' => 'metered', 'meter' => $meterId],
                'lookup_key' => $key, 'transfer_lookup_key' => $price !== null,
                'metadata' => ['managehost' => $key, 'managehost_rate' => $rate],
            ], 'mh-price-' . $key . '-' . md5($rate . $meterId));
            $this->remember($key, (string) $new['id'], $rate);
            $log[] = ($price !== null ? 'repriced ' : 'created ') . "{$key} at {$rate}p";
        }

        $vat = Catalogue::vatRate();
        $tax = $this->catalogueId('tax_rate');
        $amount = (string) $vat;
        if ($tax === null || $this->db->scalar("SELECT amount FROM billing_catalogue WHERE name = 'tax_rate'") !== $amount) {
            $tax = null;
            foreach ((array) ($s->get('/v1/tax_rates', ['active' => 'true', 'limit' => 100])['data'] ?? []) as $t) {
                if (($t['metadata']['managehost'] ?? '') === 'vat' && (float) $t['percentage'] === $vat && !$t['inclusive']) {
                    $tax = (string) $t['id'];
                }
            }
            if ($tax === null) {
                $tax = (string) $s->post('/v1/tax_rates', [
                    'display_name' => 'VAT', 'percentage' => $amount, 'inclusive' => false,
                    'country' => 'GB', 'jurisdiction' => 'United Kingdom', 'tax_type' => 'vat',
                    'metadata' => ['managehost' => 'vat'],
                ], 'mh-vat-' . $amount)['id'];
                $log[] = "created the {$amount}% VAT rate";
            }
            $this->remember('tax_rate', $tax, $amount);
        }

        $portal = [
            'business_profile' => ['headline' => (string) Config::get('billing.portal_headline', 'Manage your payment details and invoices')],
            'features' => [
                'customer_update' => ['enabled' => true, 'allowed_updates' => ['email', 'address', 'name', 'tax_id']],
                'invoice_history' => ['enabled' => true],
                'payment_method_update' => ['enabled' => true],
                'subscription_cancel' => ['enabled' => false],   // cancellations go through us (minimum terms, notice)
            ],
            'default_return_url' => self::panelUrl('/billing'),
        ];
        $config = $this->catalogueId('portal');
        if ($config !== null) {
            $s->post("/v1/billing_portal/configurations/{$config}", $portal);
        } else {
            $config = (string) $s->post('/v1/billing_portal/configurations', $portal, 'mh-portal')['id'];
            $this->remember('portal', $config);
            $log[] = 'created the Customer Portal configuration';
        }
        return $log ?: ['the catalogue is up to date'];
    }

    private function product(string $key, string $name): string
    {
        return (string) $this->stripe()->post('/v1/products', ['name' => $name, 'metadata' => ['managehost' => $key], 'tax_code' => 'txcd_10000000'], 'mh-product-' . $key)['id'];
    }

    // ------------------------------------------------------------ customers

    /** @return array<string, mixed>|null */
    public function user(int $id): ?array
    {
        return $this->db->first("SELECT * FROM users WHERE id = ? AND role = 'customer'", [$id]);
    }

    /** @return list<array<string, mixed>> */
    public function sites(int $userId): array
    {
        return $this->db->all("SELECT * FROM sites WHERE user_id = ? AND environment <> 'restore_test' ORDER BY domain", [$userId]);
    }

    /** @return array<string, int> */
    public function extras(int $userId): array
    {
        $out = [];
        foreach ($this->db->all('SELECT addon, quantity FROM billing_extras WHERE user_id = ?', [$userId]) as $r) {
            $out[(string) $r['addon']] = (int) $r['quantity'];
        }
        return $out;
    }

    /** @param array<string, mixed> $user @return array<string, int> */
    public function quantities(array $user, ?array $sites = null): array
    {
        if (empty($user['billing_plan'])) {
            return [];
        }
        return Catalogue::quantities((string) $user['billing_plan'], $sites ?? $this->sites((int) $user['id']), $this->extras((int) $user['id']),
            \ManageHost\Desk\HostedDesk::quantities($this->db, (int) $user['id']));
    }

    /**
     * Set a customer's plan, creating their Stripe customer if they don't have
     * one. With a subscription, the plan item is swapped (prorated).
     * @param array<string, mixed> $user
     */
    public function setPlan(array $user, string $plan): void
    {
        if (!isset(Catalogue::PLANS[$plan])) {
            throw new ValidationException(['plan' => 'Choose a plan.']);
        }
        $user = $this->ensureCustomer($user);
        $this->db->update('users', ['billing_plan' => $plan], 'id = ?', [$user['id']]);
        $user['billing_plan'] = $plan;
        if ($plan === 'critical' && empty($user['billing_term_ends_at']) && !empty($user['stripe_subscription_id'])) {
            $this->db->update('users', ['billing_term_ends_at' => gmdate('Y-m-d', strtotime('+12 months'))], 'id = ?', [$user['id']]);
        }
        if (!empty($user['stripe_subscription_id'])) {
            $this->sync($user);
        }
    }

    /**
     * The customer's Stripe customer, made the first time it's needed.
     * @param array<string, mixed> $user
     * @return array<string, mixed> $user with stripe_customer_id set
     */
    public function ensureCustomer(array $user): array
    {
        if (!empty($user['stripe_customer_id'])) {
            return $user;
        }
        $customer = $this->stripe()->post('/v1/customers', [
            'name' => (string) ($user['company'] ?: $user['name']),
            'email' => (string) $user['email'],
            'preferred_locales' => ['en-GB'],
            'metadata' => ['managehost_user_id' => (string) $user['id']],
        ], 'mh-customer-' . $user['id']);
        $this->db->update('users', ['stripe_customer_id' => (string) $customer['id']], 'id = ?', [$user['id']]);
        $user['stripe_customer_id'] = (string) $customer['id'];
        return $user;
    }

    /** @param array<string, int> $quantities */
    public function setExtras(int $userId, array $quantities): void
    {
        foreach (Catalogue::ADDONS as $addon => $def) {
            if ($def['site'] || !array_key_exists($addon, $quantities)) {
                continue;
            }
            $n = max(0, min(999, (int) $quantities[$addon]));
            if ($n === 0) {
                $this->db->query('DELETE FROM billing_extras WHERE user_id = ? AND addon = ?', [$userId, $addon]);
            } else {
                $this->db->query(
                    'INSERT INTO billing_extras (user_id, addon, quantity, updated_at) VALUES (?, ?, ?, UTC_TIMESTAMP())
                     ON DUPLICATE KEY UPDATE quantity = VALUES(quantity), updated_at = VALUES(updated_at)',
                    [$userId, $addon, $n],
                );
            }
        }
    }

    /**
     * A Stripe Checkout page where the customer sets up Bacs Direct Debit (or a
     * card) and their subscription starts, with everything they have now.
     * @param array<string, mixed> $user
     */
    public function checkoutUrl(array $user): string
    {
        if (empty($user['billing_plan'])) {
            throw new ValidationException(['billing' => 'Your plan hasn\'t been set up yet. Please contact us.']);
        }
        // A sign-up whose Stripe customer couldn't be made when they confirmed their email.
        $user = $this->ensureCustomer($user);
        if (!empty($user['stripe_subscription_id']) && !in_array($user['billing_status'], ['canceled', 'incomplete_expired'], true)) {
            throw new ValidationException(['billing' => 'You already have a subscription.']);
        }
        $tax = $this->catalogueId('tax_rate');
        $items = [];
        foreach ($this->quantities($user) as $key => $n) {
            $items[] = ['price' => $this->priceId($key), 'quantity' => $n, 'tax_rates' => $tax ? [$tax] : null];
        }
        foreach ($this->meteredKeys($user) as $key) {
            $items[] = ['price' => $this->priceId($key), 'tax_rates' => $tax ? [$tax] : null];
        }
        $methods = ['bacs_debit'];
        if (Config::get('billing.allow_cards', true)) {
            $methods[] = 'card';
        }
        $session = $this->stripe()->post('/v1/checkout/sessions', [
            'mode' => 'subscription',
            'customer' => (string) $user['stripe_customer_id'],
            'client_reference_id' => (string) $user['id'],
            'line_items' => $items,
            'payment_method_types' => $methods,
            'billing_address_collection' => 'required',
            'customer_update' => ['address' => 'auto', 'name' => 'auto'],
            'tax_id_collection' => ['enabled' => true],
            'locale' => 'en-GB',
            'subscription_data' => ['metadata' => ['managehost_user_id' => (string) $user['id']]],
            'success_url' => self::panelUrl('/billing?checkout=done'),
            'cancel_url' => self::panelUrl('/billing'),
        ]);
        return (string) $session['url'];
    }

    /** Stripe's Customer Portal: payment details, billing address, invoices. @param array<string, mixed> $user */
    public function portalUrl(array $user): string
    {
        if (empty($user['stripe_customer_id'])) {
            throw new ValidationException(['billing' => 'There is no billing account yet.']);
        }
        return (string) $this->stripe()->post('/v1/billing_portal/sessions', [
            'customer' => (string) $user['stripe_customer_id'],
            'return_url' => self::panelUrl('/billing'),
            'configuration' => $this->catalogueId('portal'),
        ])['url'];
    }

    /** @param array<string, mixed> $user @return list<array<string, mixed>> the last invoices, newest first */
    public function invoices(array $user, int $limit = 12): array
    {
        if (empty($user['stripe_customer_id'])) {
            return [];
        }
        return array_values((array) ($this->stripe()->get('/v1/invoices', ['customer' => (string) $user['stripe_customer_id'], 'limit' => $limit])['data'] ?? []));
    }

    /**
     * Take over a subscription made by hand in Stripe (stage 1 customers). It
     * must belong to the customer's Stripe customer, or set it.
     * @param array<string, mixed> $user
     */
    public function adopt(array $user, string $subscriptionId): void
    {
        if (!preg_match('/^sub_[A-Za-z0-9]+$/D', $subscriptionId)) {
            throw new ValidationException(['subscription' => 'A Stripe subscription ID starts with sub_.']);
        }
        $sub = $this->stripe()->get("/v1/subscriptions/{$subscriptionId}");
        $customer = (string) $sub['customer'];
        if (!empty($user['stripe_customer_id']) && $user['stripe_customer_id'] !== $customer) {
            throw new ValidationException(['subscription' => 'That subscription belongs to a different Stripe customer.']);
        }
        $other = $this->db->scalar('SELECT id FROM users WHERE stripe_customer_id = ? AND id <> ?', [$customer, $user['id']]);
        if ($other) {
            throw new ValidationException(['subscription' => 'That Stripe customer is linked to another panel customer.']);
        }
        $this->db->update('users', ['stripe_customer_id' => $customer, 'stripe_subscription_id' => $subscriptionId], 'id = ?', [$user['id']]);
        // Marked as ours, so GhostParse (same Stripe account) leaves its fraud events to us.
        $this->stripe()->post("/v1/customers/{$customer}", ['metadata' => ['managehost_user_id' => (string) $user['id']]]);
        $this->applySubscription($sub);
    }

    /**
     * Cancel at the end of the current period. Before the end of a minimum term
     * only with $override (an admin agreeing an early exit).
     * @param array<string, mixed> $user
     */
    public function cancel(array $user, bool $override = false): void
    {
        if (empty($user['stripe_subscription_id'])) {
            throw new ValidationException(['cancel' => 'There is no subscription to cancel.']);
        }
        if (!$override && !empty($user['billing_term_ends_at']) && $user['billing_term_ends_at'] > gmdate('Y-m-d')) {
            throw new ValidationException(['cancel' => 'The minimum term runs until ' . $user['billing_term_ends_at'] . '. Tick "end the term early" to cancel anyway.']);
        }
        $sub = $this->stripe()->post("/v1/subscriptions/{$user['stripe_subscription_id']}", ['cancel_at_period_end' => true]);
        $this->applySubscription($sub);
    }

    // ------------------------------------------------------------ keeping Stripe in step

    /**
     * The metered prices on a customer's subscription: their plan's burst hours, and calls and large meetings once they
     * have email or hosted Desk with us (and the catalogue has them: `mh billing sync-catalogue`).
     * @param array<string, mixed> $user
     * @return list<string>
     */
    public function meteredKeys(array $user): array
    {
        $keys = [Catalogue::burstKey((string) $user['billing_plan'])];
        if (CallsUsage::applies($this->db, (int) $user['id']) && $this->catalogueId(Catalogue::CALLS_KEY) !== null && $this->catalogueId(Catalogue::MEETINGS_KEY) !== null) {
            array_push($keys, Catalogue::CALLS_KEY, Catalogue::MEETINGS_KEY);
        }
        return $keys;
    }

    private function priceId(string $key): string
    {
        return $this->catalogueId($key) ?? throw new StripeException("No Stripe price for {$key}: run `mh billing sync-catalogue` on the control server");
    }

    /**
     * The item changes that take a subscription to $desired (quantities by
     * lookup key, plus the plan's burst price). Items that aren't ours (added by
     * hand in Stripe) are left alone.
     * @param array<string, mixed> $sub
     * @param array<string, int> $desired
     * @return list<array<string, mixed>>
     */
    public function itemChanges(array $sub, array $desired, string $plan, array $metered = []): array
    {
        $current = [];
        foreach ((array) ($sub['items']['data'] ?? []) as $item) {
            $key = $this->priceKey((array) ($item['price'] ?? []));
            if (!str_starts_with($key, 'mh_')) {
                continue;
            }
            $current[$key] = $item;
        }
        $meteredKeys = array_values(array_unique([Catalogue::burstKey($plan), ...$metered]));
        $changes = [];
        foreach ($desired + array_fill_keys($meteredKeys, 0) as $key => $n) {
            $item = $current[$key] ?? null;
            $isMetered = in_array($key, $meteredKeys, true);
            if ($item === null) {
                $changes[] = $isMetered ? ['price' => $this->priceId($key)] : ['price' => $this->priceId($key), 'quantity' => $n];
                continue;
            }
            $priceNow = (string) ($item['price']['id'] ?? '');
            $want = $this->catalogueId($key);
            if ($want !== null && $want !== $priceNow) {
                // Repriced in a price review: move the item to the current price.
                $changes[] = $isMetered ? ['id' => $item['id'], 'price' => $want] : ['id' => $item['id'], 'price' => $want, 'quantity' => $n];
            } elseif (!$isMetered && (int) ($item['quantity'] ?? 0) !== $n) {
                $changes[] = ['id' => $item['id'], 'quantity' => $n];
            }
        }
        foreach ($current as $key => $item) {
            // A metered price stays once it's there: removing it could drop usage not yet invoiced.
            if (!array_key_exists($key, $desired) && !in_array($key, $meteredKeys, true) && !in_array($key, [Catalogue::CALLS_KEY, Catalogue::MEETINGS_KEY], true)) {
                $changes[] = ['id' => $item['id'], 'deleted' => true];
            }
        }
        return $changes;
    }

    /**
     * Which of our catalogue entries a Stripe price is. A price replaced in a
     * price review loses its lookup key, so the key we put in its metadata
     * (and the IDs we've used) still identify it.
     * @param array<string, mixed> $price
     */
    private function priceKey(array $price): string
    {
        $key = (string) ($price['lookup_key'] ?? '') ?: (string) ($price['metadata']['managehost'] ?? '');
        if ($key === '' && !empty($price['id'])) {
            $key = (string) ($this->db->scalar('SELECT name FROM billing_catalogue WHERE stripe_id = ? AND name LIKE ?', [$price['id'], 'mh\\_%']) ?? '');
        }
        return $key;
    }

    /**
     * Push what the customer should be paying for to their subscription,
     * prorated. Returns true if anything changed.
     * @param array<string, mixed> $user
     */
    public function sync(array $user): bool
    {
        if (empty($user['stripe_subscription_id']) || empty($user['billing_plan'])) {
            return false;
        }
        $id = (string) $user['stripe_subscription_id'];
        $sub = $this->stripe()->get("/v1/subscriptions/{$id}");
        if (in_array($sub['status'] ?? '', ['canceled', 'incomplete_expired'], true)) {
            $this->applySubscription($sub);
            return false;
        }
        $changes = $this->itemChanges($sub, $this->quantities($user), (string) $user['billing_plan'], $this->meteredKeys($user));
        $params = [];
        if ($changes !== []) {
            $params['items'] = $changes;
            $params['proration_behavior'] = 'create_prorations';
        }
        $tax = $this->catalogueId('tax_rate');
        $taxNow = array_map(static fn ($t) => is_array($t) ? (string) $t['id'] : (string) $t, (array) ($sub['default_tax_rates'] ?? []));
        if ($tax !== null && $taxNow !== [$tax]) {
            $params['default_tax_rates'] = [$tax];
        }
        if ($params !== []) {
            $sub = $this->stripe()->post("/v1/subscriptions/{$id}", $params, 'mh-sync-' . $id . '-' . md5(StripeClient::encode($params)));
        }
        $this->applySubscription($sub);
        $this->db->update('users', ['billing_synced_at' => gmdate('Y-m-d H:i:s'), 'billing_sync_error' => null], 'id = ?', [$user['id']]);
        return $params !== [];
    }

    /**
     * After a site's billable settings change: bring the customer's
     * subscription up to date. Never throws; returns a message for the admin if
     * Stripe couldn't be updated (the setting itself is kept).
     */
    public function afterChange(int $userId): ?string
    {
        if (!self::enabled()) {
            return null;
        }
        $user = $this->user($userId);
        if ($user === null || empty($user['stripe_subscription_id']) || in_array($user['billing_status'], ['canceled', 'incomplete_expired'], true)) {
            return null;
        }
        try {
            $this->sync($user);
            return null;
        } catch (\Throwable $e) {
            $msg = mb_substr($e->getMessage(), 0, 480);
            $this->db->update('users', ['billing_sync_error' => $msg], 'id = ?', [$userId]);
            return "Saved, but the customer's Stripe subscription couldn't be updated: {$msg}. It is retried every hour.";
        }
    }

    /** Hourly: retry customers whose last sync failed, and check each subscription at least once a day. */
    public function retryFailedSyncs(): int
    {
        $n = 0;
        foreach ($this->db->all(
            "SELECT * FROM users WHERE role = 'customer' AND stripe_subscription_id IS NOT NULL AND (billing_status IS NULL OR billing_status NOT IN ('canceled','incomplete_expired'))
                AND (billing_sync_error IS NOT NULL OR billing_synced_at IS NULL OR billing_synced_at < UTC_TIMESTAMP() - INTERVAL 1 DAY) LIMIT 50",
        ) as $u) {
            if ($this->afterChange((int) $u['id']) === null) {
                $n++;
            }
        }
        return $n;
    }

    /**
     * What switching one add-on on a site on or off would do: the new monthly
     * total and the prorated amount for the rest of this period.
     * @param array<string, mixed> $user
     * @param array<string, mixed> $site
     * @return array{before: int, after: int, proration: ?int, vat: float, period_end: ?string}
     */
    public function preview(array $user, array $site, string $addon, bool $on): array
    {
        $sites = $this->sites((int) $user['id']);
        $changed = array_map(static fn ($s) => (int) $s['id'] === (int) $site['id'] ? self::withAddon($s, $addon, $on) : $s, $sites);
        $before = $this->quantities($user, $sites);
        $after = $this->quantities($user, $changed);
        $out = [
            'before' => Catalogue::monthly($before), 'after' => Catalogue::monthly($after),
            'proration' => null, 'vat' => Catalogue::vatRate(), 'period_end' => $user['billing_period_end'] ?? null,
        ];
        if (!empty($user['stripe_subscription_id']) && $before !== $after) {
            $sub = $this->stripe()->get("/v1/subscriptions/{$user['stripe_subscription_id']}");
            $changes = $this->itemChanges($sub, $after, (string) $user['billing_plan']);
            if ($changes !== []) {
                $preview = $this->stripe()->post('/v1/invoices/create_preview', [
                    'customer' => (string) $user['stripe_customer_id'],
                    'subscription' => (string) $user['stripe_subscription_id'],
                    'subscription_details' => ['items' => $changes, 'proration_behavior' => 'create_prorations', 'proration_date' => time()],
                ]);
                $out['proration'] = self::prorationTotal($preview);
            }
        }
        return $out;
    }

    /** Sum of the proration lines on an upcoming-invoice preview (ex-VAT, pence). @param array<string, mixed> $invoice */
    public static function prorationTotal(array $invoice): int
    {
        $sum = 0;
        foreach ((array) ($invoice['lines']['data'] ?? []) as $line) {
            $proration = $line['parent']['subscription_item_details']['proration'] ?? $line['proration'] ?? false;
            if ($proration) {
                $sum += (int) $line['amount'];
            }
        }
        return $sum;
    }

    /** @param array<string, mixed> $site @return array<string, mixed> */
    public static function withAddon(array $site, string $addon, bool $on): array
    {
        return match ($addon) {
            'warm_standby' => ['autoscale_warm' => $on ? 1 : 0] + $site,
            'frequent_backups' => ['backup_frequency' => $on ? 'frequent' : 'daily'] + $site,
            'extended_retention' => ['backup_retention' => $on ? 'extended' : 'standard'] + $site,
            'autoscaling' => ['autoscale_enabled' => $on ? 1 : 0] + $site,
            default => $site,
        };
    }

    /**
     * A customer switching an add-on on one of their sites (self-service).
     * @param array<string, mixed> $user
     * @param array<string, mixed> $site
     */
    public function setSiteAddon(array $user, array $site, string $addon, bool $on): ?string
    {
        if ((int) $site['user_id'] !== (int) $user['id']) {
            throw new ValidationException(['addon' => 'Not your site.']);
        }
        if ($on) {
            if (($why = Catalogue::unavailable($addon, (string) $user['billing_plan'], $site)) !== null) {
                throw new ValidationException(['addon' => $why]);
            }
            if (!empty($user['billing_paused_at']) && in_array($addon, self::PAUSABLE, true)) {
                throw new ValidationException(['addon' => 'Add-ons are paused until the overdue invoice is paid.']);
            }
        } elseif (!(Catalogue::ADDONS[$addon]['self_service'] ?? false)) {
            throw new ValidationException(['addon' => 'Ask us to change this.']);
        }
        $new = self::withAddon($site, $addon, $on);
        $this->db->update('sites', array_intersect_key($new, array_flip(['autoscale_warm', 'backup_frequency', 'backup_retention'])), 'id = ?', [$site['id']]);
        return $this->afterChange((int) $user['id']);
    }

    // ------------------------------------------------------------ webhooks

    /** @return array<string, mixed>|null */
    private function userByCustomer(?string $customer): ?array
    {
        return $customer ? $this->db->first('SELECT * FROM users WHERE stripe_customer_id = ?', [$customer]) : null;
    }

    /**
     * Apply one webhook event, once. Returns false for a repeat.
     * @param array<string, mixed> $event
     */
    public function handleEvent(array $event): bool
    {
        $id = (string) ($event['id'] ?? '');
        $type = (string) ($event['type'] ?? '');
        $object = (array) ($event['data']['object'] ?? []);
        if ($id === '' || $type === '') {
            throw new \InvalidArgumentException('Not a Stripe event');
        }
        $customer = is_array($object['customer'] ?? null) ? (string) $object['customer']['id'] : (isset($object['customer']) ? (string) $object['customer'] : null);
        $user = $this->userByCustomer($customer);
        $inserted = $this->db->query('INSERT IGNORE INTO billing_events (id, type, user_id, received_at) VALUES (?, ?, ?, UTC_TIMESTAMP())', [$id, mb_substr($type, 0, 100), $user['id'] ?? null])->rowCount();
        if ($inserted === 0) {
            return false;
        }
        try {
            switch ($type) {
                case 'checkout.session.completed':
                    if (($object['mode'] ?? '') === 'subscription' && !empty($object['subscription'])) {
                        $userId = (int) ($object['client_reference_id'] ?? 0);
                        $target = $user ?? ($userId ? $this->user($userId) : null);
                        if ($target !== null) {
                            $subId = is_array($object['subscription']) ? (string) $object['subscription']['id'] : (string) $object['subscription'];
                            $this->db->update('users', ['stripe_subscription_id' => $subId, 'billing_cancel_at' => null], 'id = ?', [$target['id']]);
                            $this->applySubscription($this->stripe()->get("/v1/subscriptions/{$subId}"));
                            $this->refuseBlockedCard($this->user((int) $target['id']) ?? $target, (string) ($object['customer'] ?? $target['stripe_customer_id'] ?? ''));
                            // Paid by card: a sign-up's account opens now. Bacs clears later (invoice.paid).
                            if (($object['payment_status'] ?? '') === 'paid' && !$this->fraudStopped((int) $target['id'])) {
                                $this->signups()->open($this->user((int) $target['id']) ?? $target);
                            }
                        }
                    }
                    break;
                case 'customer.subscription.created':
                case 'customer.subscription.updated':
                case 'customer.subscription.deleted':
                case 'customer.subscription.paused':
                case 'customer.subscription.resumed':
                    $this->applySubscription($object, $type === 'customer.subscription.deleted');
                    break;
                // Card fraud. GhostParse bills through the same Stripe account and gets
                // these too: each platform acts only on its own customers' payments.
                case 'radar.early_fraud_warning.created':
                    $this->fraudWarning($object);
                    break;
                case 'charge.dispute.created':
                    $this->dispute($object);
                    break;
                case 'review.opened':
                    $this->reviewOpened($object);
                    break;
                case 'payment_method.attached':
                    $this->cardAttached($object);
                    break;
                case 'invoice.paid':
                    if ($user !== null) {
                        // A sign-up's first payment has cleared (Bacs takes a few working days).
                        if (($user['signup_status'] ?? null) === 'awaiting_payment' && !$this->fraudStopped((int) $user['id'])) {
                            $this->signups()->open($user);
                        }
                        $this->db->update('users', ['billing_past_due_since' => null], 'id = ?', [$user['id']]);
                        if (!empty($user['billing_paused_at'])) {
                            $this->resume($user);
                        }
                        if (!empty($user['billing_suspended_at']) || !empty($user['billing_notices'])) {
                            (new Closure($this->db, new \ManageHost\Services\JobQueue($this->db)))->reinstate($user);
                        }
                        \ManageHost\Desk\HostedDesk::customerState($this->db, (int) $user['id'], 'active');
                    }
                    break;
                case 'invoice.payment_failed':
                    if ($user !== null) {
                        if (empty($user['billing_past_due_since'])) {
                            $this->db->update('users', ['billing_past_due_since' => gmdate('Y-m-d H:i:s')], 'id = ?', [$user['id']]);
                        }
                        $this->notifyFailed($user, $object);
                        // Desk keeps working, and warns its administrators.
                        \ManageHost\Desk\HostedDesk::customerState($this->db, (int) $user['id'], 'past_due');
                    }
                    break;
            }
        } catch (\Throwable $e) {
            // Let Stripe retry: forget the event so the retry is applied.
            $this->db->query('DELETE FROM billing_events WHERE id = ?', [$id]);
            throw $e;
        }
        return true;
    }

    // ------------------------------------------------------------ card fraud

    /** A card of theirs was stopped as fraud or a blocked card: a sign-up stays closed for an admin to look at. */
    private function fraudStopped(int $userId): bool
    {
        return (bool) $this->db->scalar("SELECT 1 FROM billing_fraud_events WHERE user_id = ? AND kind IN ('fraud_warning','blocked_card') LIMIT 1", [$userId]);
    }

    private function signups(): Signup
    {
        return $this->signups ?? new Signup($this->db);
    }

    public function blocklist(): CardBlocklist
    {
        return $this->cards ?? CardBlocklist::fromConfig($this->db);
    }

    private static function stripeId(mixed $v): ?string
    {
        if (is_string($v) && $v !== '') {
            return $v;
        }
        return is_array($v) && is_string($v['id'] ?? null) ? $v['id'] : null;
    }

    /**
     * Whether a Stripe customer is ours, and which panel customer it is. Ours:
     * linked to a panel customer, or tagged managehost_user_id (one whose panel
     * account has gone). GhostParse's customers are neither.
     * @return array{bool, ?array<string, mixed>}
     */
    private function owner(?string $customer): array
    {
        if ($customer === null || $customer === '') {
            return [false, null];
        }
        $user = $this->userByCustomer($customer);
        if ($user !== null) {
            return [true, $user];
        }
        try {
            $c = $this->stripe()->get("/v1/customers/{$customer}");
        } catch (StripeException) {
            return [false, null];
        }
        return [!empty($c['metadata']['managehost_user_id']), null];
    }

    /** @param array<string, mixed> $efw Stripe Radar heard from the card's bank that a payment was fraud. */
    private function fraudWarning(array $efw): void
    {
        $chargeId = self::stripeId($efw['charge'] ?? null);
        if ($chargeId === null) {
            return;
        }
        $ch = $this->stripe()->get("/v1/charges/{$chargeId}");
        [$ours, $user] = $this->owner(self::stripeId($ch['customer'] ?? null));
        if (!$ours) {
            return; // GhostParse's payment: it refunds, blocks the card and shares the block with us
        }
        // Refunding now avoids the chargeback (and its fee) that usually follows.
        $refunded = !empty($ch['refunded']);
        if (!$refunded && empty($ch['disputed']) && ($efw['actionable'] ?? true) !== false) {
            $this->stripe()->post('/v1/refunds', ['charge' => $chargeId, 'reason' => 'fraudulent'], 'mh-efw-refund-' . ($efw['id'] ?? $chargeId));
            $refunded = true;
        }
        $type = str_replace('_', ' ', (string) ($efw['fraud_type'] ?? 'fraud'));
        $this->stopCard($ch, $user, 'fraud_warning', "Stripe Radar early fraud warning ({$type})", $refunded);
    }

    /** @param array<string, mixed> $dispute A chargeback. */
    private function dispute(array $dispute): void
    {
        $chargeId = self::stripeId($dispute['charge'] ?? null);
        $ch = $chargeId !== null ? $this->stripe()->get("/v1/charges/{$chargeId}") : [];
        [$ours, $user] = $this->owner(self::stripeId($ch['customer'] ?? null));
        if (!$ours) {
            return;
        }
        $reason = (string) ($dispute['reason'] ?? 'unknown');
        if ($reason === 'fraudulent') {
            $this->stopCard($ch, $user, 'dispute', 'Chargeback for fraud (the cardholder says they did not make the payment)', false);
            return;
        }
        $this->fraudEvent($user, 'dispute', 'warning', $ch, 'Chargeback: ' . str_replace('_', ' ', $reason) . ' (' . Catalogue::money((int) ($dispute['amount'] ?? 0)) . '). Respond in the Stripe dashboard under Payments > Disputes before the deadline.');
    }

    /** @param array<string, mixed> $review Stripe Radar held a payment for review. */
    private function reviewOpened(array $review): void
    {
        $chargeId = self::stripeId($review['charge'] ?? null);
        $piId = self::stripeId($review['payment_intent'] ?? null);
        $obj = $chargeId !== null ? $this->stripe()->get("/v1/charges/{$chargeId}") : ($piId !== null ? $this->stripe()->get("/v1/payment_intents/{$piId}") : []);
        [$ours, $user] = $this->owner(self::stripeId($obj['customer'] ?? null));
        if (!$ours) {
            return;
        }
        $this->fraudEvent($user, 'review', 'warning', $chargeId !== null ? $obj : [], 'Stripe Radar held a payment for review (' . ($review['reason'] ?? 'no reason given') . '). Approve or refund it in the Stripe dashboard under Radar > Reviews.');
    }

    /** @param array<string, mixed> $pm A card added (Checkout, the customer portal): refused if it's blocked. */
    private function cardAttached(array $pm): void
    {
        $fingerprint = (string) ($pm['card']['fingerprint'] ?? '');
        if ($fingerprint === '' || !$this->blocklist()->isBlocked($fingerprint)) {
            return;
        }
        [$ours, $user] = $this->owner(self::stripeId($pm['customer'] ?? null));
        if (!$ours) {
            return;
        }
        $this->detach(self::stripeId($pm['id'] ?? null));
        $this->fraudEvent($user, 'blocked_card', 'critical', ['payment_method_details' => ['card' => $pm['card']]],
            'A card blocked for fraud was added to their Stripe account and removed. Ask them for another way to pay.');
    }

    /**
     * A new subscription paid with a blocked card: the payment is refunded and
     * the card removed. The subscription and the sites stay; admins decide.
     * @param array<string, mixed> $user
     */
    private function refuseBlockedCard(array $user, string $customer): void
    {
        if ($customer === '') {
            return;
        }
        $blocklist = $this->blocklist();
        foreach ((array) ($this->stripe()->get('/v1/charges', ['customer' => $customer, 'limit' => 3])['data'] ?? []) as $ch) {
            $card = (array) ($ch['payment_method_details']['card'] ?? []);
            if (!$blocklist->isBlocked(isset($card['fingerprint']) ? (string) $card['fingerprint'] : null)) {
                continue;
            }
            $refunded = !empty($ch['refunded']);
            if (!$refunded && !empty($ch['paid']) && (int) ($ch['amount'] ?? 0) > 0) {
                $this->stripe()->post('/v1/refunds', ['charge' => (string) $ch['id'], 'reason' => 'fraudulent'], 'mh-blocked-refund-' . $ch['id']);
                $refunded = true;
            }
            $this->detach(self::stripeId($ch['payment_method'] ?? null));
            $this->fraudEvent($user, 'blocked_card', 'critical', $ch, 'Paid for their subscription with a card blocked for fraud. '
                . ($refunded ? 'The payment was refunded and ' : '') . 'the card removed. The subscription and sites are unchanged: cancel or pause them from the customer page if needed.');
            return;
        }
    }

    /**
     * Block the card (shared with GhostParse), remove it from the customer, and
     * tell the admins. Sites keep running: suspending them is an admin's call.
     * @param array<string, mixed> $ch @param array<string, mixed>|null $user
     */
    private function stopCard(array $ch, ?array $user, string $kind, string $reason, bool $refunded): void
    {
        $fingerprint = (string) ($ch['payment_method_details']['card']['fingerprint'] ?? '');
        $blocklist = $this->blocklist();
        if ($fingerprint !== '') {
            $blocklist->block($fingerprint, $reason, $user !== null ? (int) $user['id'] : null);
        }
        $this->detach(self::stripeId($ch['payment_method'] ?? null));
        $this->fraudEvent($user, $kind, 'critical', $ch, $reason . '. '
            . ($refunded ? 'The payment was refunded. ' : '')
            . ($fingerprint !== '' ? 'The card is blocked' . ($blocklist->shared() ? ' here and on GhostParse' : '') . ' and removed from the customer. ' : '')
            . 'Their sites keep running: suspending them or cancelling the subscription is your decision.');
    }

    private function detach(?string $paymentMethod): void
    {
        if ($paymentMethod === null) {
            return;
        }
        try {
            $this->stripe()->post("/v1/payment_methods/{$paymentMethod}/detach");
        } catch (StripeException) {
            // Already detached, or never attached to a customer.
        }
    }

    /** @param array<string, mixed>|null $user @param array<string, mixed> $ch */
    private function fraudEvent(?array $user, string $kind, string $severity, array $ch, string $message): void
    {
        $card = (array) ($ch['payment_method_details']['card'] ?? []);
        $this->db->insert('billing_fraud_events', [
            'user_id' => $user['id'] ?? null,
            'kind' => $kind,
            'severity' => $severity,
            'charge_id' => isset($ch['id']) && is_string($ch['id']) ? $ch['id'] : null,
            'amount' => isset($ch['amount']) ? (int) $ch['amount'] : null,
            'currency' => isset($ch['currency']) ? (string) $ch['currency'] : null,
            'card' => $card ? trim(($card['brand'] ?? 'card') . ' ending ' . ($card['last4'] ?? '?') . (isset($card['country']) ? ", issued in {$card['country']}" : '')) : null,
            'message' => mb_substr($message, 0, 600),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /**
     * Record a subscription's state on its customer.
     * @param array<string, mixed> $sub
     */
    public function applySubscription(array $sub, bool $deleted = false): void
    {
        $customer = is_array($sub['customer'] ?? null) ? (string) $sub['customer']['id'] : (string) ($sub['customer'] ?? '');
        $user = $this->userByCustomer($customer);
        if ($user === null) {
            return;
        }
        $subId = (string) ($sub['id'] ?? '');
        // An old subscription's events don't overwrite the current one.
        if (!empty($user['stripe_subscription_id']) && $user['stripe_subscription_id'] !== $subId) {
            return;
        }
        $status = $deleted ? 'canceled' : (string) ($sub['status'] ?? '');
        $end = $sub['current_period_end'] ?? ($sub['items']['data'][0]['current_period_end'] ?? null);
        $plan = null;
        foreach ((array) ($sub['items']['data'] ?? []) as $item) {
            $key = $this->priceKey((array) ($item['price'] ?? []));
            if (preg_match('/^mh_plan_(' . implode('|', array_keys(Catalogue::PLANS)) . ')$/D', $key, $m)) {
                $plan = $m[1];
            }
        }
        $data = [
            'stripe_subscription_id' => $subId,
            'billing_status' => $status,
            'billing_period_end' => $end ? gmdate('Y-m-d H:i:s', (int) $end) : null,
            'billing_cancel_at' => !empty($sub['cancel_at']) ? gmdate('Y-m-d H:i:s', (int) $sub['cancel_at']) : null,
        ];
        if ($plan !== null) {
            $data['billing_plan'] = $plan;
        }
        $effectivePlan = $plan ?? $user['billing_plan'];
        if ($effectivePlan === 'critical' && empty($user['billing_term_ends_at']) && !$deleted) {
            $start = (int) ($sub['start_date'] ?? time());
            $data['billing_term_ends_at'] = gmdate('Y-m-d', strtotime('+' . Catalogue::PLANS['critical']['term_months'] . ' months', $start));
        }
        if (in_array($status, ['past_due', 'unpaid'], true) && empty($user['billing_past_due_since'])) {
            $data['billing_past_due_since'] = gmdate('Y-m-d H:i:s');
        }
        $this->db->update('users', $data, 'id = ?', [$user['id']]);
        if (in_array($status, ['active', 'trialing'], true) && empty($user['billing_past_due_since']) && (!empty($user['billing_suspended_at']) || !empty($user['billing_notices']))) {
            // Subscribed again (or the cancellation was undone) before the sites were deleted.
            (new Closure($this->db, new \ManageHost\Services\JobQueue($this->db)))->reinstate($user);
        }
        if ($status === 'canceled') {
            // Their subscription has ended: so have their Desks (read-only until an operator deletes them).
            \ManageHost\Desk\HostedDesk::customerState($this->db, (int) $user['id'], 'closed');
        }
    }

    /** @param array<string, mixed> $user @param array<string, mixed> $invoice */
    private function notifyFailed(array $user, array $invoice): void
    {
        if (!\ManageHost\Mail\GhostParse::configured() || !Config::get('billing.email_failed_payments', true)) {
            return;
        }
        $amount = Catalogue::money((int) ($invoice['amount_due'] ?? 0));
        $link = (string) ($invoice['hosted_invoice_url'] ?? self::panelUrl('/billing'));
        $name = (string) Config::get('app.name', 'ManageHost');
        $text = "Hello {$user['name']},\n\nWe couldn't collect payment of {$amount} for your hosting (invoice " . ($invoice['number'] ?? '') . ").\n\n"
            . "Your sites keep running. Please pay or update your payment details here:\n{$link}\n\n"
            . self::timelineText() . "\n\n{$name}";
        $html = '<p>' . nl2br(htmlspecialchars($text, ENT_QUOTES)) . '</p>';
        try {
            \ManageHost\Mail\GhostParse::fromConfig()->send((string) Config::get('alerts.from'), $name, [(string) $user['email']], "Payment failed: {$amount}", $text, $html, 'mh-payfail-' . ($invoice['id'] ?? uniqid()));
        } catch (\Throwable $e) {
            error_log('billing: failed-payment email: ' . $e->getMessage());
        }
    }

    // ------------------------------------------------------------ non-payment

    /** What happens if an invoice stays unpaid, as customers are told it (the terms say the same). */
    public static function timelineText(): string
    {
        $t = Closure::timeline();
        return "If it stays unpaid: after {$t['remind']} days we send a reminder. After {$t['suspend']} days your sites are suspended (visitors see a holding page; nothing is deleted), optional add-ons are paused and hosted Desk becomes read-only."
            . ($t['delete'] > 0 ? " After {$t['delete']} days, following a final notice, your sites and their databases are deleted; we keep a final backup for {$t['keep']} days." : '')
            . ' Paying at any point before then brings everything back. Security features are never switched off.';
    }

    /**
     * Daily: customers 14 days overdue have their optional add-ons paused (warm
     * standby, frequent backups). Security features, autoscaling and backups
     * already taken are never touched; suspending a site is an admin's call.
     * @return list<int> users paused
     */
    public function enforceGrace(?int $now = null): array
    {
        $now ??= time();
        $days = (int) Config::get('billing.pause_after_days', 14);
        $out = [];
        foreach ($this->db->all("SELECT * FROM users WHERE billing_past_due_since IS NOT NULL AND billing_past_due_since <= ? AND billing_paused_at IS NULL", [gmdate('Y-m-d H:i:s', $now - $days * 86400)]) as $u) {
            $this->pause($u, $now);
            $out[] = (int) $u['id'];
        }
        return $out;
    }

    /** @param array<string, mixed> $user */
    public function pause(array $user, ?int $now = null): void
    {
        foreach ($this->sites((int) $user['id']) as $s) {
            $paused = [];
            $set = [];
            if ((int) $s['autoscale_warm'] === 1) {
                $paused[] = 'warm_standby';
                $set['autoscale_warm'] = 0;
            }
            if ($s['backup_frequency'] === 'frequent') {
                $paused[] = 'frequent_backups';
                $set['backup_frequency'] = 'daily';
            }
            if ($paused) {
                $this->db->update('sites', $set + ['billing_paused' => implode(',', $paused)], 'id = ?', [$s['id']]);
            }
        }
        $this->db->update('users', ['billing_paused_at' => gmdate('Y-m-d H:i:s', $now ?? time())], 'id = ?', [$user['id']]);
        // Hosted Desk: read-only (nothing is lost; sending and changes wait) until it's paid.
        \ManageHost\Desk\HostedDesk::customerState($this->db, (int) $user['id'], 'read_only');
        $this->log($user, 'panel.addons_paused');
        $this->afterChange((int) $user['id']);
    }

    /** @param array<string, mixed> $user */
    public function resume(array $user): void
    {
        foreach ($this->db->all('SELECT * FROM sites WHERE user_id = ? AND billing_paused IS NOT NULL', [$user['id']]) as $s) {
            $set = ['billing_paused' => null];
            foreach (explode(',', (string) $s['billing_paused']) as $f) {
                if ($f === 'warm_standby' && (int) $s['autoscale_enabled']) {
                    $set['autoscale_warm'] = 1;
                } elseif ($f === 'frequent_backups') {
                    $set['backup_frequency'] = 'frequent';
                }
            }
            $this->db->update('sites', $set, 'id = ?', [$s['id']]);
        }
        $this->db->update('users', ['billing_paused_at' => null, 'billing_past_due_since' => null], 'id = ?', [$user['id']]);
        \ManageHost\Desk\HostedDesk::customerState($this->db, (int) $user['id'], 'active');
        $this->log($user, 'panel.addons_resumed');
        $this->afterChange((int) $user['id']);
    }

    /** @param array<string, mixed> $user */
    private function log(array $user, string $type): void
    {
        $this->db->insert('billing_events', ['id' => $type . ':' . $user['id'] . ':' . bin2hex(random_bytes(6)), 'type' => $type, 'user_id' => $user['id'], 'received_at' => gmdate('Y-m-d H:i:s')]);
    }

    // ------------------------------------------------------------ burst usage

    /**
     * Every minute on the control server: one minute for each autoscaled server
     * taking traffic for a site (warm standbys and the site's own servers don't
     * count). Counted at most once per clock minute.
     */
    public function recordUsage(?int $now = null): int
    {
        $now ??= time();
        $minute = gmdate('Y-m-d H:i', $now);
        $done = $this->db->query(
            "INSERT INTO billing_catalogue (name, stripe_id, updated_at) VALUES ('state:usage_minute', ?, UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE stripe_id = IF(stripe_id < VALUES(stripe_id), VALUES(stripe_id), stripe_id), updated_at = VALUES(updated_at)",
            [$minute],
        )->rowCount();
        if ($done === 0) {
            return 0; // this minute is already counted
        }
        $day = gmdate('Y-m-d', $now);
        $n = 0;
        foreach ($this->db->all(
            "SELECT p.site_id, s.user_id, COUNT(*) AS servers FROM site_placements p JOIN sites s ON s.id = p.site_id
              WHERE p.autoscaled = 1 AND p.status = 'active' AND p.in_rotation = 1 AND p.rotation_hold IS NULL
              GROUP BY p.site_id, s.user_id",
        ) as $r) {
            $this->db->query(
                'INSERT INTO billing_usage (site_id, day, user_id, minutes) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE minutes = minutes + VALUES(minutes)',
                [$r['site_id'], $day, $r['user_id'], (int) $r['servers']],
            );
            $n += (int) $r['servers'];
        }
        return $n;
    }

    /**
     * Hourly: send each finished day's burst minutes to the Stripe meter, one
     * event per site and day (its identifier stops a retry counting twice).
     * @return array{sent: int, skipped: int, failed: int}
     */
    public function reportUsage(?int $now = null): array
    {
        $now ??= time();
        $today = gmdate('Y-m-d', $now);
        $out = ['sent' => 0, 'skipped' => 0, 'failed' => 0];
        $rows = $this->db->all(
            'SELECT u.*, x.stripe_customer_id, x.stripe_subscription_id, x.billing_status FROM billing_usage u JOIN users x ON x.id = u.user_id
              WHERE u.reported_at IS NULL AND u.day < ? ORDER BY u.day, u.site_id LIMIT 500',
            [$today],
        );
        foreach ($rows as $r) {
            $note = null;
            if ((int) $r['minutes'] === 0) {
                $note = 'nothing to report';
            } elseif (empty($r['stripe_customer_id']) || empty($r['stripe_subscription_id']) || in_array($r['billing_status'], ['canceled', 'incomplete_expired'], true)) {
                $note = 'not billed: no subscription';
            } elseif (strtotime($r['day'] . ' UTC') < $now - 30 * 86400) {
                $note = 'too old to report (Stripe takes 35 days)';
            }
            if ($note !== null) {
                $this->db->update('billing_usage', ['reported_at' => gmdate('Y-m-d H:i:s', $now), 'report_note' => $note], 'site_id = ? AND day = ?', [$r['site_id'], $r['day']]);
                $out['skipped']++;
                continue;
            }
            try {
                $this->stripe()->post('/v1/billing/meter_events', [
                    'event_name' => Catalogue::METER_EVENT,
                    'payload' => ['stripe_customer_id' => (string) $r['stripe_customer_id'], 'value' => (string) (int) $r['minutes']],
                    'identifier' => "mh-burst-{$r['site_id']}-{$r['day']}",
                    'timestamp' => (int) strtotime($r['day'] . ' 23:59:00 UTC'),
                ], "mh-burst-{$r['site_id']}-{$r['day']}");
                $this->db->update('billing_usage', ['reported_at' => gmdate('Y-m-d H:i:s', $now), 'report_note' => 'sent'], 'site_id = ? AND day = ?', [$r['site_id'], $r['day']]);
                $out['sent']++;
            } catch (StripeException $e) {
                $this->db->update('billing_usage', ['report_note' => mb_substr('failed: ' . $e->getMessage(), 0, 255)], 'site_id = ? AND day = ?', [$r['site_id'], $r['day']]);
                $out['failed']++;
            }
        }
        return $out;
    }

    /** Burst minutes this calendar month, per site. @return array<int, int> */
    public function monthMinutes(int $userId, ?int $now = null): array
    {
        $out = [];
        foreach ($this->db->all('SELECT site_id, SUM(minutes) AS m FROM billing_usage WHERE user_id = ? AND day >= ? GROUP BY site_id', [$userId, gmdate('Y-m-01', $now ?? time())]) as $r) {
            $out[(int) $r['site_id']] = (int) $r['m'];
        }
        return $out;
    }

    public static function siteMonthMinutes(Database $db, int $siteId, ?int $now = null): int
    {
        return (int) $db->scalar('SELECT COALESCE(SUM(minutes), 0) FROM billing_usage WHERE site_id = ? AND day >= ?', [$siteId, gmdate('Y-m-01', $now ?? time())]);
    }

    /** The control worker's billing chores: usage every minute; reports, grace and retries hourly. */
    public static function maintain(Database $db, ?int $now = null): void
    {
        $now ??= time();
        $billing = new self($db);
        $billing->recordUsage($now);
        if (!self::enabled() || (int) gmdate('i', $now) !== 13) {
            return;
        }
        $r = $billing->reportUsage($now);
        if ($r['failed'] > 0) {
            fwrite(STDERR, "billing: {$r['failed']} usage report(s) failed; retrying next hour\n");
        }
        if (\ManageHost\Email\GhostParseClient::configured()) {
            $calls = new CallsUsage($db);
            try {
                $got = $calls->import($now);
                if ($got['not_billed_here'] !== []) {
                    fwrite(STDERR, 'billing: GhostParse isn\'t handing calls and meetings to ManageHost for ' . implode(', ', $got['not_billed_here']) . " (Email ops → the account → Billing)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, 'billing: calls and meetings usage couldn\'t be fetched from GhostParse: ' . mb_substr($e->getMessage(), 0, 300) . "\n");
            }
            $c = $calls->report($billing, $now);
            if ($c['failed'] > 0) {
                fwrite(STDERR, "billing: {$c['failed']} calls/meetings report(s) failed; retrying next hour\n");
            }
        }
        foreach ($billing->enforceGrace($now) as $id) {
            fwrite(STDOUT, "billing: customer #{$id} is 14 days overdue; optional add-ons paused\n");
        }
        foreach ((new Closure($db, new \ManageHost\Services\JobQueue($db)))->run($now) as $line) {
            fwrite(STDOUT, "billing: {$line}\n");
        }
        $billing->retryFailedSyncs();
    }

    /** Links for customers (emails, Stripe's return addresses): their own address when panel.customer_host is set. */
    public static function panelUrl(string $path): string
    {
        return \ManageHost\Security\CustomerHost::url($path);
    }
}
