<?php
declare(strict_types=1);

use ManageHost\Billing\Billing;
use ManageHost\Billing\Catalogue;
use ManageHost\Billing\StripeClient;
use ManageHost\Billing\StripeException;

/**
 * An in-memory Stripe holding just enough state for the billing flows:
 * prices by lookup key, products, the meter, tax rates, customers, checkout
 * sessions, subscriptions with items, previews, invoices and meter events.
 */
final class FakeStripe
{
    public array $requests = [];
    public array $prices = [];
    public array $subscriptions = [];
    public array $sessions = [];
    public array $meterEvents = [];
    public array $invoices = [];
    public array $customers = [];
    public array $meters = [];
    public array $taxRates = [];
    public array $portalConfigs = [];
    public array $charges = [];
    public array $refunds = [];
    public array $detached = [];
    public ?array $fail = null;   // [status, message] for the next request
    private int $n = 0;

    public function client(): StripeClient
    {
        return new StripeClient('rk_test_fake', 'https://stripe.test', $this->transport());
    }

    private function id(string $prefix): string
    {
        return $prefix . '_' . (++$this->n);
    }

    public function transport(): callable
    {
        return function (string $method, string $url, array $headers, string $body): array {
            $parts = parse_url($url);
            $path = $parts['path'];
            parse_str($method === 'GET' ? ($parts['query'] ?? '') : $body, $p);
            $this->requests[] = ['method' => $method, 'path' => $path, 'params' => $p, 'headers' => $headers];
            if ($this->fail !== null) {
                [$status, $msg] = $this->fail;
                $this->fail = null;
                return [$status, json_encode(['error' => ['message' => $msg, 'type' => 'api_error']])];
            }
            $r = $this->route($method, $path, $p);
            return $r === null ? [404, json_encode(['error' => ['message' => "No such route {$method} {$path}", 'type' => 'invalid_request_error']])] : [200, json_encode($r)];
        };
    }

    /** @return array<string, mixed>|null */
    private function route(string $method, string $path, array $p): ?array
    {
        if ($method === 'GET' && $path === '/v1/prices') {
            $keys = (array) ($p['lookup_keys'] ?? []);
            return ['data' => array_values(array_filter($this->prices, fn ($x) => $x['active'] && in_array($x['lookup_key'], $keys, true)))];
        }
        if ($method === 'POST' && $path === '/v1/products') {
            return ['id' => $this->id('prod'), 'name' => $p['name']];
        }
        if ($method === 'POST' && $path === '/v1/prices') {
            if (!empty($p['transfer_lookup_key']) && $p['transfer_lookup_key'] === 'true') {
                foreach ($this->prices as &$old) {
                    if ($old['lookup_key'] === $p['lookup_key']) {
                        $old['lookup_key'] = null;
                    }
                }
                unset($old);
            }
            $id = $this->id('price');
            $this->prices[$id] = [
                'id' => $id, 'product' => $p['product'], 'currency' => $p['currency'], 'active' => true,
                'unit_amount' => isset($p['unit_amount']) ? (int) $p['unit_amount'] : null,
                'lookup_key' => $p['lookup_key'], 'metadata' => $p['metadata'] ?? [], 'recurring' => $p['recurring'],
                'tiers' => $p['tiers'] ?? null, 'unit_amount_decimal' => $p['unit_amount_decimal'] ?? null,
            ];
            return $this->prices[$id];
        }
        if ($path === '/v1/billing/meters') {
            if ($method === 'GET') {
                return ['data' => array_values($this->meters)];
            }
            $id = $this->id('mtr');
            return $this->meters[$id] = ['id' => $id, 'event_name' => $p['event_name'], 'status' => 'active'];
        }
        if ($path === '/v1/tax_rates') {
            if ($method === 'GET') {
                return ['data' => array_values($this->taxRates)];
            }
            $id = $this->id('txr');
            return $this->taxRates[$id] = ['id' => $id, 'percentage' => (float) $p['percentage'], 'inclusive' => $p['inclusive'] === 'true', 'metadata' => $p['metadata'] ?? []];
        }
        if (str_starts_with($path, '/v1/billing_portal/configurations')) {
            $id = substr($path, strlen('/v1/billing_portal/configurations/')) ?: $this->id('bpc');
            return $this->portalConfigs[$id] = ['id' => $id] + $p;
        }
        if ($method === 'POST' && $path === '/v1/customers') {
            $id = $this->id('cus');
            return $this->customers[$id] = ['id' => $id] + $p;
        }
        if (preg_match('#^/v1/customers/([A-Za-z0-9_]+)$#', $path, $m)) {
            if (!isset($this->customers[$m[1]])) {
                return null;
            }
            if ($method === 'POST' && isset($p['metadata'])) {
                $this->customers[$m[1]]['metadata'] = $p['metadata'] + ($this->customers[$m[1]]['metadata'] ?? []);
            }
            return $this->customers[$m[1]];
        }
        if ($method === 'GET' && $path === '/v1/charges') {
            return ['data' => array_slice(array_reverse(array_values(array_filter($this->charges, fn ($c) => $c['customer'] === ($p['customer'] ?? null)))), 0, (int) ($p['limit'] ?? 10))];
        }
        if ($method === 'GET' && preg_match('#^/v1/charges/([A-Za-z0-9_]+)$#', $path, $m)) {
            return $this->charges[$m[1]] ?? null;
        }
        if ($method === 'POST' && $path === '/v1/refunds') {
            $this->charges[$p['charge']]['refunded'] = true;
            $this->refunds[] = $p;
            return ['id' => $this->id('re'), 'charge' => $p['charge']];
        }
        if ($method === 'POST' && preg_match('#^/v1/payment_methods/([A-Za-z0-9_]+)/detach$#', $path, $m)) {
            $this->detached[] = $m[1];
            return ['id' => $m[1], 'customer' => null];
        }
        if ($method === 'POST' && $path === '/v1/checkout/sessions') {
            $id = $this->id('cs');
            $this->sessions[$id] = ['id' => $id, 'url' => "https://checkout.stripe.test/{$id}"] + $p;
            return $this->sessions[$id];
        }
        if ($method === 'POST' && $path === '/v1/billing_portal/sessions') {
            return ['id' => $this->id('bps'), 'url' => 'https://billing.stripe.test/session', 'customer' => $p['customer']];
        }
        if (preg_match('#^/v1/subscriptions/(sub_\d+)$#', $path, $m)) {
            $sub = &$this->subscriptions[$m[1]];
            if ($sub === null) {
                unset($this->subscriptions[$m[1]]);
                return null;
            }
            // Like Stripe, items show their price as it is now (a replaced price has lost its lookup key).
            foreach ($sub['items']['data'] as &$it) {
                $it['price'] = $this->prices[$it['price']['id']];
            }
            unset($it);
            if ($method === 'POST') {
                foreach ((array) ($p['items'] ?? []) as $change) {
                    $this->applyChange($sub, $change);
                }
                if (isset($p['default_tax_rates'])) {
                    $sub['default_tax_rates'] = array_map(fn ($t) => $this->taxRates[$t], (array) $p['default_tax_rates']);
                }
                if (isset($p['cancel_at_period_end']) && $p['cancel_at_period_end'] === 'true') {
                    $sub['cancel_at'] = $sub['items']['data'][0]['current_period_end'] ?? time();
                }
            }
            return $sub;
        }
        if ($method === 'POST' && $path === '/v1/invoices/create_preview') {
            $sub = $this->subscriptions[$p['subscription']];
            $lines = [];
            foreach ((array) ($p['subscription_details']['items'] ?? []) as $change) {
                $before = $after = 0;
                if (isset($change['id'])) {
                    foreach ($sub['items']['data'] as $item) {
                        if ($item['id'] === $change['id']) {
                            $before = (int) $item['price']['unit_amount'] * (int) $item['quantity'];
                            $after = !empty($change['deleted']) ? 0 : (int) $this->prices[$change['price'] ?? $item['price']['id']]['unit_amount'] * (int) ($change['quantity'] ?? $item['quantity']);
                        }
                    }
                } else {
                    $after = (int) $this->prices[$change['price']]['unit_amount'] * (int) ($change['quantity'] ?? 0);
                }
                // Half of the period left.
                $lines[] = ['amount' => intdiv($after - $before, 2), 'parent' => ['subscription_item_details' => ['proration' => true]]];
            }
            $lines[] = ['amount' => 59500, 'parent' => ['subscription_item_details' => ['proration' => false]]];
            return ['object' => 'invoice', 'lines' => ['data' => $lines]];
        }
        if ($method === 'GET' && $path === '/v1/invoices') {
            return ['data' => array_values(array_filter($this->invoices, fn ($i) => $i['customer'] === $p['customer']))];
        }
        if ($method === 'POST' && $path === '/v1/billing/meter_events') {
            $this->meterEvents[] = $p;
            return ['object' => 'billing.meter_event', 'identifier' => $p['identifier']];
        }
        return null;
    }

    private function applyChange(array &$sub, array $change): void
    {
        if (isset($change['id'])) {
            foreach ($sub['items']['data'] as $i => &$item) {
                if ($item['id'] !== $change['id']) {
                    continue;
                }
                if (!empty($change['deleted'])) {
                    array_splice($sub['items']['data'], $i, 1);
                    return;
                }
                if (isset($change['price'])) {
                    $item['price'] = $this->prices[$change['price']];
                }
                if (isset($change['quantity'])) {
                    $item['quantity'] = (int) $change['quantity'];
                }
            }
            return;
        }
        $sub['items']['data'][] = ['id' => $this->id('si'), 'price' => $this->prices[$change['price']], 'quantity' => isset($change['quantity']) ? (int) $change['quantity'] : null, 'current_period_end' => time() + 15 * 86400];
    }

    /** What Checkout would do once the customer completes it. @return array<string, mixed> the subscription */
    public function completeCheckout(string $sessionId): array
    {
        $s = $this->sessions[$sessionId];
        $id = $this->id('sub');
        $sub = ['id' => $id, 'object' => 'subscription', 'customer' => $s['customer'], 'status' => 'active', 'start_date' => time(), 'cancel_at' => null, 'default_tax_rates' => [], 'items' => ['data' => []]];
        foreach ($s['line_items'] as $li) {
            $this->applyChange($sub, ['price' => $li['price']] + (isset($li['quantity']) ? ['quantity' => $li['quantity']] : []));
        }
        $this->subscriptions[$id] = $sub;
        $this->sessions[$sessionId]['subscription'] = $id;
        return $sub;
    }

    /** @return array<string, int|null> quantity by lookup key */
    public function items(string $subId): array
    {
        $out = [];
        foreach ($this->subscriptions[$subId]['items']['data'] as $item) {
            $out[(string) $this->prices[$item['price']['id']]['metadata']['managehost']] = $item['quantity'];
        }
        ksort($out);
        return $out;
    }

    /** A paid card charge, as Stripe returns it. @return array<string, mixed> */
    public function charge(string $customer, string $fingerprint, int $amount = 59500): array
    {
        $id = $this->id('ch');
        return $this->charges[$id] = ['id' => $id, 'object' => 'charge', 'customer' => $customer, 'amount' => $amount, 'currency' => 'gbp', 'paid' => true,
            'refunded' => false, 'disputed' => false, 'payment_method' => $this->id('pm'),
            'payment_method_details' => ['type' => 'card', 'card' => ['brand' => 'visa', 'last4' => '4242', 'country' => 'GB', 'fingerprint' => $fingerprint]]];
    }

    public static function event(string $type, array $object, ?string $id = null): array
    {
        return ['id' => $id ?? 'evt_' . bin2hex(random_bytes(6)), 'type' => $type, 'data' => ['object' => $object]];
    }
}

test('billing: Stripe form encoding nests maps and lists, and drops nulls', function () {
    $q = StripeClient::encode(['mode' => 'subscription', 'line_items' => [['price' => 'p_1', 'quantity' => 2, 'tax_rates' => ['txr_1']], ['price' => 'p_2', 'tax_rates' => null]], 'flag' => true, 'none' => null]);
    parse_str($q, $back);
    assert_same(['mode' => 'subscription', 'line_items' => [['price' => 'p_1', 'quantity' => '2', 'tax_rates' => ['txr_1']], ['price' => 'p_2']], 'flag' => 'true'], $back);
    assert_true(str_contains($q, 'line_items%5B0%5D%5Bprice%5D=p_1'), $q);
});

test('billing: webhook signatures are checked (secret, payload, age, several v1 values)', function () {
    $secret = 'whsec_test';
    $payload = '{"id":"evt_1","type":"invoice.paid"}';
    $t = 1_800_000_000;
    $sig = hash_hmac('sha256', "{$t}.{$payload}", $secret);
    assert_true(StripeClient::verifySignature($payload, "t={$t},v1={$sig}", $secret, 300, $t + 10));
    assert_true(StripeClient::verifySignature($payload, "t={$t},v1=deadbeef,v1={$sig}", $secret, 300, $t), 'any matching v1 (secret rotation)');
    assert_true(!StripeClient::verifySignature($payload . ' ', "t={$t},v1={$sig}", $secret, 300, $t), 'payload changed');
    assert_true(!StripeClient::verifySignature($payload, "t={$t},v1={$sig}", 'whsec_other', 300, $t), 'wrong secret');
    assert_true(!StripeClient::verifySignature($payload, "t={$t},v1={$sig}", $secret, 300, $t + 301), 'too old: replay');
    assert_true(!StripeClient::verifySignature($payload, "v1={$sig}", $secret, 300, $t), 'no timestamp');
    assert_true(!StripeClient::verifySignature($payload, "t={$t},v1={$sig}", '', 300, $t), 'no secret configured');
});

test('billing: quantities follow plan, site settings and extras, minus what the plan includes', function () {
    $site = fn (array $x) => $x + ['status' => 'active', 'autoscale_enabled' => 0, 'autoscale_warm' => 0, 'backup_frequency' => 'daily', 'backup_retention' => 'standard'];
    $sites = [
        $site(['autoscale_enabled' => 1, 'autoscale_warm' => 1, 'backup_frequency' => 'frequent']),
        $site(['autoscale_enabled' => 1, 'autoscale_warm' => 1, 'backup_retention' => 'extended']),
        $site(['autoscale_warm' => 1]),                         // warm standby without autoscaling: not billed (it does nothing)
        $site(['backup_frequency' => 'frequent', 'status' => 'deleting']), // on its way out: not billed
    ];
    $extras = ['staging' => 1, 'backup_storage' => 3, 'warm_standby' => 9];   // a site add-on can't be set as an extra
    assert_same(
        ['mh_plan_production' => 1, 'mh_addon_autoscaling' => 2, 'mh_addon_warm_standby' => 2, 'mh_addon_frequent_backups' => 1, 'mh_addon_extended_retention' => 1, 'mh_addon_staging' => 1, 'mh_addon_backup_storage' => 3],
        Catalogue::quantities('production', $sites, $extras),
    );
    $critical = Catalogue::quantities('critical', $sites, []);
    assert_same(['mh_plan_critical' => 1, 'mh_addon_warm_standby' => 1, 'mh_addon_frequent_backups' => 1, 'mh_addon_extended_retention' => 1], $critical, 'Critical includes autoscaling and one standby');
    assert_same(165000 + 4900 + 2900 + 1900, Catalogue::monthly($critical));
    assert_same('£1,747.00', Catalogue::money(Catalogue::monthly($critical)));
});

test('billing: burst cost, allowances and what customers may switch on', function () {
    assert_same(0.0, Catalogue::burstCost('critical', 12000), '200 hours included');
    assert_same(15.0, Catalogue::burstCost('critical', 12060), 'one hour over: 15p');
    assert_same(11000.0 * 0 + 15.0 * 100, Catalogue::burstCost('production', 6000 + 6000), '100 hours over at £0.15');
    $site = ['autoscale_enabled' => 0];
    assert_true(Catalogue::unavailable('warm_standby', 'production', $site) !== null, 'needs autoscaling');
    assert_same(null, Catalogue::unavailable('warm_standby', 'production', ['autoscale_enabled' => 1]));
    assert_true(Catalogue::unavailable('warm_standby', 'essential', ['autoscale_enabled' => 1]) !== null, 'not on Essential');
    assert_true(Catalogue::unavailable('autoscaling', 'production', $site) !== null, 'autoscaling is set up by us');
    assert_same(null, Catalogue::unavailable('frequent_backups', 'essential', $site));
    assert_true(Catalogue::unavailable('staging', 'production', $site) !== null, 'account extras are admin-only');
});

test('billing: proration total reads both invoice line shapes', function () {
    $invoice = ['lines' => ['data' => [
        ['amount' => 2450, 'parent' => ['subscription_item_details' => ['proration' => true]]],
        ['amount' => -900, 'proration' => true],
        ['amount' => 59500, 'parent' => ['subscription_item_details' => ['proration' => false]]],
    ]]];
    assert_same(1550, Billing::prorationTotal($invoice));
});

test('billing: Stripe errors carry their message and code', function () {
    $fake = new FakeStripe();
    $fake->fail = [402, 'Your card was declined.'];
    $e = assert_throws(StripeException::class, fn () => $fake->client()->post('/v1/customers', ['name' => 'x']));
    assert_same('Stripe: Your card was declined.', $e->getMessage());
    assert_same(402, $e->status);
    $req = $fake->requests[0];
    assert_true(in_array('Stripe-Version: ' . StripeClient::API_VERSION, $req['headers'], true) && in_array('Authorization: Bearer rk_test_fake', $req['headers'], true));
});

test('billing: shared card blocklist requests are signed, timed and checked', function () {
    $secret = str_repeat('s', 64);
    $body = '{"action":"block","fingerprint":"fp_stolen","reason":"x","source":"ghostparse"}';
    $t = 1_800_000_000;
    $sig = \ManageHost\Billing\CardBlocklist::sign($body, $secret, $t);
    assert_true(\ManageHost\Billing\CardBlocklist::verify($body, $sig, $secret, $t + 60));
    assert_true(!\ManageHost\Billing\CardBlocklist::verify($body . ' ', $sig, $secret, $t), 'body changed');
    assert_true(!\ManageHost\Billing\CardBlocklist::verify($body, $sig, str_repeat('t', 64), $t), 'wrong secret');
    assert_true(!\ManageHost\Billing\CardBlocklist::verify($body, $sig, $secret, $t + 301), 'too old: replay');
    assert_true(!\ManageHost\Billing\CardBlocklist::verify($body, $sig, '', $t), 'not set up');
    assert_true(!\ManageHost\Billing\CardBlocklist::verify($body, 'v1=' . substr($sig, strpos($sig, 'v1=') + 3), $secret, $t), 'no timestamp');
    // Same scheme as GhostParse's (Node): HMAC-SHA256 of "<t>.<body>", hex.
    assert_same('t=1800000000,v1=' . hash_hmac('sha256', "{$t}.{$body}", $secret), $sig);
});

test('billing: PHP App is a plan of its own; the old plans keep their keys under their new names', function () {
    assert_same(['app', 'essential', 'production', 'critical'], array_keys(Catalogue::PLANS));
    assert_same(['PHP App', 'Production', 'Scale', 'Critical'], array_column(Catalogue::PLANS, 'name'));
    assert_same(6900, Catalogue::planAmount('app'));
    assert_same(19500, Catalogue::planAmount('essential'), 'existing customers\' prices unchanged');
    assert_same(['mh_plan_app' => 1], Catalogue::quantities('app', [], []));
    assert_same('PHP App plan', Catalogue::fixedPrices()['mh_plan_app']['name']);
    assert_same('mh_burst_essential', Catalogue::burstKey('app'), 'no burst hours included, like Production');
    assert_same(0.0, Catalogue::burstCost('app', 0));
    assert_same(null, Catalogue::unavailable('frequent_backups', 'app', ['autoscale_enabled' => 0]));
    assert_true(str_contains((string) Catalogue::unavailable('warm_standby', 'app', ['autoscale_enabled' => 1]), 'PHP App'));
    assert_same(['app', 'essential', 'production'], \ManageHost\Billing\Signup::plans());
});
