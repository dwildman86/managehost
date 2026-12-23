<?php
declare(strict_types=1);

namespace ManageHost\Billing;

use ManageHost\Core\Config;

/**
 * What we sell, at what price (pence a month, ex-VAT), and the rules that
 * decide what a customer is billed for. Prices can be changed for a price
 * review with billing.prices.<key> in config.php and `mh billing sync-catalogue`.
 */
final class Catalogue
{
    /**
     * The keys are the plans' stable names (Stripe lookup keys mh_plan_<key>, users.billing_plan) and never change;
     * the names customers see do. Since v0.69.0: 'app' is PHP App, 'essential' is sold as Production and
     * 'production' as Scale.
     */
    public const PLANS = [
        'app' => ['name' => 'PHP App', 'amount' => 6900, 'term_months' => 0],
        'essential' => ['name' => 'Production', 'amount' => 19500, 'term_months' => 0],
        'production' => ['name' => 'Scale', 'amount' => 59500, 'term_months' => 0],
        'critical' => ['name' => 'Critical', 'amount' => 165000, 'term_months' => 12],
    ];

    /**
     * Add-ons. `site`: counted from each site's settings (customers can switch
     * some on themselves). Otherwise an admin sets the quantity per customer.
     */
    public const ADDONS = [
        'autoscaling' => ['name' => 'Autoscaling', 'amount' => 9900, 'unit' => 'site', 'site' => true, 'plans' => ['production', 'critical'], 'self_service' => false],
        'warm_standby' => ['name' => 'Warm standby', 'amount' => 4900, 'unit' => 'site', 'site' => true, 'plans' => ['production', 'critical'], 'self_service' => true],
        'frequent_backups' => ['name' => 'Frequent backups', 'amount' => 2900, 'unit' => 'site', 'site' => true, 'plans' => ['app', 'essential', 'production', 'critical'], 'self_service' => true],
        'extended_retention' => ['name' => 'Extended backup retention', 'amount' => 1900, 'unit' => 'site', 'site' => true, 'plans' => ['app', 'essential', 'production', 'critical'], 'self_service' => true],
        'backup_storage' => ['name' => 'Backup storage beyond 10 GB', 'amount' => 500, 'unit' => '10 GB', 'site' => false],
        'staging' => ['name' => 'Extra staging environment', 'amount' => 3500, 'unit' => 'environment', 'site' => false],
        'load_balancing' => ['name' => 'Load balancing', 'amount' => 2500, 'unit' => 'site', 'site' => false],
        'network_storage' => ['name' => 'Network file storage', 'amount' => 2000, 'unit' => '100 GB', 'site' => false],
    ];

    /**
     * Hosted Desk (docs/DESK-CLOUD.md, Selling Desk from the panel): per person a month, on the customer's
     * subscription. desk-cloud gives each organisation the plan's features and storage (gb_per_seat each, plus 100 GB
     * for each storage block).
     */
    public const DESK_PLANS = [
        'essentials' => ['name' => 'Desk Essentials', 'amount' => 400, 'gb_per_seat' => 10,
            'blurb' => 'Email, calendar, contacts, tickets, files and data requests'],
        'business' => ['name' => 'Desk Business', 'amount' => 800, 'gb_per_seat' => 50,
            'blurb' => 'Everything in Essentials, with meetings, calls, e-signatures and Stripe payments. Calls (on your own SIP trunk) and meetings of more than 6 are billed by the minute'],
    ];
    public const DESK_STORAGE = ['name' => 'Desk extra storage', 'amount' => 200, 'gb' => 100];

    /** Burst server-hours included each month (in minutes), by plan. */
    public const BURST_INCLUDED_MINUTES = ['critical' => 12000, 'production' => 6000, 'essential' => 0, 'app' => 0];

    /** £0.15 a server-hour = 0.25p a server-minute. */
    public const BURST_PENCE_PER_MINUTE = '0.25';

    public const METER_EVENT = 'managehost_burst_minutes';

    /**
     * Calls on the customer's own SIP trunks (and numbers), 1p a connected minute, in or out; and web meetings of more
     * than 6 people, which go through GhostParse's media server, 12p a person-hour (0.2p a person-minute; up to 6 are
     * peer to peer and free). Both from the first minute, billed in arrears, measured by GhostParse. Email itself isn't
     * charged by the message.
     */
    public const CALLS_PENCE_PER_MINUTE = '1';
    public const MEETING_PENCE_PER_PERSON_MINUTE = '0.2';
    public const CALLS_METER_EVENT = 'managehost_call_minutes';
    public const MEETINGS_METER_EVENT = 'managehost_meeting_minutes';
    public const CALLS_KEY = 'mh_calls';
    public const MEETINGS_KEY = 'mh_meetings';

    public static function planAmount(string $plan): int
    {
        return (int) Config::get("billing.prices.plan_{$plan}", self::PLANS[$plan]['amount'] ?? 0);
    }

    public static function addonAmount(string $addon): int
    {
        return (int) Config::get("billing.prices.{$addon}", self::ADDONS[$addon]['amount'] ?? 0);
    }

    public static function deskAmount(string $plan): int
    {
        return (int) Config::get("billing.prices.desk_{$plan}", self::DESK_PLANS[$plan]['amount'] ?? self::DESK_STORAGE['amount']);
    }

    public static function deskKey(string $plan): string
    {
        return "mh_desk_{$plan}";
    }

    /** Before VAT, a month, for one Desk organisation. */
    public static function deskMonthly(string $plan, int $seats, int $storageUnits): int
    {
        return self::deskAmount($plan) * max(0, $seats) + self::deskAmount('storage') * max(0, $storageUnits);
    }

    public static function burstPencePerMinute(): string
    {
        return (string) Config::get('billing.prices.burst_per_minute', self::BURST_PENCE_PER_MINUTE);
    }

    public static function callsPencePerMinute(): string
    {
        return (string) Config::get('billing.prices.calls_per_minute', self::CALLS_PENCE_PER_MINUTE);
    }

    public static function meetingPencePerMinute(): string
    {
        return (string) Config::get('billing.prices.meeting_per_person_minute', self::MEETING_PENCE_PER_PERSON_MINUTE);
    }

    /** Calls and large meetings so far, in pence (ex-VAT). */
    public static function callsCost(int $minutes): float
    {
        return max(0, $minutes) * (float) self::callsPencePerMinute();
    }

    public static function meetingsCost(int $personMinutes): float
    {
        return max(0, $personMinutes) * (float) self::meetingPencePerMinute();
    }

    /** Lookup keys: the stable names of our prices in Stripe. */
    public static function planKey(string $plan): string
    {
        return "mh_plan_{$plan}";
    }

    public static function addonKey(string $addon): string
    {
        return "mh_addon_{$addon}";
    }

    /** Burst prices differ only in the free first tier: Critical, Scale ('production'), or everyone else (PHP App shares Production's). */
    public static function burstKey(string $plan): string
    {
        return $plan === 'critical' ? 'mh_burst_critical' : ($plan === 'production' ? 'mh_burst_production' : 'mh_burst_essential');
    }

    /** @return array<string, array{name: string, amount: int}> every fixed price by lookup key */
    public static function fixedPrices(): array
    {
        $out = [];
        foreach (self::PLANS as $plan => $p) {
            $out[self::planKey($plan)] = ['name' => "{$p['name']} plan", 'amount' => self::planAmount($plan)];
        }
        foreach (self::ADDONS as $addon => $a) {
            $out[self::addonKey($addon)] = ['name' => $a['name'], 'amount' => self::addonAmount($addon)];
        }
        foreach (self::DESK_PLANS as $plan => $d) {
            $out[self::deskKey($plan)] = ['name' => "{$d['name']} (a person)", 'amount' => self::deskAmount($plan)];
        }
        $out[self::deskKey('storage')] = ['name' => self::DESK_STORAGE['name'] . ' (' . self::DESK_STORAGE['gb'] . ' GB)', 'amount' => self::deskAmount('storage')];
        return $out;
    }

    /**
     * What a customer should be billed for each month, as quantities by lookup
     * key, from their plan, their sites' settings and admin-set extras.
     * Included allowances are taken off: Critical includes autoscaling on every
     * site and one warm standby.
     *
     * @param list<array<string, mixed>> $sites
     * @param array<string, int> $extras addon => quantity
     * @param array<string, int> $desk hosted Desk, by lookup key (HostedDesk::quantities)
     * @return array<string, int>
     */
    public static function quantities(string $plan, array $sites, array $extras, array $desk = []): array
    {
        $count = ['autoscaling' => 0, 'warm_standby' => 0, 'frequent_backups' => 0, 'extended_retention' => 0];
        foreach ($sites as $s) {
            if (!in_array($s['status'] ?? 'active', ['active', 'suspended', 'pending', 'provisioning'], true)) {
                continue;
            }
            foreach (self::siteAddons($s) as $addon) {
                $count[$addon]++;
            }
        }
        if ($plan === 'critical') {
            $count['autoscaling'] = 0;
            $count['warm_standby'] = max(0, $count['warm_standby'] - 1);
        }
        $q = [self::planKey($plan) => 1];
        foreach ($count as $addon => $n) {
            if ($n > 0) {
                $q[self::addonKey($addon)] = $n;
            }
        }
        foreach ($extras as $addon => $n) {
            if (isset(self::ADDONS[$addon]) && !self::ADDONS[$addon]['site'] && $n > 0) {
                $q[self::addonKey($addon)] = (int) $n;
            }
        }
        foreach ($desk as $key => $n) {
            if (str_starts_with($key, 'mh_desk_') && $n > 0) {
                $q[$key] = (int) $n;
            }
        }
        return $q;
    }

    /** @param array<string, mixed> $site @return list<string> the billable add-ons switched on for a site */
    public static function siteAddons(array $site): array
    {
        $on = [];
        if ((int) ($site['autoscale_enabled'] ?? 0)) {
            $on[] = 'autoscaling';
            if ((int) ($site['autoscale_warm'] ?? 0)) {
                $on[] = 'warm_standby';
            }
        }
        if (($site['backup_frequency'] ?? 'daily') === 'frequent') {
            $on[] = 'frequent_backups';
        }
        if (($site['backup_retention'] ?? 'standard') === 'extended') {
            $on[] = 'extended_retention';
        }
        return $on;
    }

    /** Monthly total in pence (ex-VAT) for a set of quantities. @param array<string, int> $q */
    public static function monthly(array $q): int
    {
        $prices = self::fixedPrices();
        $total = 0;
        foreach ($q as $key => $n) {
            $total += ($prices[$key]['amount'] ?? 0) * $n;
        }
        return $total;
    }

    public static function vatRate(): float
    {
        return (float) Config::get('billing.vat_percent', 20);
    }

    public static function money(int|float $pence): string
    {
        return '£' . number_format($pence / 100, 2);
    }

    /** Burst cost so far in pence for a month's minutes on a plan. */
    public static function burstCost(string $plan, int $minutes): float
    {
        $over = max(0, $minutes - (self::BURST_INCLUDED_MINUTES[$plan] ?? 0));
        return $over * (float) self::burstPencePerMinute();
    }

    /** @return string|null why a customer can't switch an add-on on, or null if they can */
    public static function unavailable(string $addon, string $plan, array $site): ?string
    {
        $def = self::ADDONS[$addon] ?? null;
        if ($def === null || !$def['site']) {
            return 'Not available here.';
        }
        if (!in_array($plan, $def['plans'], true)) {
            return 'Not available on the ' . self::PLANS[$plan]['name'] . ' plan.';
        }
        if ($addon === 'warm_standby' && !(int) ($site['autoscale_enabled'] ?? 0)) {
            return 'Needs autoscaling on this site first.';
        }
        if (!$def['self_service']) {
            return 'Ask us to set this up: it needs servers and thresholds planned with you.';
        }
        return null;
    }
}
