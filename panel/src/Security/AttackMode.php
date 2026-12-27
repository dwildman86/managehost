<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Automatic "I'm Under Attack" mode.
 *
 * Once a minute the control plane looks at every zone's sites over the last
 * few minutes, and switches the zone's Cloudflare security level to
 * under_attack when they look attacked:
 *
 *  - a traffic surge: origin requests far above the zone's normal rate;
 *  - strain: raised traffic while the sites answer with errors or slowly;
 *  - a distributed attack: many different addresses tripping the WAF or
 *    the probe monitor at once;
 *  - an edge spike: Cloudflare blocking and challenging far more of the
 *    zone's traffic than usual (EdgeAnalytics, 15-minute buckets).
 *
 * Every visitor then gets Cloudflare's browser check before reaching the
 * site, which stops most automated traffic. The previous level comes back
 * once the zone has been calm for a while and the minimum hold has passed.
 * The hold doubles for each switch-on in the last six hours, so an attack
 * that resumes as soon as the challenge lifts doesn't flap the zone.
 *
 * Every switch is recorded in attack_mode_events, which the alerting picks up
 * and emails to administrators. Zones on the API profile, zones that opted
 * out and zones an administrator snoozed are never switched; an attack on
 * them is still alerted.
 */
final class AttackMode
{
    private const DEFAULTS = [
        'enabled' => true,
        'window_minutes' => 5,     // judged on the last N complete minutes
        'min_rpm' => 600,          // origin requests a minute before a surge counts at all
        'surge_factor' => 10,      // ...and this many times the zone's normal rate
        'strain_factor' => 3,      // raised traffic for the strain test
        'strain_5xx' => 0.2,       // share of 5xx answers
        'strain_p95_ms' => 5000,
        'attackers' => 30,         // distinct addresses tripping the WAF / probe monitor in 10 minutes
        'hold_minutes' => 30,      // at least this long once on
        'max_hold_minutes' => 360,
        'calm_minutes' => 20,      // and calm for this long before switching back
        'snooze_minutes' => 60,    // after an administrator ends it by hand
    ];

    public function __construct(private readonly Database $db, private readonly ?Client $cf = null)
    {
    }

    /** @return array<string, mixed> */
    public static function config(): array
    {
        return array_replace(self::DEFAULTS, (array) Config::get('attack_mode', []));
    }

    public static function enabled(): bool
    {
        return (bool) self::config()['enabled'];
    }

    /**
     * What the zone's sites look like now.
     * @param list<int> $siteIds
     * @return array{recent_rpm: float, baseline_rpm: float, s5xx_share: float, p95_ms: int, attackers: int, edge_events: int, edge_baseline: float}
     */
    public function signals(array $siteIds, int $now, ?int $zoneId = null): array
    {
        $c = self::config();
        $edge = ['edge_events' => 0, 'edge_baseline' => 0.0];
        if ($zoneId !== null && EdgeAnalytics::enabled()) {
            try {
                $e = (new EdgeAnalytics($this->db))->spikeSignal($zoneId, $now);
                $edge = ['edge_events' => $e['events'], 'edge_baseline' => $e['baseline']];
            } catch (\PDOException) {
                // No edge data (yet): judged on the origin alone.
            }
        }
        $zero = ['recent_rpm' => 0.0, 'baseline_rpm' => 0.0, 's5xx_share' => 0.0, 'p95_ms' => 0, 'attackers' => 0] + $edge;
        $siteIds = array_values(array_unique(array_map('intval', $siteIds)));
        if ($siteIds === []) {
            return $zero;
        }
        $in = implode(',', $siteIds);
        $window = max(1, (int) $c['window_minutes']);
        // The current minute is still being counted: judge complete minutes only.
        $end = intdiv($now, 60) * 60;
        $start = $end - $window * 60;
        $at = static fn (int $t) => gmdate('Y-m-d H:i:s', $t);

        $recent = $this->db->first(
            "SELECT COALESCE(SUM(requests), 0) AS requests, COALESCE(SUM(s5xx), 0) AS s5xx, COALESCE(MAX(p95_ms), 0) AS p95
               FROM site_metrics WHERE site_id IN ({$in}) AND minute >= ? AND minute < ?",
            [$at($start), $at($end)],
        ) ?? ['requests' => 0, 's5xx' => 0, 'p95' => 0];
        // Normal: the average over the day before, leaving out the last half hour (a building attack).
        $baseEnd = $end - 1800;
        $baseStart = $baseEnd - 86400;
        $base = (int) $this->db->scalar(
            "SELECT COALESCE(SUM(requests), 0) FROM site_metrics WHERE site_id IN ({$in}) AND minute >= ? AND minute < ?",
            [$at($baseStart), $at($baseEnd)],
        );
        $since = $at($now - 600);
        $attackers = (int) $this->db->scalar(
            "SELECT COUNT(*) FROM (
                SELECT client_ip FROM waf_events WHERE site_id IN ({$in}) AND occurred_at >= ?
                UNION
                SELECT client_ip FROM probe_alerts WHERE site_id IN ({$in}) AND occurred_at >= ?
             ) a",
            [$since, $since],
        );
        $requests = (int) $recent['requests'];
        return [
            'recent_rpm' => round($requests / $window, 1),
            'baseline_rpm' => round($base / 1440, 2),
            's5xx_share' => $requests > 0 ? round((int) $recent['s5xx'] / $requests, 3) : 0.0,
            'p95_ms' => (int) $recent['p95'],
            'attackers' => $attackers,
        ] + $edge;
    }

    /**
     * Whether those signals are an attack: the reason, or null.
     * @param array{recent_rpm: float, baseline_rpm: float, s5xx_share: float, p95_ms: int, attackers: int} $s
     * @param array<string, mixed>|null $c
     */
    public static function judge(array $s, ?array $c = null): ?string
    {
        $c ??= self::config();
        $rpm = (float) $s['recent_rpm'];
        $normal = (float) $s['baseline_rpm'];
        $fmt = static fn (float $n) => number_format($n, $n < 10 ? 1 : 0);
        if ($rpm >= max((float) $c['min_rpm'], (float) $c['surge_factor'] * $normal)) {
            return "traffic surge: {$fmt($rpm)} requests a minute against a normal {$fmt($normal)}";
        }
        if ($rpm >= max((float) $c['min_rpm'] / 2, (float) $c['strain_factor'] * $normal)
            && ((float) $s['s5xx_share'] >= (float) $c['strain_5xx'] || (int) $s['p95_ms'] >= (int) $c['strain_p95_ms'])) {
            return "sites struggling under raised traffic: {$fmt($rpm)} requests a minute (normal {$fmt($normal)}), "
                . round((float) $s['s5xx_share'] * 100) . "% errors, slowest 5% at {$s['p95_ms']} ms";
        }
        if ((int) $s['attackers'] >= (int) $c['attackers']) {
            return "distributed attack: {$s['attackers']} addresses tripped the web application firewall or probe monitor in 10 minutes";
        }
        $edge = (int) ($s['edge_events'] ?? 0);
        if ($edge > 0 && EdgeAnalytics::isSpike($edge, (float) ($s['edge_baseline'] ?? 0))) {
            return "attack at the edge: Cloudflare blocked or challenged {$edge} requests in 15 minutes against a normal " . $fmt((float) ($s['edge_baseline'] ?? 0));
        }
        return null;
    }

    /** Minutes to hold the mode, doubled for each switch-on in the last six hours. */
    public static function hold(int $recentSwitches, ?array $c = null): int
    {
        $c ??= self::config();
        $hold = (int) $c['hold_minutes'] * (2 ** max(0, min(8, $recentSwitches)));
        return min((int) $c['max_hold_minutes'], max(1, $hold));
    }

    /**
     * Check every zone; switch on or back as needed. Returns what happened, for the log.
     * @return list<string>
     */
    public function run(?int $now = null): array
    {
        if (!self::enabled() || $this->cf === null) {
            return [];
        }
        $now ??= time();
        $c = self::config();
        $at = gmdate('Y-m-d H:i:s', $now);
        $log = [];
        $zones = $this->db->all("SELECT z.* FROM zones z WHERE z.status = 'active' AND EXISTS (SELECT 1 FROM sites s WHERE s.zone_id = z.id AND s.status IN ('active','suspended'))");
        foreach ($zones as $zone) {
            if (($zone['dns_provider'] ?? 'cloudflare') === 'external') {
                continue; // the customer's own DNS: the edge's own Under Attack mode covers it
            }
            $siteIds = array_map('intval', array_column($this->db->all("SELECT id FROM sites WHERE zone_id = ? AND status IN ('active','suspended')", [$zone['id']]), 'id'));
            $reason = self::judge($this->signals($siteIds, $now, (int) $zone['id']), $c);
            $settings = SecurityManager::settingsFor($zone);
            $name = (string) $zone['name'];

            if (!empty($zone['attack_mode_since'])) {
                if ($reason !== null) {
                    $this->db->update('zones', ['attack_mode_last_seen' => $at], 'id = ?', [$zone['id']]);
                    continue;
                }
                $since = strtotime($zone['attack_mode_since'] . ' UTC');
                $lastSeen = strtotime((string) ($zone['attack_mode_last_seen'] ?: $zone['attack_mode_since']) . ' UTC');
                $hold = (int) ($zone['attack_mode_hold_minutes'] ?: $c['hold_minutes']);
                if ($now - $since >= $hold * 60 && $now - $lastSeen >= (int) $c['calm_minutes'] * 60) {
                    $log[] = $this->switchOff($zone, $settings, "calm for {$c['calm_minutes']} minutes", $now);
                }
                continue;
            }
            if ($reason === null) {
                continue;
            }
            $why = match (true) {
                ($settings['profile'] ?? 'website') === 'api' => 'API zone: a challenge would break its clients',
                !($settings['auto_under_attack'] ?? true) => 'automatic switching is off for this zone',
                ($settings['security_level'] ?? '') === 'under_attack' => null, // already on by hand
                !empty($zone['attack_mode_snooze_until']) && strtotime($zone['attack_mode_snooze_until'] . ' UTC') > $now => 'an administrator ended it recently',
                default => '',
            };
            if ($why === null) {
                continue;
            }
            if ($why !== '') {
                // Not switched, but administrators hear about it (at most hourly).
                $recent = $this->db->scalar("SELECT 1 FROM attack_mode_events WHERE zone_id = ? AND action = 'detected' AND created_at >= ?", [$zone['id'], gmdate('Y-m-d H:i:s', $now - 3600)]);
                if (!$recent) {
                    $this->event((int) $zone['id'], 'detected', "{$reason}. Not switched on: {$why}.", $now);
                    $log[] = "{$name}: looks under attack ({$reason}); not switched on: {$why}";
                }
                continue;
            }
            $switches = (int) $this->db->scalar("SELECT COUNT(*) FROM attack_mode_events WHERE zone_id = ? AND action = 'on' AND created_at >= ?", [$zone['id'], gmdate('Y-m-d H:i:s', $now - 21600)]);
            $hold = self::hold($switches, $c);
            try {
                $this->cf->setZoneSetting((string) $zone['cf_zone_id'], 'security_level', 'under_attack');
            } catch (\Throwable $e) {
                $recent = $this->db->scalar("SELECT 1 FROM attack_mode_events WHERE zone_id = ? AND action = 'failed' AND created_at >= ?", [$zone['id'], gmdate('Y-m-d H:i:s', $now - 900)]);
                if (!$recent) {
                    $this->event((int) $zone['id'], 'failed', "{$reason}. Cloudflare refused the switch: {$e->getMessage()}", $now);
                }
                $log[] = "{$name}: could not switch on Under Attack mode: {$e->getMessage()}";
                continue;
            }
            $this->db->update('zones', [
                'attack_mode_since' => $at, 'attack_mode_last_seen' => $at, 'attack_mode_hold_minutes' => $hold,
                'attack_mode_reason' => mb_substr($reason, 0, 255),
            ], 'id = ?', [$zone['id']]);
            $this->event((int) $zone['id'], 'on', "{$reason}. Held for at least {$hold} minutes, then until calm for {$c['calm_minutes']} minutes.", $now);
            $log[] = "{$name}: Under Attack mode on ({$reason})";
        }
        return $log;
    }

    /**
     * An administrator ends the mode now; it isn't switched on again
     * automatically for snooze_minutes.
     * @param array<string, mixed> $zone
     */
    public function end(array $zone, string $who, ?int $now = null): string
    {
        $now ??= time();
        $c = self::config();
        $snooze = gmdate('Y-m-d H:i:s', $now + (int) $c['snooze_minutes'] * 60);
        if (empty($zone['attack_mode_since'])) {
            $this->db->update('zones', ['attack_mode_snooze_until' => $snooze], 'id = ?', [$zone['id']]);
            return "{$zone['name']}: not in Under Attack mode; automatic switching paused for {$c['snooze_minutes']} minutes";
        }
        $line = $this->switchOff($zone, SecurityManager::settingsFor($zone), "ended by {$who}", $now);
        $this->db->update('zones', ['attack_mode_snooze_until' => $snooze], 'id = ?', [$zone['id']]);
        return $line . "; not switched on again automatically for {$c['snooze_minutes']} minutes";
    }

    /** @param array<string, mixed> $zone @param array<string, mixed> $settings */
    private function switchOff(array $zone, array $settings, string $why, int $now): string
    {
        $level = (string) ($settings['security_level'] ?? 'medium');
        if ($this->cf !== null) {
            try {
                $this->cf->setZoneSetting((string) $zone['cf_zone_id'], 'security_level', $level);
            } catch (\Throwable $e) {
                return "{$zone['name']}: could not switch Under Attack mode off yet: {$e->getMessage()}";
            }
        }
        $minutes = (int) round(($now - strtotime($zone['attack_mode_since'] . ' UTC')) / 60);
        $this->db->update('zones', [
            'attack_mode_since' => null, 'attack_mode_last_seen' => null, 'attack_mode_hold_minutes' => null, 'attack_mode_reason' => null,
        ], 'id = ?', [$zone['id']]);
        $this->event((int) $zone['id'], 'off', "Switched off after {$minutes} minutes ({$why}); security level back to {$level}.", $now);
        return "{$zone['name']}: Under Attack mode off ({$why})";
    }

    private function event(int $zoneId, string $action, string $message, int $now): void
    {
        $this->db->insert('attack_mode_events', [
            'zone_id' => $zoneId, 'action' => $action, 'message' => mb_substr($message, 0, 1000), 'created_at' => gmdate('Y-m-d H:i:s', $now),
        ]);
    }
}
