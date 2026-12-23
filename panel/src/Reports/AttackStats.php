<?php
declare(strict_types=1);

namespace ManageHost\Reports;

use ManageHost\Core\Database;

/**
 * Attacks stopped across the whole platform in the last 7 days, for the
 * public website. Totals only: no site, customer, domain or address is ever
 * in it, and the figures are rounded down so they can't be used to follow one
 * customer's traffic from hour to hour.
 *
 * - Edge: Cloudflare blocks, plus challenges nobody got through. Challenges
 *   from "I'm Under Attack" mode (source securitylevel) are left out, because
 *   that mode challenges real visitors too.
 * - Firewall: requests our web application firewall blocked on the servers,
 *   scanners the probe monitor throttled or banned, and addresses banned
 *   platform-wide.
 */
final class AttackStats
{
    public const DAYS = 7;
    public const CACHE_SECONDS = 600;

    private const BLOCK_ACTIONS = "'block','drop','connection_close','force_connection_close','deny'";

    public function __construct(private readonly Database $db)
    {
    }

    /** @return array{days: int, edge: int, firewall: int, total: int, waf: int, probes: int, bans: int, from: string, to: string, updated: string} */
    public function compute(?int $now = null): array
    {
        $now ??= time();
        $from = gmdate('Y-m-d H:i:s', $now - self::DAYS * 86400);
        $edge = $this->db->all(
            "SELECT COALESCE(SUM(CASE WHEN action IN (" . self::BLOCK_ACTIONS . ") THEN events END), 0) AS blocked,
                    COALESCE(SUM(CASE WHEN source <> 'securitylevel' AND action LIKE '%challenge' THEN events END), 0) AS challenged,
                    COALESCE(SUM(CASE WHEN source <> 'securitylevel' AND (action LIKE '%solved' OR action LIKE '%bypassed') THEN events END), 0) AS passed
               FROM edge_counts WHERE bucket >= ?",
            [$from],
        )[0] ?? [];
        $edgeStopped = (int) ($edge['blocked'] ?? 0) + max(0, (int) ($edge['challenged'] ?? 0) - (int) ($edge['passed'] ?? 0));
        $waf = (int) $this->db->scalar("SELECT COUNT(*) FROM waf_events WHERE action = 'blocked' AND occurred_at >= ?", [$from]);
        $probes = (int) $this->db->scalar("SELECT COUNT(*) FROM probe_alerts WHERE action IN ('throttled','banned') AND occurred_at >= ?", [$from]);
        $bans = (int) $this->db->scalar('SELECT COUNT(*) FROM blocked_ips WHERE created_at >= ?', [$from]);

        return self::shape($edgeStopped, $waf, $probes, $bans, $now);
    }

    /**
     * Rounded public figures (pure; unit-tested).
     * @return array{days: int, edge: int, firewall: int, total: int, waf: int, probes: int, bans: int, from: string, to: string, updated: string}
     */
    public static function shape(int $edge, int $waf, int $probes, int $bans, int $now): array
    {
        $edge = self::round($edge);
        $firewall = self::round($waf + $probes);
        return [
            'days' => self::DAYS,
            'edge' => $edge,
            'firewall' => $firewall,
            'total' => $edge + $firewall,
            'waf' => self::round($waf),
            'probes' => self::round($probes),
            'bans' => self::round($bans),
            'from' => gmdate('Y-m-d\TH:i:s\Z', $now - self::DAYS * 86400),
            'to' => gmdate('Y-m-d\TH:i:s\Z', $now),
            'updated' => gmdate('Y-m-d\TH:i:s\Z', $now),
        ];
    }

    /** Down to 2 significant figures over 100 (12,345 → 12,000), so small changes don't show. */
    public static function round(int $n): int
    {
        if ($n < 100) {
            return max(0, $n);
        }
        $step = 10 ** ((int) floor(log10($n)) - 1);
        return intdiv($n, $step) * $step;
    }

    /** compute(), worked out at most every 10 minutes. */
    public function cached(?string $file = null, ?int $now = null): array
    {
        $now ??= time();
        $file ??= sys_get_temp_dir() . '/managehost-attack-stats.json';
        $data = is_file($file) ? json_decode((string) @file_get_contents($file), true) : null;
        if (is_array($data) && isset($data['total'], $data['updated']) && $now - (int) strtotime((string) $data['updated']) < self::CACHE_SECONDS) {
            return $data;
        }
        $data = $this->compute($now);
        $tmp = $file . '.' . getmypid();
        if (@file_put_contents($tmp, json_encode($data)) !== false) {
            @rename($tmp, $file);
        }
        return $data;
    }
}
