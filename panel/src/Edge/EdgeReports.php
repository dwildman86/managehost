<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Security\EdgeAnalytics;
use ManageHost\Security\Firewall;
use ManageHost\Security\GeoIp;

/**
 * What the edges report every 30 seconds. Their blocks and challenges wait in
 * edge_pending until their 15-minute bucket is over, then go into the same
 * tables as Cloudflare's (edge_counts, edge_events) as source "wildye", so the
 * security pages, threat map, HUD and correlation see them. Bans an edge hands
 * out become platform bans (every edge, every server, Cloudflare's list), and
 * Under Attack switches are recorded for alerting.
 */
final class EdgeReports
{
    public const SOURCE = 'wildye';
    public const MAX_EVENTS = 5000;
    /** Verdicts stored, and how they're counted (Cloudflare's action names). */
    private const ACTIONS = ['block' => 'block', 'rate_limited' => 'block', 'banned' => 'block', 'challenge' => 'managed_challenge', 'maze' => 'block'];

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @param array<string, mixed> $node
     * @param array<string, mixed> $report
     * @return array{events: int}
     */
    public function receive(array $node, array $report, ?int $now = null): array
    {
        $now ??= time();
        $sites = [];
        foreach ($this->db->all('SELECT id, zone_id, domain FROM sites') as $s) {
            $sites[(int) $s['id']] = $s;
        }
        $rows = [];
        $monitor = [];
        $kept = 0;
        foreach (array_slice((array) ($report['events'] ?? []), 0, self::MAX_EVENTS) as $e) {
            if (!is_array($e)) {
                continue;
            }
            $verdict = (string) ($e['verdict'] ?? '');
            $site = $sites[(int) ($e['site_id'] ?? 0)] ?? null;
            $ip = (string) ($e['ip'] ?? '');
            $at = self::time($e['at'] ?? null, $now);
            if ($verdict === 'attack_on' || $verdict === 'attack_off') {
                if ($site !== null) {
                    $this->attack($site, $verdict === 'attack_on', (string) ($e['reason'] ?? ''), (string) $node['name'], $now);
                }
                continue;
            }
            if ($verdict === 'logged' && $site !== null && filter_var($ip, FILTER_VALIDATE_IP)) {
                // Let through: a log rule, or monitor mode's "would have blocked". Kept apart from what was stopped.
                $monitor[] = [
                    (int) $site['id'], (int) $node['id'], gmdate('Y-m-d H:i:s', $at), mb_substr((string) ($e['rule'] ?? ''), 0, 100),
                    mb_substr((string) ($e['reason'] ?? ''), 0, 255), $ip, mb_substr((string) ($e['method'] ?? ''), 0, 16),
                    mb_substr((string) ($e['uri'] ?? ''), 0, 512), mb_substr((string) ($e['ua'] ?? ''), 0, 512),
                ];
                $kept++;
                continue;
            }
            if (!filter_var($ip, FILTER_VALIDATE_IP) || ($verdict !== 'ban' && (!isset(self::ACTIONS[$verdict]) || $site === null))) {
                continue;
            }
            $until = $verdict === 'ban' ? self::time($e['until'] ?? null, $now + 900) : null;
            $rows[] = [
                (int) $node['id'], $site !== null ? (int) $site['id'] : 0, gmdate('Y-m-d H:i:s', $at), $verdict,
                mb_substr((string) ($e['rule'] ?? ''), 0, 100),
                mb_substr($verdict === 'ban' ? (string) max(60, $until - $at) : (string) ($e['reason'] ?? ''), 0, 255),
                $ip, mb_substr((string) ($e['host'] ?? ''), 0, 253), mb_substr((string) ($e['method'] ?? ''), 0, 16),
                mb_substr((string) ($e['uri'] ?? ''), 0, 512), mb_substr((string) ($e['ua'] ?? ''), 0, 512), mb_substr((string) ($e['request_id'] ?? ''), 0, 32),
            ];
            $kept++;
        }
        foreach (array_chunk($rows, 500) as $chunk) {
            $this->db->query(
                'INSERT INTO edge_pending (node_id, site_id, occurred_at, verdict, rule, reason, client_ip, host, method, uri, user_agent, request_id) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?,?,?,?,?,?,?,?,?,?,?,?)')),
                array_merge(...$chunk),
            );
        }
        foreach (array_chunk($monitor, 500) as $chunk) {
            $this->db->query(
                'INSERT INTO edge_monitor (site_id, node_id, occurred_at, rule, reason, client_ip, method, uri, user_agent) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?,?,?,?,?,?,?,?,?)')),
                array_merge(...$chunk),
            );
        }
        $summary = [
            'at' => gmdate('Y-m-d\TH:i:s\Z', $now),
            'sites' => array_values(array_filter((array) ($report['sites'] ?? []), 'is_array')),
            'counts' => array_filter((array) ($report['counts'] ?? []), static fn ($v) => is_int($v) || is_float($v)),
            // What the edge's build can load (EdgeCerts::FEATURE).
            'features' => array_values(array_filter(array_map('strval', (array) ($report['features'] ?? [])), static fn ($f) => (bool) preg_match('/^[a-z0-9_]{1,40}$/', $f))),
        ] + array_filter([
            // Origin response times since the last report, and the server's health and updates (newer builds).
            'perf' => self::plain($report['perf'] ?? null),
            'system' => self::plain($report['system'] ?? null),
            // What happened to its last update in place (EdgeUpdates).
            'update' => self::plain($report['update'] ?? null),
        ], static fn ($v) => $v !== null);
        $before = json_decode((string) ($node['report'] ?? ''), true);
        (new EdgeMetrics($this->db))->record((int) $node['id'], is_array($before) ? $before : [], $summary, $now);
        $this->db->update('edge_nodes', [
            'version' => mb_substr((string) ($report['version'] ?? ''), 0, 40) ?: null,
            'report' => json_encode($summary, JSON_UNESCAPED_SLASHES),
        ] + (is_array($report['geo'] ?? null) ? ['geo' => self::geo($report['geo'])] : []), 'id = ?', [$node['id']]);
        return ['events' => $kept];
    }

    /**
     * Every minute on the control server: bans to apply, and buckets that are over.
     * @return list<string>
     */
    /** A report's perf or system block: scalars and short lists only, nothing nested deeper. */
    private static function plain(mixed $v): ?array
    {
        if (!is_array($v)) {
            return null;
        }
        $out = [];
        foreach (array_slice($v, 0, 40, true) as $k => $x) {
            if (!is_string($k) || !preg_match('/^[a-z0-9_]{1,40}$/', $k)) {
                continue;
            }
            if (is_int($x) || is_float($x) || is_bool($x)) {
                $out[$k] = $x;
            } elseif (is_string($x)) {
                $out[$k] = mb_substr($x, 0, 200);
            } elseif (is_array($x)) {
                $out[$k] = array_map(static fn ($y) => is_int($y) || is_float($y) ? $y : mb_substr((string) (is_scalar($y) ? $y : ''), 0, 100), array_slice($x, 0, 50, true));
            }
        }
        return $out;
    }

    public function tick(?Firewall $firewall, ?int $now = null): array
    {
        $now ??= time();
        $log = [];
        if (($n = (new EdgeMetrics($this->db))->prune($now)) > 0) {
            $log[] = "removed {$n} old edge server measurement(s)";
        }
        if ($firewall !== null) {
            foreach ($this->db->all("SELECT client_ip, MAX(CAST(reason AS UNSIGNED)) AS ttl, MAX(rule) AS rule, COUNT(*) AS n FROM edge_pending WHERE verdict = 'ban' GROUP BY client_ip LIMIT 200") as $b) {
                try {
                    $cidr = $firewall->ban((string) $b['client_ip'], 'WILDYE firewall: repeated blocks' . ($b['rule'] ? " ({$b['rule']})" : ''), 'edge', max(300, (int) $b['ttl']));
                    $log[] = "banned {$cidr}";
                } catch (\Throwable $e) {
                    $log[] = "could not ban {$b['client_ip']}: {$e->getMessage()}";
                }
                $this->db->query("DELETE FROM edge_pending WHERE verdict = 'ban' AND client_ip = ?", [$b['client_ip']]);
            }
        }
        $ready = intdiv($now, EdgeAnalytics::BUCKET) * EdgeAnalytics::BUCKET;
        $analytics = new EdgeAnalytics($this->db);
        $groups = $this->db->all(
            "SELECT s.zone_id, FLOOR(UNIX_TIMESTAMP(p.occurred_at) / ?) * ? AS bucket
               FROM edge_pending p JOIN sites s ON s.id = p.site_id
              WHERE p.verdict <> 'ban' AND p.occurred_at < ? AND s.zone_id IS NOT NULL
              GROUP BY s.zone_id, bucket ORDER BY bucket",
            [EdgeAnalytics::BUCKET, EdgeAnalytics::BUCKET, gmdate('Y-m-d H:i:s', $ready)],
        );
        // UNIX_TIMESTAMP reads the DATETIME in the session's time zone; the panel's connection is UTC.
        foreach ($groups as $g) {
            $bucket = (int) $g['bucket'];
            $rows = [];
            foreach ($this->db->all(
                "SELECT p.* FROM edge_pending p JOIN sites s ON s.id = p.site_id
                  WHERE s.zone_id = ? AND p.verdict <> 'ban' AND p.occurred_at >= ? AND p.occurred_at < ?",
                [$g['zone_id'], gmdate('Y-m-d H:i:s', $bucket), gmdate('Y-m-d H:i:s', $bucket + EdgeAnalytics::BUCKET)],
            ) as $p) {
                $rows[] = self::asCloudflare($p);
            }
            $n = $analytics->store((int) $g['zone_id'], $bucket, $rows);
            if ($n > 0) {
                $log[] = "{$n} event(s) for zone #{$g['zone_id']} at " . gmdate('H:i', $bucket);
            }
        }
        $this->db->query("DELETE FROM edge_pending WHERE verdict <> 'ban' AND occurred_at < ?", [gmdate('Y-m-d H:i:s', $ready)]);
        // Anything for a site that has gone, or left over after a long outage.
        $this->db->query('DELETE FROM edge_pending WHERE occurred_at < ?', [gmdate('Y-m-d H:i:s', $now - 86400)]);
        $this->db->query('DELETE FROM edge_monitor WHERE occurred_at < ?', [gmdate('Y-m-d H:i:s', $now - 30 * 86400)]);
        return $log;
    }

    /**
     * A row in the shape EdgeAnalytics stores (Cloudflare's field names).
     * @param array<string, mixed> $p
     * @return array<string, mixed>
     */
    public static function asCloudflare(array $p): array
    {
        $verdict = (string) $p['verdict'];
        $rule = match ($verdict) {
            'rate_limited' => 'Rate limit' . ($p['rule'] !== '' ? " ({$p['rule']})" : ''),
            'banned' => 'Banned address',
            'challenge' => $p['rule'] !== '' ? "Browser check ({$p['rule']})" : 'Browser check (Under Attack)',
            default => trim($p['rule'] . ($p['reason'] !== '' ? ": {$p['reason']}" : ''), ': '),
        };
        return [
            'datetime' => gmdate('Y-m-d\TH:i:s\Z', (int) strtotime($p['occurred_at'] . ' UTC')),
            'action' => self::ACTIONS[$verdict] ?? 'block',
            'source' => self::SOURCE,
            'ruleId' => (string) $p['rule'],
            'description' => $rule,
            'rayName' => (string) $p['request_id'],
            'clientIP' => (string) $p['client_ip'],
            'clientCountryName' => GeoIp::country((string) $p['client_ip']) ?? '',
            'clientRequestHTTPHost' => (string) $p['host'],
            'clientRequestHTTPMethodName' => (string) $p['method'],
            'clientRequestPath' => (string) $p['uri'],
            'userAgent' => (string) $p['user_agent'],
        ];
    }

    /** Which geo data an edge has loaded ("country,asn,tor"). @param array<mixed> $geo */
    public static function geo(array $geo): string
    {
        return implode(',', array_values(array_filter(EdgeData::NAMES, static fn ($n) => !empty($geo[$n]))));
    }

    /** @param array<string, mixed> $site */
    private function attack(array $site, bool $on, string $reason, string $node, int $now): void
    {
        if (!$site['zone_id']) {
            return;
        }
        $action = $on ? 'on' : 'off';
        // Each edge switches on its own; one record per site and direction in 10 minutes.
        if ($this->db->scalar(
            "SELECT 1 FROM attack_mode_events WHERE zone_id = ? AND action = ? AND message LIKE 'WILDYE firewall:%' AND created_at >= ?",
            [$site['zone_id'], $action, gmdate('Y-m-d H:i:s', $now - 600)],
        )) {
            return;
        }
        $this->db->insert('attack_mode_events', [
            'zone_id' => $site['zone_id'],
            'action' => $action,
            'message' => mb_substr("WILDYE firewall: Under Attack mode " . ($on ? 'on' : 'off') . " for {$site['domain']} (edge {$node}" . ($reason !== '' ? ": {$reason}" : '') . ')', 0, 1000),
            'created_at' => gmdate('Y-m-d H:i:s', $now),
        ]);
    }

    private static function time(mixed $iso, int $fallback): int
    {
        $t = is_string($iso) ? strtotime($iso) : false;
        return $t !== false && $t > 0 ? $t : $fallback;
    }
}
