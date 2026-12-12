<?php
declare(strict_types=1);

namespace ManageHost\Apm;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Control side of error tracking.
 *
 * fold() turns what the servers found (error_events) into issues
 * (site_errors): one row per problem per site, with how often and when it
 * happened, the page it broke, and the release that was live when it first
 * appeared. A resolved issue that happens again is reopened (a regression);
 * an ignored one only counts.
 */
final class Errors
{
    public const MIGRATION = '051_app_errors_routes.sql';
    /** An issue first seen this long after a release went live is "new in that release". */
    public const NEW_IN_RELEASE_DAYS = 7;
    public const STATUSES = ['open', 'resolved', 'ignored'];

    public function __construct(private readonly Database $db)
    {
    }

    /** @return int events folded */
    public function fold(int $now, int $limit = 2000): int
    {
        $events = $this->db->all('SELECT * FROM error_events ORDER BY id LIMIT ' . max(1, $limit));
        if ($events === []) {
            return 0;
        }
        $at = gmdate('Y-m-d H:i:s', $now);
        $since = $this->trackingSince();
        $this->db->transaction(function () use ($events, $at, $since): void {
            foreach ($events as $e) {
                $issue = $this->db->first('SELECT id, status, resolved_at, last_seen FROM site_errors WHERE site_id = ? AND fingerprint = ?', [$e['site_id'], $e['fingerprint']]);
                if ($issue === null) {
                    $deploy = $this->db->first(
                        "SELECT id, finished_at FROM deployments WHERE site_id = ? AND status IN ('active', 'superseded') AND finished_at IS NOT NULL AND finished_at <= ?
                          ORDER BY finished_at DESC, id DESC LIMIT 1",
                        [$e['site_id'], $e['first_at']],
                    );
                    $new = $deploy !== null && $since !== null && (string) $deploy['finished_at'] > $since
                        && strtotime((string) $e['first_at'] . ' UTC') - strtotime((string) $deploy['finished_at'] . ' UTC') <= self::NEW_IN_RELEASE_DAYS * 86400;
                    $id = $this->db->insert('site_errors', [
                        'site_id' => $e['site_id'], 'fingerprint' => $e['fingerprint'], 'source' => $e['source'], 'level' => $e['level'],
                        'message' => $e['message'], 'file' => $e['file'], 'line' => $e['line'], 'trace' => $e['trace'], 'last_url' => $e['url'],
                        'occurrences' => (int) $e['occurrences'], 'first_seen' => $e['first_at'], 'last_seen' => $e['last_at'],
                        'status' => 'open', 'first_deployment_id' => $deploy['id'] ?? null, 'new_in_release' => $new ? 1 : 0,
                    ]);
                } else {
                    $id = (int) $issue['id'];
                    $set = 'occurrences = occurrences + ?, last_seen = GREATEST(last_seen, ?), first_seen = LEAST(first_seen, ?), line = COALESCE(?, line), trace = COALESCE(trace, ?), last_url = COALESCE(?, last_url)';
                    $params = [(int) $e['occurrences'], $e['last_at'], $e['first_at'], $e['line'], $e['trace'], $e['url']];
                    if ($issue['status'] === 'resolved' && $issue['resolved_at'] !== null && (string) $e['last_at'] > (string) $issue['resolved_at']) {
                        $set .= ", status = 'open', regressed_at = ?, resolved_at = NULL";
                        $params[] = $at;
                    }
                    $params[] = $id;
                    $this->db->query("UPDATE site_errors SET {$set} WHERE id = ?", $params);
                }
                $this->db->query(
                    'INSERT INTO site_error_hours (error_id, hour, occurrences) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE occurrences = occurrences + VALUES(occurrences)',
                    [$id, gmdate('Y-m-d H:00:00', strtotime((string) $e['last_at'] . ' UTC')), (int) $e['occurrences']],
                );
            }
            $this->db->query('DELETE FROM error_events WHERE id <= ?', [(int) end($events)['id']]);
        });
        return count($events);
    }

    /** When error tracking started on this platform (its migration), or null before it has. */
    public function trackingSince(): ?string
    {
        try {
            $v = $this->db->scalar('SELECT applied_at FROM migrations WHERE name = ?', [self::MIGRATION]);
        } catch (\PDOException) {
            return null;
        }
        return $v !== null ? (string) $v : null;
    }

    public function setStatus(int $siteId, int $issueId, string $status, int $now): bool
    {
        if (!in_array($status, self::STATUSES, true)) {
            return false;
        }
        $this->db->update('site_errors', [
            'status' => $status,
            'resolved_at' => $status === 'resolved' ? gmdate('Y-m-d H:i:s', $now) : null,
            'regressed_at' => null,
        ], 'id = ? AND site_id = ?', [$issueId, $siteId]);
        return true;
    }

    /**
     * Issues of a site for the Errors tab.
     * @return list<array<string, mixed>>
     */
    public function issues(int $siteId, string $status, int $now, int $limit = 100): array
    {
        $status = in_array($status, self::STATUSES, true) ? $status : 'open';
        $day = gmdate('Y-m-d H:00:00', $now - 86400);
        return $this->db->all(
            "SELECT e.*, d.commit_sha, d.finished_at AS deployed_at,
                    (SELECT COALESCE(SUM(h.occurrences), 0) FROM site_error_hours h WHERE h.error_id = e.id AND h.hour >= ?) AS last_24h
               FROM site_errors e LEFT JOIN deployments d ON d.id = e.first_deployment_id
              WHERE e.site_id = ? AND e.status = ?
              ORDER BY FIELD(e.level, 'fatal', 'error', 'warning', 'notice', 'deprecated'), e.last_seen DESC
              LIMIT " . max(1, $limit),
            [$day, $siteId, $status],
        );
    }

    /** @return array{open: int, resolved: int, ignored: int, last_24h: int} */
    public function counts(int $siteId, int $now): array
    {
        $out = ['open' => 0, 'resolved' => 0, 'ignored' => 0];
        foreach ($this->db->all('SELECT status, COUNT(*) AS n FROM site_errors WHERE site_id = ? GROUP BY status', [$siteId]) as $r) {
            $out[(string) $r['status']] = (int) $r['n'];
        }
        $out['last_24h'] = (int) $this->db->scalar(
            'SELECT COALESCE(SUM(h.occurrences), 0) FROM site_error_hours h JOIN site_errors e ON e.id = h.error_id WHERE e.site_id = ? AND h.hour >= ?',
            [$siteId, gmdate('Y-m-d H:00:00', $now - 86400)],
        );
        return $out;
    }

    /**
     * Occurrences an hour over the last $hours hours, oldest first.
     * @return list<int>
     */
    public function hourly(int $issueId, int $now, int $hours = 48): array
    {
        $start = intdiv($now, 3600) * 3600 - ($hours - 1) * 3600;
        $out = array_fill(0, $hours, 0);
        foreach ($this->db->all('SELECT hour, occurrences FROM site_error_hours WHERE error_id = ? AND hour >= ?', [$issueId, gmdate('Y-m-d H:i:s', $start)]) as $r) {
            $i = intdiv(strtotime((string) $r['hour'] . ' UTC') - $start, 3600);
            if ($i >= 0 && $i < $hours) {
                $out[$i] += (int) $r['occurrences'];
            }
        }
        return $out;
    }

    /**
     * Issues happening far more than usual: at least $min in the last hour and
     * $factor times their hourly average over the day before.
     * @return list<array<string, mixed>>
     */
    public function spikes(int $now): array
    {
        $min = max(1, (int) Config::get('apm.spike_min', 100));
        $factor = max(1.0, (float) Config::get('apm.spike_factor', 10));
        $hour = gmdate('Y-m-d H:00:00', $now - 3600);
        $day = gmdate('Y-m-d H:00:00', $now - 25 * 3600);
        return $this->db->all(
            "SELECT e.id, e.site_id, e.message, e.level, s.domain, r.recent, COALESCE(b.before_total, 0) AS before_total
               FROM (SELECT error_id, SUM(occurrences) AS recent FROM site_error_hours WHERE hour >= ? GROUP BY error_id HAVING SUM(occurrences) >= ?) r
               JOIN site_errors e ON e.id = r.error_id AND e.status <> 'ignored'
               JOIN sites s ON s.id = e.site_id
               LEFT JOIN (SELECT error_id, SUM(occurrences) AS before_total FROM site_error_hours WHERE hour >= ? AND hour < ? GROUP BY error_id) b ON b.error_id = e.id
              WHERE r.recent >= ? * GREATEST(1, COALESCE(b.before_total, 0) / 24)
              ORDER BY r.recent DESC LIMIT 20",
            [$hour, $min, $day, $hour, $factor],
        );
    }

    /**
     * Errors of a site over a period, for the monthly report.
     * @return array{occurrences: int, new: int, resolved: int}
     */
    public function period(int $siteId, string $from, string $to): array
    {
        return [
            'occurrences' => (int) $this->db->scalar(
                'SELECT COALESCE(SUM(h.occurrences), 0) FROM site_error_hours h JOIN site_errors e ON e.id = h.error_id
                  WHERE e.site_id = ? AND h.hour >= ? AND h.hour < ? AND e.level IN (\'fatal\', \'error\')',
                [$siteId, $from, $to],
            ),
            'new' => (int) $this->db->scalar("SELECT COUNT(*) FROM site_errors WHERE site_id = ? AND first_seen >= ? AND first_seen < ? AND level IN ('fatal', 'error')", [$siteId, $from, $to]),
            'resolved' => (int) $this->db->scalar("SELECT COUNT(*) FROM site_errors WHERE site_id = ? AND status = 'resolved' AND resolved_at >= ? AND resolved_at < ? AND level IN ('fatal', 'error')", [$siteId, $from, $to]),
        ];
    }

    /** Hourly counts for 90 days; issues not seen for 90 days go too. */
    public static function prune(Database $db, int $days = 90): void
    {
        $db->query('DELETE FROM site_error_hours WHERE hour < UTC_TIMESTAMP() - INTERVAL ? DAY LIMIT 50000', [$days]);
        $db->query('DELETE FROM site_errors WHERE last_seen < UTC_TIMESTAMP() - INTERVAL ? DAY LIMIT 5000', [$days]);
        $db->query('DELETE FROM route_stats WHERE hour < UTC_TIMESTAMP() - INTERVAL ? DAY LIMIT 50000', [min($days, (int) Config::get('apm.route_days', 30))]);
        try {
            $db->query('DELETE FROM slow_queries WHERE hour < UTC_TIMESTAMP() - INTERVAL ? DAY LIMIT 50000', [min($days, (int) Config::get('apm.route_days', 30))]);
        } catch (\PDOException) {
            // not migrated yet
        }
        // Left behind by a server that was removed before the control server folded them.
        $db->query('DELETE FROM error_events WHERE last_at < UTC_TIMESTAMP() - INTERVAL 2 DAY LIMIT 50000');
    }
}
