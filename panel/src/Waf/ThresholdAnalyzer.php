<?php
declare(strict_types=1);

namespace ManageHost\Waf;

use ManageHost\Core\Database;

/**
 * Analyzes WAF events to provide threshold tuning insights.
 * Pre-computes aggregates for performance.
 *
 * Security considerations:
 * - All queries use prepared statements
 * - Cache results to avoid expensive aggregations
 * - Validate all inputs
 */
final class ThresholdAnalyzer
{
    private const CACHE_TTL = 3600; // 1 hour

    /**
     * Analyze historical events to show impact of different thresholds.
     *
     * @param int $siteId Site ID
     * @param int $days Number of days to analyze
     * @return array Analysis results
     */
    public static function analyze(int $siteId, int $days = 7): array
    {
        // Check cache first
        $cacheDate = gmdate('Y-m-d');
        $cached = self::getCache($siteId, $cacheDate);
        if ($cached !== null) {
            return $cached;
        }

        $db = Database::connection();
        $since = gmdate('Y-m-d H:i:s', time() - $days * 86400);

        // Get all events with their scores
        $events = $db->all(
            'SELECT rule_ids, score, uri, action, occurred_at
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= ?
             ORDER BY occurred_at DESC
             LIMIT 50000', // Limit to prevent memory issues
            [$siteId, $since]
        );

        // Build score distribution
        $scoreDistribution = [];
        $ruleContribution = [];
        $totalEvents = count($events);

        foreach ($events as $event) {
            $score = (int) $event['score'];
            $scoreDistribution[$score] = ($scoreDistribution[$score] ?? 0) + 1;

            // Track rule contributions for high-score events
            if ($score >= 10) {
                foreach (explode(',', (string) $event['rule_ids']) as $ruleId) {
                    if ($ruleId !== '') {
                        $ruleContribution[$ruleId] = ($ruleContribution[$ruleId] ?? 0) + 1;
                    }
                }
            }
        }

        // Sort distribution by score
        ksort($scoreDistribution);

        // Calculate impact at each threshold
        $impact = self::calculateImpact($scoreDistribution, $totalEvents);

        // Get top contributors
        arsort($ruleContribution);
        $topContributors = array_slice($ruleContribution, 0, 10, true);

        // Get current site config
        $site = $db->first('SELECT waf_threshold, waf_paranoia FROM sites WHERE id = ?', [$siteId]);
        $currentThreshold = $site ? (int) $site['waf_threshold'] : 5;
        $currentParanoia = $site ? (int) $site['waf_paranoia'] : 1;

        // Get total requests from metrics
        $totalRequests = (int) $db->scalar(
            'SELECT COALESCE(SUM(requests), 0) FROM site_metrics
             WHERE site_id = ? AND minute >= ?',
            [$siteId, $since]
        );

        $result = [
            'analysis_period_days' => $days,
            'score_distribution' => $scoreDistribution,
            'impact_by_threshold' => $impact,
            'top_contributors' => $topContributors,
            'current_threshold' => $currentThreshold,
            'current_paranoia' => $currentParanoia,
            'total_events' => $totalEvents,
            'total_requests' => $totalRequests,
            'analysis_date' => $cacheDate,
        ];

        // Cache result
        self::setCache($siteId, $cacheDate, $result);

        return $result;
    }

    /**
     * Calculate impact of different threshold levels.
     */
    private static function calculateImpact(array $scoreDistribution, int $totalEvents): array
    {
        $impact = [];
        $cumulativeBlocked = 0;

        foreach ($scoreDistribution as $score => $count) {
            $cumulativeBlocked += $count;
            $blockedPercent = $totalEvents > 0 ? round($cumulativeBlocked / $totalEvents * 100, 2) : 0;
            $allowedCount = $totalEvents - $cumulativeBlocked;
            $allowedPercent = $totalEvents > 0 ? round($allowedCount / $totalEvents * 100, 2) : 0;

            $impact[$score] = [
                'threshold' => $score,
                'blocked_count' => $cumulativeBlocked,
                'blocked_percent' => $blockedPercent,
                'allowed_count' => $allowedCount,
                'allowed_percent' => $allowedPercent,
            ];
        }

        // Add standard thresholds if not in distribution
        $standardThresholds = [2, 3, 5, 10, 15, 20, 25, 30, 40, 50, 75, 100];
        foreach ($standardThresholds as $threshold) {
            if (!isset($impact[$threshold])) {
                // Calculate cumulative blocked for this threshold
                $blocked = 0;
                foreach ($scoreDistribution as $score => $count) {
                    if ($score >= $threshold) {
                        $blocked += $count;
                    }
                }

                $blockedPercent = $totalEvents > 0 ? round($blocked / $totalEvents * 100, 2) : 0;
                $allowedCount = $totalEvents - $blocked;
                $allowedPercent = $totalEvents > 0 ? round($allowedCount / $totalEvents * 100, 2) : 0;

                $impact[$threshold] = [
                    'threshold' => $threshold,
                    'blocked_count' => $blocked,
                    'blocked_percent' => $blockedPercent,
                    'allowed_count' => $allowedCount,
                    'allowed_percent' => $allowedPercent,
                ];
            }
        }

        // Sort by threshold
        ksort($impact);

        return $impact;
    }

    /**
     * Get cached analysis if available.
     */
    private static function getCache(int $siteId, string $date): ?array
    {
        $db = Database::connection();
        $row = $db->first(
            'SELECT * FROM waf_threshold_cache
             WHERE site_id = ? AND analysis_date = ?
             AND created_at > (UTC_TIMESTAMP() - INTERVAL ? SECOND)',
            [$siteId, $date, self::CACHE_TTL]
        );

        if ($row) {
            return [
                'analysis_period_days' => 7, // Default, actual value stored in result
                'score_distribution' => json_decode((string) $row['score_distribution'], true) ?: [],
                'impact_by_threshold' => json_decode((string) $row['impact_by_threshold'], true) ?: [],
                'top_contributors' => json_decode((string) $row['top_contributors'], true) ?: [],
                'current_threshold' => 5, // Will be updated by caller
                'current_paranoia' => 1,
                'total_events' => (int) $row['total_events'],
                'total_requests' => (int) $row['total_requests'],
                'analysis_date' => $row['analysis_date'],
            ];
        }

        return null;
    }

    /**
     * Cache analysis result.
     */
    private static function setCache(int $siteId, string $date, array $result): void
    {
        $db = Database::connection();
        $now = gmdate('Y-m-d H:i:s');

        // Use INSERT ... ON DUPLICATE KEY UPDATE
        $db->query(
            'INSERT INTO waf_threshold_cache
                (site_id, analysis_date, score_distribution, impact_by_threshold, top_contributors, total_events, total_requests, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE
                score_distribution = VALUES(score_distribution),
                impact_by_threshold = VALUES(impact_by_threshold),
                top_contributors = VALUES(top_contributors),
                total_events = VALUES(total_events),
                total_requests = VALUES(total_requests),
                created_at = VALUES(created_at)',
            [
                $siteId,
                $date,
                json_encode($result['score_distribution']),
                json_encode($result['impact_by_threshold']),
                json_encode($result['top_contributors']),
                $result['total_events'],
                $result['total_requests'],
                $now,
            ]
        );
    }

    /**
     * Clear cache for a site (call after config changes).
     */
    public static function clearCache(int $siteId): void
    {
        $db = Database::connection();
        $db->query('DELETE FROM waf_threshold_cache WHERE site_id = ?', [$siteId]);
    }

    /**
     * Get rule information for top contributors.
     */
    public static function getRuleInfo(array $ruleIds): array
    {
        if (empty($ruleIds)) {
            return [];
        }

        $db = Database::connection();
        $placeholders = implode(',', array_fill(0, count($ruleIds), '?'));
        $rules = $db->all(
            "SELECT id, tag, category, severity, description
             FROM waf_rule_catalog
             WHERE id IN ({$placeholders})",
            $ruleIds
        );

        $result = [];
        foreach ($rules as $rule) {
            $result[$rule['id']] = $rule;
        }

        return $result;
    }
}
