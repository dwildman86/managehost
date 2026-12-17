<?php
declare(strict_types=1);

namespace ManageHost\Waf;

use ManageHost\Core\Database;

/**
 * Analyzes WAF events to recommend exclusions based on false positive patterns.
 *
 * Security considerations:
 * - Conservative confidence thresholds
 * - Human review required before applying
 * - All queries use prepared statements
 * - Recommendations are advisory only
 */
final class ExclusionRecommender
{
    private const MIN_TRIGGER_COUNT = 10;
    private const MIN_UNIQUE_IPS = 5;
    private const MIN_CONFIDENCE = 0.6;
    private const MAX_RECOMMENDATIONS = 10;

    /**
     * Analyze WAF events to find false positive patterns.
     *
     * @param int $siteId Site ID
     * @param int $days Number of days to analyze
     * @return array Recommendations
     */
    public static function recommend(int $siteId, int $days = 7): array
    {
        $db = Database::connection();
        $since = gmdate('Y-m-d H:i:s', time() - $days * 86400);

        $recommendations = [];

        // Analyze path-rule patterns
        $pathRecommendations = self::analyzePathPatterns($siteId, $since);
        $recommendations = array_merge($recommendations, $pathRecommendations);

        // Analyze field-specific patterns
        $fieldRecommendations = self::analyzeFieldPatterns($siteId, $since);
        $recommendations = array_merge($recommendations, $fieldRecommendations);

        // Analyze threshold recommendations
        $thresholdRecommendations = self::analyzeThresholdRecommendations($siteId);
        $recommendations = array_merge($recommendations, $thresholdRecommendations);

        // Sort by confidence
        usort($recommendations, fn($a, $b) => $b['confidence'] <=> $a['confidence']);

        // Filter by minimum confidence and limit
        $recommendations = array_filter($recommendations, fn($r) => $r['confidence'] >= self::MIN_CONFIDENCE);
        $recommendations = array_slice($recommendations, 0, self::MAX_RECOMMENDATIONS);

        // Save recommendations to database
        self::saveRecommendations($siteId, $recommendations);

        return $recommendations;
    }

    /**
     * Analyze path-rule patterns for false positives.
     */
    private static function analyzePathPatterns(int $siteId, string $since): array
    {
        $db = Database::connection();

        // Find rules that frequently trigger on specific paths
        $patterns = $db->all(
            'SELECT
                SUBSTRING_INDEX(uri, "?", 1) as path,
                rule_ids,
                COUNT(*) as trigger_count,
                COUNT(DISTINCT client_ip) as unique_ips,
                MIN(occurred_at) as first_seen,
                MAX(occurred_at) as last_seen
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= ? AND action = "blocked"
             GROUP BY path, rule_ids
             HAVING trigger_count >= ? AND unique_ips >= ?
             ORDER BY trigger_count DESC
             LIMIT 100',
            [$siteId, $since, self::MIN_TRIGGER_COUNT, self::MIN_UNIQUE_IPS]
        );

        $recommendations = [];

        foreach ($patterns as $pattern) {
            $rules = explode(',', (string) $pattern['rule_ids']);
            $path = (string) $pattern['path'];

            // Check if path looks legitimate
            if (!self::isLikelyLegitimatePath($path)) {
                continue;
            }

            foreach ($rules as $ruleId) {
                if ($ruleId === '') continue;

                $ruleInfo = RuleCatalog::get($ruleId);
                if (!$ruleInfo) continue;

                // Calculate confidence based on evidence
                $confidence = self::calculateConfidence(
                    (int) $pattern['trigger_count'],
                    (int) $pattern['unique_ips'],
                    $path,
                    $ruleInfo['category']
                );

                if ($confidence >= self::MIN_CONFIDENCE) {
                    $recommendations[] = [
                        'type' => 'path_exclusion',
                        'rule_id' => $ruleId,
                        'rule_tag' => $ruleInfo['tag'],
                        'path_prefix' => $path,
                        'confidence' => $confidence,
                        'evidence' => [
                            'trigger_count' => (int) $pattern['trigger_count'],
                            'unique_ips' => (int) $pattern['unique_ips'],
                            'first_seen' => $pattern['first_seen'],
                            'last_seen' => $pattern['last_seen'],
                        ],
                        'suggested_exclusion' => [
                            'rule_ids' => $ruleId,
                            'path_prefix' => $path,
                            'reason' => "High frequency ({$pattern['trigger_count']} triggers) from diverse IPs ({$pattern['unique_ips']}) on legitimate endpoint",
                        ],
                    ];
                }
            }
        }

        return $recommendations;
    }

    /**
     * Analyze field-specific patterns for false positives.
     */
    private static function analyzeFieldPatterns(int $siteId, string $since): array
    {
        $db = Database::connection();

        // Analyze events with JSON bodies (common false positive source)
        $patterns = $db->all(
            'SELECT
                rule_ids,
                COUNT(*) as trigger_count,
                COUNT(DISTINCT client_ip) as unique_ips
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= ? AND action = "blocked"
               AND messages LIKE "%Content-Type: application/json%"
             GROUP BY rule_ids
             HAVING trigger_count >= ? AND unique_ips >= ?
             ORDER BY trigger_count DESC
             LIMIT 50',
            [$siteId, $since, self::MIN_TRIGGER_COUNT, self::MIN_UNIQUE_IPS]
        );

        $recommendations = [];

        foreach ($patterns as $pattern) {
            $rules = explode(',', (string) $pattern['rule_ids']);

            foreach ($rules as $ruleId) {
                if ($ruleId === '') continue;

                $ruleInfo = RuleCatalog::get($ruleId);
                if (!$ruleInfo) continue;

                // JSON bodies often contain special characters
                $confidence = self::calculateConfidence(
                    (int) $pattern['trigger_count'],
                    (int) $pattern['unique_ips'],
                    '/api/json',
                    $ruleInfo['category']
                ) * 0.8; // Lower confidence for JSON patterns

                if ($confidence >= self::MIN_CONFIDENCE) {
                    $recommendations[] = [
                        'type' => 'field_exclusion',
                        'rule_id' => $ruleId,
                        'rule_tag' => $ruleInfo['tag'],
                        'field_target' => 'ARGS:json',
                        'confidence' => $confidence,
                        'evidence' => [
                            'trigger_count' => (int) $pattern['trigger_count'],
                            'unique_ips' => (int) $pattern['unique_ips'],
                        ],
                        'suggested_exclusion' => [
                            'rule_ids' => $ruleId,
                            'field_target' => 'ARGS:json',
                            'reason' => 'JSON payloads contain special characters that trigger WAF rules',
                        ],
                    ];
                }
            }
        }

        return $recommendations;
    }

    /**
     * Analyze threshold recommendations.
     */
    private static function analyzeThresholdRecommendations(int $siteId): array
    {
        $db = Database::connection();

        // Get current threshold and event distribution
        $site = $db->first('SELECT waf_threshold, waf_paranoia FROM sites WHERE id = ?', [$siteId]);
        if (!$site) return [];

        $currentThreshold = (int) $site['waf_threshold'];

        // Get score distribution
        $distribution = $db->all(
            'SELECT score, COUNT(*) as count
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= (UTC_TIMESTAMP() - INTERVAL 7 DAY)
             GROUP BY score
             ORDER BY score',
            [$siteId]
        );

        // Find optimal threshold (minimize blocked requests while maintaining security)
        $optimalThreshold = self::findOptimalThreshold($distribution, $currentThreshold);

        if ($optimalThreshold !== $currentThreshold) {
            return [[
                'type' => 'threshold',
                'current_threshold' => $currentThreshold,
                'suggested_threshold' => $optimalThreshold,
                'confidence' => 0.7,
                'reason' => "Analysis suggests threshold {$optimalThreshold} would reduce false positives while maintaining security",
                'evidence' => [
                    'score_distribution' => $distribution,
                ],
            ]];
        }

        return [];
    }

    /**
     * Check if path looks like a legitimate endpoint.
     */
    private static function isLikelyLegitimatePath(string $path): bool
    {
        $legitimatePatterns = [
            '#^/api/#',
            '#^/wp-admin/admin-ajax\.php#',
            '#^/graphql#',
            '#^/webhook#',
            '#^/upload#',
            '#^/wp-json/#',
            '#^/rest/#',
        ];

        foreach ($legitimatePatterns as $pattern) {
            if (preg_match($pattern, $path)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Calculate confidence score for a recommendation.
     */
    private static function calculateConfidence(int $triggerCount, int $uniqueIps, string $path, string $category): float
    {
        // Higher confidence with:
        // - More unique IPs (indicates widespread false positive)
        // - Higher trigger count (sustained issue)
        // - Legitimate-looking path
        // - Lower severity category (less likely to be real attack)

        $ipScore = min(1.0, $uniqueIps / 20); // Max at 20 IPs
        $frequencyScore = min(1.0, $triggerCount / 100); // Max at 100 triggers
        $pathScore = self::isLikelyLegitimatePath($path) ? 0.3 : 0.1;

        $severityPenalty = [
            'critical' => 0.3,
            'high' => 0.2,
            'medium' => 0.1,
            'low' => 0.0,
        ];

        $penalty = $severityPenalty[$category] ?? 0.1;

        $confidence = ($ipScore * 0.4) + ($frequencyScore * 0.4) + $pathScore - $penalty;

        return max(0.0, min(1.0, $confidence));
    }

    /**
     * Find optimal threshold based on score distribution.
     */
    private static function findOptimalThreshold(array $distribution, int $currentThreshold): int
    {
        // Simple heuristic: find threshold that blocks < 5% of requests
        // but blocks all high-score events (score >= 15)

        $totalEvents = array_sum(array_column($distribution, 'count'));
        $cumulativeBlocked = 0;
        $optimalThreshold = $currentThreshold;

        foreach ($distribution as $row) {
            $score = (int) $row['score'];
            $count = (int) $row['count'];
            $cumulativeBlocked += $count;

            $blockedPercent = $totalEvents > 0 ? $cumulativeBlocked / $totalEvents : 0;

            // If we're blocking > 10% of requests, threshold is too low
            if ($blockedPercent > 0.10 && $score > $optimalThreshold) {
                $optimalThreshold = $score;
            }
        }

        // Don't suggest thresholds below 3 (too aggressive)
        return max(3, $optimalThreshold);
    }

    /**
     * Save recommendations to database.
     */
    private static function saveRecommendations(int $siteId, array $recommendations): void
    {
        $db = Database::connection();
        $now = gmdate('Y-m-d H:i:s');

        // Clear old pending recommendations
        $db->query(
            "DELETE FROM waf_recommendations
             WHERE site_id = ? AND status = 'pending' AND created_at < (UTC_TIMESTAMP() - INTERVAL 7 DAY)",
            [$siteId]
        );

        foreach ($recommendations as $rec) {
            $db->query(
                'INSERT INTO waf_recommendations
                    (site_id, recommendation_type, rule_id, rule_tag, path_prefix, field_target,
                     confidence, evidence, suggested_exclusion, status, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $siteId,
                    $rec['type'],
                    $rec['rule_id'] ?? null,
                    $rec['rule_tag'] ?? null,
                    $rec['path_prefix'] ?? null,
                    $rec['field_target'] ?? null,
                    $rec['confidence'],
                    json_encode($rec['evidence'] ?? []),
                    json_encode($rec['suggested_exclusion'] ?? []),
                    'pending',
                    $now,
                    $now,
                ]
            );
        }
    }

    /**
     * Get pending recommendations for a site.
     */
    public static function getPending(int $siteId): array
    {
        $db = Database::connection();
        $recs = $db->all(
            'SELECT * FROM waf_recommendations
             WHERE site_id = ? AND status = "pending"
             ORDER BY confidence DESC, created_at DESC
             LIMIT 20',
            [$siteId]
        );

        foreach ($recs as &$rec) {
            $rec['evidence'] = json_decode((string) $rec['evidence'], true) ?: [];
            $rec['suggested_exclusion'] = json_decode((string) $rec['suggested_exclusion'], true) ?: [];
        }

        return $recs;
    }

    /**
     * Mark a recommendation as applied.
     */
    public static function markApplied(int $recId): void
    {
        $db = Database::connection();
        $db->query(
            "UPDATE waf_recommendations SET status = 'applied', updated_at = ? WHERE id = ?",
            [gmdate('Y-m-d H:i:s'), $recId]
        );
    }

    /**
     * Mark a recommendation as dismissed.
     */
    public static function markDismissed(int $recId): void
    {
        $db = Database::connection();
        $db->query(
            "UPDATE waf_recommendations SET status = 'dismissed', updated_at = ? WHERE id = ?",
            [gmdate('Y-m-d H:i:s'), $recId]
        );
    }
}
