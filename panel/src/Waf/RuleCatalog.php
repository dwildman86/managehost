<?php
declare(strict_types=1);

namespace ManageHost\Waf;

use ManageHost\Core\Database;

/**
 * WAF rule catalog: metadata for OWASP CRS rules to power the rule browser
 * and exclusion builder UI.
 *
 * Security considerations:
 * - All user input validated and sanitized
 * - Prepared statements for all database queries
 * - Output escaping in views
 * - No raw SQL concatenation
 */
final class RuleCatalog
{
    private const CACHE_TTL = 3600; // 1 hour
    private static ?array $cache = null;
    private static int $cacheTime = 0;

    /**
     * Get all rules, optionally filtered by category and/or search query.
     *
     * @param string $search Search query (matches id, tag, description)
     * @param string $category Category filter (sqli, xss, rce, etc.)
     * @param string $severity Severity filter (critical, high, medium, low)
     * @return array List of rule arrays
     */
    public static function search(string $search = '', string $category = '', string $severity = ''): array
    {
        // Check cache for unfiltered queries
        if ($search === '' && $category === '' && $severity === '') {
            $cached = self::getCached();
            if ($cached !== null) {
                return $cached;
            }
        }

        $db = Database::connection();
        $sql = 'SELECT * FROM waf_rule_catalog WHERE 1=1';
        $params = [];

        if ($category !== '' && in_array($category, self::getCategories(), true)) {
            $sql .= ' AND category = ?';
            $params[] = $category;
        }

        if ($severity !== '' && in_array($severity, ['critical', 'high', 'medium', 'low'], true)) {
            $sql .= ' AND severity = ?';
            $params[] = $severity;
        }

        if ($search !== '') {
            // Sanitize search input to prevent SQL injection via LIKE wildcards
            $search = self::sanitizeSearch($search);
            if ($search !== '') {
                $sql .= ' AND (id LIKE ? OR tag LIKE ? OR description LIKE ?)';
                $searchTerm = "%{$search}%";
                $params[] = $searchTerm;
                $params[] = $searchTerm;
                $params[] = $searchTerm;
            }
        }

        $sql .= ' ORDER BY severity DESC, id ASC';

        $rules = $db->all($sql, $params);

        // Decode JSON fields
        foreach ($rules as &$rule) {
            $rule['example_payloads'] = json_decode((string) $rule['example_payloads'], true) ?: [];
            $rule['common_fp_scenarios'] = json_decode((string) $rule['common_fp_scenarios'], true) ?: [];
        }

        // Cache unfiltered results
        if ($search === '' && $category === '' && $severity === '') {
            self::setCache($rules);
        }

        return $rules;
    }

    /**
     * Get a single rule by ID.
     *
     * @param string $id Rule ID (e.g., '942100')
     * @return array|null Rule data or null if not found
     */
    public static function get(string $id): ?array
    {
        // Validate rule ID format
        if (!preg_match('/^\d{1,7}(?:-\d{1,7})?$/D', $id)) {
            return null;
        }

        $db = Database::connection();
        $rule = $db->first('SELECT * FROM waf_rule_catalog WHERE id = ?', [$id]);

        if ($rule) {
            $rule['example_payloads'] = json_decode((string) $rule['example_payloads'], true) ?: [];
            $rule['common_fp_scenarios'] = json_decode((string) $rule['common_fp_scenarios'], true) ?: [];
        }

        return $rule;
    }

    /**
     * Get rules by category.
     *
     * @param string $category Category name
     * @return array List of rules in that category
     */
    public static function getByCategory(string $category): array
    {
        if (!in_array($category, self::getCategories(), true)) {
            return [];
        }

        return self::search('', $category);
    }

    /**
     * Get all available categories with metadata.
     *
     * @return array Category list with name, description, severity
     */
    public static function getCategories(): array
    {
        return [
            'sqli' => ['name' => 'SQL Injection', 'description' => 'Database injection attacks', 'severity' => 'critical', 'icon' => 'database'],
            'xss' => ['name' => 'Cross-Site Scripting', 'description' => 'JavaScript injection attacks', 'severity' => 'high', 'icon' => 'code'],
            'rce' => ['name' => 'Remote Code Execution', 'description' => 'Command injection attacks', 'severity' => 'critical', 'icon' => 'terminal'],
            'php' => ['name' => 'PHP Injection', 'description' => 'PHP code injection attacks', 'severity' => 'critical', 'icon' => 'php'],
            'file_inclusion' => ['name' => 'File Inclusion', 'description' => 'Local/remote file inclusion', 'severity' => 'high', 'icon' => 'file'],
            'protocol' => ['name' => 'Protocol Violations', 'description' => 'HTTP protocol attacks', 'severity' => 'medium', 'icon' => 'network'],
            'session' => ['name' => 'Session Management', 'description' => 'Session fixation and hijacking', 'severity' => 'medium', 'icon' => 'lock'],
            'scanning' => ['name' => 'Scanning & Recon', 'description' => 'Vulnerability scanners and probes', 'severity' => 'low', 'icon' => 'search'],
            'misc' => ['name' => 'Miscellaneous', 'description' => 'Other attack patterns', 'severity' => 'critical', 'icon' => 'shield'],
        ];
    }

    /**
     * Get rule count by category.
     *
     * @return array Category => count mapping
     */
    public static function getCategoryCounts(): array
    {
        $db = Database::connection();
        $rows = $db->all('SELECT category, COUNT(*) as count FROM waf_rule_catalog GROUP BY category');
        $counts = [];
        foreach ($rows as $row) {
            $counts[$row['category']] = (int) $row['count'];
        }
        return $counts;
    }

    /**
     * Sanitize search query to prevent SQL injection via LIKE wildcards.
     * Escapes special characters and limits length.
     */
    private static function sanitizeSearch(string $search): string
    {
        // Remove potentially dangerous characters
        $search = preg_replace('/[<>"\']/', '', $search);
        // Limit length
        $search = mb_substr($search, 0, 100);
        // Remove multiple spaces
        $search = preg_replace('/\s+/', ' ', $search);
        return trim($search);
    }

    /**
     * Get cached rules if fresh.
     */
    private static function getCached(): ?array
    {
        if (self::$cache !== null && (time() - self::$cacheTime) < self::CACHE_TTL) {
            return self::$cache;
        }
        return null;
    }

    /**
     * Set cache for rules.
     */
    private static function setCache(array $rules): void
    {
        self::$cache = $rules;
        self::$cacheTime = time();
    }

    /**
     * Clear cache (call after seeding or updates).
     */
    public static function clearCache(): void
    {
        self::$cache = null;
        self::$cacheTime = 0;
    }
}
