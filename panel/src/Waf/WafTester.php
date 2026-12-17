<?php
declare(strict_types=1);

namespace ManageHost\Waf;

use ManageHost\Core\Database;

/**
 * WAF request simulator: tests requests against rule patterns without
 * actually running ModSecurity. Used for the request simulator UI.
 *
 * Security considerations:
 * - Input validation on all request components
 * - Pattern matching is conservative (may miss some attacks)
 * - Results are for testing only, not production decisions
 * - No code execution
 */
final class WafTester
{
    private const SEVERITY_SCORES = [
        'critical' => 10,
        'high' => 5,
        'medium' => 3,
        'low' => 1,
    ];

    /**
     * Simulate WAF evaluation for a request.
     *
     * @param array $request Request data (method, uri, headers, body, args)
     * @param array $siteConfig Site WAF config (paranoia, threshold)
     * @return array Test results
     */
    public static function simulate(array $request, array $siteConfig): array
    {
        // Validate and sanitize request
        $request = self::validateRequest($request);

        $matchedRules = [];
        $score = 0;

        // Get rule catalog
        $rules = RuleCatalog::search();

        foreach ($rules as $rule) {
            $paranoiaMin = (int) $rule['paranoia_min'];
            $paranoiaMax = (int) $rule['paranoia_max'];

            // Check if rule applies to this paranoia level
            if ($siteConfig['paranoia'] < $paranoiaMin || $siteConfig['paranoia'] > $paranoiaMax) {
                continue;
            }

            // Check if request matches rule pattern
            if (self::matchesPattern($rule, $request)) {
                $ruleScore = self::severityToScore($rule['severity']);
                $matchedRules[] = [
                    'id' => $rule['id'],
                    'tag' => $rule['tag'],
                    'severity' => $rule['severity'],
                    'description' => $rule['description'],
                    'score' => $ruleScore,
                    'example_payloads' => $rule['example_payloads'],
                ];
                $score += $ruleScore;
            }
        }

        $blocked = $score >= $siteConfig['threshold'];

        // Generate suggestions if blocked
        $suggestions = [];
        if ($blocked) {
            $suggestions = self::generateSuggestions($matchedRules, $request);
        }

        return [
            'matched_rules' => $matchedRules,
            'total_score' => $score,
            'blocked' => $blocked,
            'threshold' => $siteConfig['threshold'],
            'paranoia' => $siteConfig['paranoia'],
            'suggestions' => $suggestions,
            'request_summary' => self::summarizeRequest($request),
        ];
    }

    /**
     * Validate and sanitize request data.
     */
    private static function validateRequest(array $request): array
    {
        $validated = [
            'method' => strtoupper(substr((string) ($request['method'] ?? 'GET'), 0, 10)),
            'uri' => substr((string) ($request['uri'] ?? '/'), 0, 2048),
            'headers' => [],
            'body' => substr((string) ($request['body'] ?? ''), 0, 100000), // 100KB limit
            'args' => [],
        ];

        // Validate method
        if (!in_array($validated['method'], ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'], true)) {
            $validated['method'] = 'GET';
        }

        // Validate URI - basic check for valid URI format
        if (!preg_match('/^\/[A-Za-z0-9._~\/:?#@!$&\'()*+,;=%\\[\\]-]*$/D', $validated['uri'])) {
            $validated['uri'] = '/';
        }

        // Parse headers
        if (isset($request['headers']) && is_array($request['headers'])) {
            foreach ($request['headers'] as $name => $value) {
                $name = substr(preg_replace('/[^A-Za-z0-9-]/', '', (string) $name), 0, 100);
                $value = substr((string) $value, 0, 1000);
                if ($name !== '') {
                    $validated['headers'][$name] = $value;
                }
            }
        }

        // Parse args (query parameters)
        if (isset($request['args']) && is_array($request['args'])) {
            foreach ($request['args'] as $key => $value) {
                $key = substr((string) $key, 0, 100);
                $value = is_array($value)
                    ? array_map(fn($v) => substr((string) $v, 0, 1000), $value)
                    : substr((string) $value, 0, 1000);
                if ($key !== '') {
                    $validated['args'][$key] = $value;
                }
            }
        }

        return $validated;
    }

    /**
     * Check if request matches rule pattern.
     * This is a simplified pattern matcher - not all CRS rules are covered.
     */
    private static function matchesPattern(array $rule, array $request): bool
    {
        $category = $rule['category'];
        $uri = $request['uri'];
        $body = $request['body'];
        $args = $request['args'];
        $headers = $request['headers'];

        // Combine all request data for pattern matching
        $allData = $uri . ' ' . $body . ' ' . json_encode($args) . ' ' . json_encode($headers);
        $lowerData = strtolower($allData);

        switch ($category) {
            case 'sqli':
                return self::matchesSqli($lowerData);

            case 'xss':
                return self::matchesXss($lowerData);

            case 'rce':
                return self::matchesRce($lowerData);

            case 'php':
                return self::matchesPhp($lowerData);

            case 'file_inclusion':
                return self::matchesFileInclusion($lowerData);

            case 'protocol':
                return self::matchesProtocol($request);

            case 'session':
                return self::matchesSession($lowerData);

            case 'scanning':
                return self::matchesScanning($request);

            case 'misc':
                return self::matchesMisc($lowerData);

            default:
                return false;
        }
    }

    private static function matchesSqli(string $data): bool
    {
        $patterns = [
            '/\bunion\b.*\bselect\b/i',
            '/\binformation_schema\b/i',
            '/\bsleep\s*\(/i',
            '/\bbenchmark\s*\(/i',
            '/\bload_file\s*\(/i',
            '/\binto\s+outfile\b/i',
            '/[\'"]\s*(or|and)\s*[\'"]?\s*\d+\s*=\s*\d+/i',
            '/--/',
            '/\#/',
            '/\/\*/',
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $data)) {
                return true;
            }
        }
        return false;
    }

    private static function matchesXss(string $data): bool
    {
        $patterns = [
            '/<script[^>]*>/i',
            '/<iframe[^>]*>/i',
            '/<object[^>]*>/i',
            '/<embed[^>]*>/i',
            '/on(error|load|click|mouseover|focus|blur)=/i',
            '/javascript\s*:/i',
            '/vbscript\s*:/i',
            '/data\s*:\s*text\/html/i',
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $data)) {
                return true;
            }
        }
        return false;
    }

    private static function matchesRce(string $data): bool
    {
        $patterns = [
            '/;\s*(cat|ls|pwd|id|whoami|uname|wget|curl|nc|netcat|bash|sh|python|perl|ruby)\b/i',
            '/\|\s*(cat|ls|pwd|id|whoami|uname|wget|curl|nc|netcat|bash|sh|python|perl|ruby)\b/i',
            '/&\s*(cat|ls|pwd|id|whoami|uname|wget|curl|nc|netcat|bash|sh|python|perl|ruby)\b/i',
            '/\$\((cat|ls|pwd|id|whoami|uname|wget|curl|nc|netcat|bash|sh|python|perl|ruby)\b/i',
            '/`(cat|ls|pwd|id|whoami|uname|wget|curl|nc|netcat|bash|sh|python|perl|ruby)\b/i',
            '/\b(eval|exec|system|passthru|shell_exec|popen|proc_open)\s*\(/i',
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $data)) {
                return true;
            }
        }
        return false;
    }

    private static function matchesPhp(string $data): bool
    {
        $patterns = [
            '/\$_(GET|POST|REQUEST|COOKIE|SERVER|SESSION|FILES)\s*\[/i',
            '/\$GLOBALS\s*\[/i',
            '/\b(include|require|include_once|require_once)\s*\(/i',
            '/\b(eval|assert|create_function|call_user_func|call_user_func_array)\s*\(/i',
            '/\$\{[^}]+\}/', // Variable function calls
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $data)) {
                return true;
            }
        }
        return false;
    }

    private static function matchesFileInclusion(string $data): bool
    {
        $patterns = [
            '/\/etc\/passwd/i',
            '/\/etc\/shadow/i',
            '/\/proc\/self\//i',
            '/\/var\/log\//i',
            '/\/var\/www\//i',
            '/\/home\/[^\/]+\//i',
            '/[A-Z]:\\\\/', // Windows paths
            '/\.\.[\\\/]/', // Path traversal
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $data)) {
                return true;
            }
        }
        return false;
    }

    private static function matchesProtocol(array $request): bool
    {
        // Check for suspicious headers
        $headers = $request['headers'];

        // Check for request smuggling indicators
        if (isset($headers['Transfer-Encoding']) && isset($headers['Content-Length'])) {
            return true;
        }

        // Check for response splitting in URI
        if (preg_match('/%0d%0a/i', $request['uri'])) {
            return true;
        }

        return false;
    }

    private static function matchesSession(string $data): bool
    {
        $patterns = [
            '/PHPSESSID\s*=/i',
            '/sessionid\s*=/i',
            '/Set-Cookie:\s*session/i',
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $data)) {
                return true;
            }
        }
        return false;
    }

    private static function matchesScanning(array $request): bool
    {
        // Check User-Agent for scanning tools
        $userAgent = $request['headers']['User-Agent'] ?? '';

        $scannerPatterns = [
            '/nikto/i',
            '/nmap/i',
            '/masscan/i',
            '/sqlmap/i',
            '/nessus/i',
            '/openvas/i',
            '/acunetix/i',
            '/wpscan/i',
            '/gobuster/i',
            '/dirbuster/i',
        ];

        foreach ($scannerPatterns as $pattern) {
            if (preg_match($pattern, $userAgent)) {
                return true;
            }
        }

        return false;
    }

    private static function matchesMisc(string $data): bool
    {
        // Very high anomaly score - multiple patterns detected
        // This is a catch-all for complex attacks
        $patternCount = 0;

        // Count matches across categories
        if (self::matchesSqli($data)) $patternCount++;
        if (self::matchesXss($data)) $patternCount++;
        if (self::matchesRce($data)) $patternCount++;
        if (self::matchesPhp($data)) $patternCount++;

        return $patternCount >= 2; // Multiple attack patterns
    }

    private static function severityToScore(string $severity): int
    {
        return self::SEVERITY_SCORES[$severity] ?? 1;
    }

    /**
     * Generate exclusion suggestions based on matched rules.
     */
    private static function generateSuggestions(array $matchedRules, array $request): array
    {
        $suggestions = [];
        $uri = $request['uri'];

        // Group rules by category
        $byCategory = [];
        foreach ($matchedRules as $rule) {
            $byCategory[$rule['tag']][] = $rule['id'];
        }

        // Suggest path-specific exclusions for API endpoints
        if (preg_match('#^/api/#', $uri) || preg_match('#^/wp-admin/admin-ajax\.php#', $uri)) {
            foreach ($byCategory as $tag => $ruleIds) {
                $suggestions[] = [
                    'type' => 'path_exclusion',
                    'description' => "Exclude {$tag} rules for API endpoint",
                    'rule_ids' => implode(',', $ruleIds),
                    'path_prefix' => dirname($uri),
                    'confidence' => 'medium',
                    'reason' => 'API endpoints often contain special characters that trigger WAF rules',
                ];
            }
        }

        // Suggest field-specific exclusions for JSON bodies
        if (isset($request['headers']['Content-Type']) &&
            str_contains($request['headers']['Content-Type'], 'application/json')) {
            foreach ($byCategory as $tag => $ruleIds) {
                $suggestions[] = [
                    'type' => 'field_exclusion',
                    'description' => "Exclude {$tag} rules for JSON body",
                    'rule_ids' => implode(',', $ruleIds),
                    'field_target' => 'ARGS:json',
                    'confidence' => 'low',
                    'reason' => 'JSON payloads may contain special characters that trigger WAF rules',
                ];
            }
        }

        return $suggestions;
    }

    /**
     * Summarize request for display.
     */
    private static function summarizeRequest(array $request): array
    {
        return [
            'method' => $request['method'],
            'uri' => $request['uri'],
            'header_count' => count($request['headers']),
            'body_size' => strlen($request['body']),
            'arg_count' => count($request['args']),
        ];
    }
}
