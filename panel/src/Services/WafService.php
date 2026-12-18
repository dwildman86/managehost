<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Provisioning\Waf;
use ManageHost\Security\Firewall;

/**
 * The web application firewall, panel side: per-site settings and rule
 * exclusions (applied by re-rendering the site's config on every server it
 * runs on), what the WAF has seen, and banning repeat offenders at
 * Cloudflare's edge.
 */
final class WafService
{
    public const MAX_EXCLUSIONS = 200;

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /** @param array<string, mixed> $site */
    public function saveSettings(array $site, string $mode, int $paranoia, int $threshold, bool $autoban, ?int $actor): void
    {
        $errors = [];
        if (!in_array($mode, Waf::MODES, true)) {
            $errors['waf_mode'] = 'Choose off, detect or block.';
        }
        if ($paranoia < 1 || $paranoia > 4) {
            $errors['waf_paranoia'] = 'Paranoia level 1 to 4.';
        }
        if ($threshold < 2 || $threshold > 100) {
            $errors['waf_threshold'] = 'A threshold between 2 and 100 (5 is the CRS default).';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $this->db->update('sites', [
            'waf_mode' => $mode, 'waf_paranoia' => $paranoia, 'waf_threshold' => $threshold, 'waf_autoban' => $autoban ? 1 : 0,
        ], 'id = ?', [$site['id']]);
        $this->apply($site, $actor);
    }

    /** @param array<string, mixed> $site */
    public function addExclusion(array $site, string $ruleIds, string $path, string $target, string $note, ?int $actor): int
    {
        $ruleIds = implode(',', preg_split('/\s*,\s*/', trim($ruleIds)) ?: []); // "attack-xss, attack-sqli" as typed
        $path = trim($path);
        $target = trim($target);
        $errors = [];
        if (!Waf::validRules($ruleIds)) {
            $errors['rule_ids'] = 'A rule id such as 942100, a range such as 941000-941999, or a rule family such as attack-sqli; up to 8 separated by commas.';
        }
        if ($path !== '' && !Waf::validPath($path)) {
            $errors['path_prefix'] = 'A path starting with / (letters, digits and . _ ~ - / only), e.g. /api/upload, optionally for some values of one query parameter: /api.php?a=send,draft.';
        }
        if ($target !== '' && Waf::targets($target) === null) {
            $errors['target'] = 'Up to 8 fields, separated by spaces, such as ARGS:body, ARGS:user[bio], ARGS:json.html, REQUEST_COOKIES:session or REQUEST_HEADERS:x-signature.';
        } elseif ($target !== '' && Waf::hasRange($ruleIds)) {
            $errors['target'] = 'ModSecurity ignores a range for single fields: give rule ids, or rule families such as attack-sqli.';
        }
        if ($target !== '') {
            $target = implode(' ', (array) Waf::targets($target));
        }
        if ((int) $this->db->scalar('SELECT COUNT(*) FROM waf_exclusions WHERE site_id = ?', [$site['id']]) >= self::MAX_EXCLUSIONS) {
            $errors['rule_ids'] = 'This site already has ' . self::MAX_EXCLUSIONS . ' exclusions. Tidy some up first.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $id = $this->db->insert('waf_exclusions', [
            'site_id' => $site['id'], 'rule_ids' => $ruleIds, 'path_prefix' => $path ?: null, 'target' => $target ?: null,
            'note' => mb_substr(trim($note), 0, 255), 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->apply($site, $actor);
        return (int) $id;
    }

    /**
     * The WAF exclusions an application preset needs: added if missing, and those an earlier version of the
     * preset added (and no longer wants) removed. Returns [added, removed]. The caller re-renders the site.
     * @param array<string, mixed> $site
     * @return array{int, int}
     */
    public function applyPreset(array $site, string $preset): array
    {
        $removed = 0;
        foreach (AppPresets::retiredWafExclusions($preset) as [$path, $ids]) {
            $removed += $this->db->query('DELETE FROM waf_exclusions WHERE site_id = ? AND rule_ids = ? AND path_prefix = ? AND target IS NULL', [$site['id'], $ids, $path])->rowCount();
        }
        $added = 0;
        foreach (AppPresets::wafExclusions($preset) as [$path, $ids, $fields, $note]) {
            $target = $fields === '' ? null : implode(' ', (array) Waf::targets($fields));
            $exists = $this->db->scalar(
                'SELECT 1 FROM waf_exclusions WHERE site_id = ? AND rule_ids = ? AND COALESCE(path_prefix, \'\') = ? AND COALESCE(target, \'\') = ?',
                [$site['id'], $ids, $path, (string) $target],
            );
            if (!$exists) {
                $this->db->insert('waf_exclusions', ['site_id' => $site['id'], 'rule_ids' => $ids, 'path_prefix' => $path ?: null, 'target' => $target,
                    'note' => $note, 'created_by' => null, 'created_at' => gmdate('Y-m-d H:i:s')]);
                $added++;
            }
        }
        return [$added, $removed];
    }

    /** @param array<string, mixed> $site */
    public function deleteExclusion(array $site, int $id, ?int $actor): void
    {
        $this->db->query('DELETE FROM waf_exclusions WHERE id = ? AND site_id = ?', [$id, $site['id']]);
        $this->apply($site, $actor);
    }

    public const TEST_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
    public const TEST_TYPES = [
        'form' => 'application/x-www-form-urlencoded',
        'json' => 'application/json',
        'xml' => 'application/xml',
        'text' => 'text/plain',
    ];
    public const TEST_MAX_BODY = 65536;
    public const TEST_MAX_HEADERS = 10;
    /** Headers a test can't set: the tester sets them, or they'd change how nginx reads the request. */
    private const TEST_RESERVED = ['host', 'content-length', 'transfer-encoding', 'connection', 'content-type', 'expect', 'upgrade', 'te', 'trailer', 'proxy-connection', 'keep-alive', 'x-mh-waf-test'];

    /**
     * A test request as typed, checked: [the request, errors by field].
     * @return array{0: array{method: string, path: string, content_type: ?string, body: ?string, headers: list<array{string, string}>}, 1: array<string, string>}
     */
    public static function testRequest(string $method, string $path, string $type, string $body, string $headers): array
    {
        $method = strtoupper(trim($method));
        $path = trim($path);
        $errors = [];
        if (!in_array($method, self::TEST_METHODS, true)) {
            $errors['test_method'] = 'Choose a method.';
        }
        if ($path === '' || $path[0] !== '/' || strlen($path) > 2048 || preg_match('/[\x00-\x20\x7f#]/', $path)) {
            $errors['test_path'] = 'A path starting with /, with its query string if any, and no spaces (encode them as %20 or +): /search?q=hello';
        }
        if ($type !== '' && !isset(self::TEST_TYPES[$type])) {
            $errors['test_type'] = 'Choose a body type.';
        }
        if (strlen($body) > self::TEST_MAX_BODY) {
            $errors['test_body'] = 'Up to 64 KB of body.';
        } elseif ($body !== '' && in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
            $errors['test_body'] = 'Send a body with POST, PUT, PATCH or DELETE.';
        }
        $list = [];
        foreach (preg_split('/\r\n|\n|\r/', trim($headers)) ?: [] as $line) {
            if (trim($line) === '') {
                continue;
            }
            if (!preg_match('/^([A-Za-z0-9-]{1,64})\s*:\s*(.{0,1000})$/D', trim($line), $m) || preg_match('/[\x00-\x08\x0a-\x1f\x7f]/', $m[2])) {
                $errors['test_headers'] = 'One header per line, as Name: value.';
                break;
            }
            if (in_array(strtolower($m[1]), self::TEST_RESERVED, true)) {
                $errors['test_headers'] = "{$m[1]} is set by the tester (choose the body type for Content-Type).";
                break;
            }
            $list[] = [$m[1], trim($m[2])];
        }
        if (count($list) > self::TEST_MAX_HEADERS) {
            $errors['test_headers'] = 'Up to ' . self::TEST_MAX_HEADERS . ' headers.';
        }
        return [[
            'method' => $method, 'path' => $path, 'content_type' => $type !== '' && $body !== '' && isset(self::TEST_TYPES[$type]) ? self::TEST_TYPES[$type] : null,
            'body' => $body !== '' ? $body : null, 'headers' => $list,
        ], $errors];
    }

    /**
     * Queue a live firewall test: the request is sent through the site's real nginx and ModSecurity on one of
     * its servers (WafLiveTest). Returns the test's id.
     * @param array<string, mixed> $site
     */
    public function startTest(array $site, string $method, string $path, string $type, string $body, string $headers, ?int $actor): int
    {
        [$req, $errors] = self::testRequest($method, $path, $type, $body, $headers);
        if ($site['waf_mode'] === 'off') {
            $errors['test_path'] = 'The firewall is off for this site: set it to detect or block first.';
        } elseif ($site['status'] !== 'active') {
            $errors['test_path'] = 'Only a live site can be tested (this one is ' . $site['status'] . ').';
        }
        $server = $this->db->scalar(
            "SELECT p.server_id FROM site_placements p JOIN servers s ON s.id = p.server_id
             WHERE p.site_id = ? AND p.status = 'active' AND COALESCE(s.waf_available, 1) = 1 ORDER BY p.rotation_hold IS NULL DESC, p.server_id LIMIT 1",
            [$site['id']],
        );
        if (!$errors && !$server) {
            $errors['test_path'] = 'None of this site\'s servers can run the firewall right now.';
        }
        if (!$errors && (int) $this->db->scalar('SELECT COUNT(*) FROM waf_live_tests WHERE site_id = ? AND created_at >= ?', [$site['id'], gmdate('Y-m-d H:i:s', time() - 3600)]) >= 60) {
            $errors['test_path'] = '60 tests an hour per site at most. Try again shortly.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $id = (int) $this->db->insert('waf_live_tests', [
            'site_id' => $site['id'], 'server_id' => (int) $server, 'user_id' => $actor, 'method' => $req['method'], 'path' => $req['path'],
            'content_type' => $req['content_type'], 'body' => $req['body'],
            'headers' => $req['headers'] !== [] ? json_encode($req['headers'], JSON_UNESCAPED_SLASHES) : null, 'status' => 'queued', 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->jobs->dispatch('site.waf_test', ['test_id' => $id], $actor, (int) $site['id'], null, (int) $server, null, 0, 10);
        return $id;
    }

    /**
     * A site's test (the latest when no id is given), decoded for the page.
     * @param array<string, mixed> $site
     * @return array<string, mixed>|null
     */
    public function test(array $site, ?int $id = null): ?array
    {
        $row = $id !== null
            ? $this->db->first('SELECT t.*, s.name AS server_name FROM waf_live_tests t LEFT JOIN servers s ON s.id = t.server_id WHERE t.id = ? AND t.site_id = ?', [$id, $site['id']])
            : $this->db->first('SELECT t.*, s.name AS server_name FROM waf_live_tests t LEFT JOIN servers s ON s.id = t.server_id WHERE t.site_id = ? ORDER BY t.id DESC LIMIT 1', [$site['id']]);
        if ($row === null) {
            return null;
        }
        $row['rules'] = (array) json_decode((string) $row['rules'], true);
        $row['headers'] = (array) json_decode((string) $row['headers'], true);
        $row['headers_text'] = implode("\n", array_map(static fn ($h) => "{$h[0]}: {$h[1]}", $row['headers']));
        $row['type'] = (string) (array_search((string) $row['content_type'], self::TEST_TYPES, true) ?: '');
        $row['path_only'] = self::path((string) $row['path']);
        return $row;
    }

    /** Re-render the WAF config on every server running the site. @param array<string, mixed> $site */
    public function apply(array $site, ?int $actor): void
    {
        if (!in_array($site['status'], ['active', 'suspended'], true)) {
            return; // written when the site is installed
        }
        (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.vhost', [], $actor);
    }

    /**
     * What the WAF has seen for a site.
     * @param array<string, mixed> $site
     * @return array<string, mixed>
     */
    public function overview(array $site, int $days = 7): array
    {
        $since = gmdate('Y-m-d H:i:s', time() - $days * 86400);
        $totals = $this->db->first(
            'SELECT COALESCE(SUM(waf_blocked), 0) AS blocked, COALESCE(SUM(waf_detected), 0) AS detected, COALESCE(SUM(requests), 0) AS requests
             FROM site_metrics WHERE site_id = ? AND minute >= ?',
            [$site['id'], $since],
        ) ?? ['blocked' => 0, 'detected' => 0, 'requests' => 0];
        $daily = $this->db->all(
            'SELECT DATE(minute) AS day, SUM(waf_blocked) AS blocked, SUM(waf_detected) AS detected FROM site_metrics
             WHERE site_id = ? AND minute >= ? GROUP BY DATE(minute) ORDER BY day',
            [$site['id'], $since],
        );
        // Top rules: count each rule once per event it appeared in.
        $rules = [];
        $paths = [];
        foreach ($this->db->all('SELECT uri, rule_ids, messages FROM waf_events WHERE site_id = ? AND occurred_at >= ? ORDER BY id DESC LIMIT 5000', [$site['id'], $since]) as $e) {
            $msgs = [];
            foreach ((array) json_decode((string) $e['messages'], true) as $m) {
                $msgs[(string) ($m['id'] ?? '')] = (string) ($m['msg'] ?? '');
            }
            $path = self::path((string) $e['uri']);
            foreach (array_filter(explode(',', (string) $e['rule_ids'])) as $id) {
                $rules[$id] ??= ['id' => $id, 'msg' => $msgs[$id] ?? '', 'count' => 0];
                $rules[$id]['count']++;
                $paths[$id][$path] = ($paths[$id][$path] ?? 0) + 1;
            }
        }
        usort($rules, static fn ($a, $b) => $b['count'] <=> $a['count']);
        foreach ($rules as &$r) {
            arsort($paths[$r['id']]);
            $r['top_path'] = (string) array_key_first($paths[$r['id']]);
        }
        unset($r);
        return [
            'totals' => array_map('intval', $totals),
            'daily' => $daily,
            'rules' => array_slice($rules, 0, 10),
            'ips' => $this->db->all(
                "SELECT client_ip, COUNT(*) AS events, SUM(action = 'blocked') AS blocked, MAX(occurred_at) AS last_seen,
                        (SELECT b.source FROM blocked_ips b WHERE b.ip = e.client_ip LIMIT 1) AS banned
                 FROM waf_events e WHERE site_id = ? AND occurred_at >= ? GROUP BY client_ip ORDER BY events DESC LIMIT 10",
                [$site['id'], $since],
            ),
        ];
    }

    /**
     * Recent events, newest first, optionally for one IP or rule.
     * @param array<string, mixed> $site
     * @return list<array<string, mixed>>
     */
    public function events(array $site, string $ip = '', string $rule = '', int $limit = 100): array
    {
        $sql = 'SELECT e.*, s.name AS server_name FROM waf_events e LEFT JOIN servers s ON s.id = e.server_id WHERE e.site_id = ?';
        $args = [$site['id']];
        if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP)) {
            $sql .= ' AND e.client_ip = ?';
            $args[] = $ip;
        }
        if ($rule !== '' && ctype_digit($rule)) {
            $sql .= ' AND FIND_IN_SET(?, e.rule_ids)';
            $args[] = $rule;
        }
        $rows = $this->db->all($sql . ' ORDER BY e.id DESC LIMIT ' . max(1, min(500, $limit)), $args);
        foreach ($rows as &$row) {
            $row['messages'] = (array) json_decode((string) $row['messages'], true);
            $row['path'] = self::path((string) $row['uri']);
        }
        return $rows;
    }

    /**
     * Ban addresses that keep getting blocked, across every site that allows
     * it, for a limited time. Only blocked requests count: a site in detect
     * mode never gets anyone banned. Returns the addresses banned.
     * @return list<string>
     */
    public function autoban(Firewall $firewall, ?int $now = null): array
    {
        if (!Config::get('waf.autoban', true)) {
            return [];
        }
        $now ??= time();
        $threshold = max(3, (int) Config::get('waf.autoban_threshold', 20));
        $window = max(1, (int) Config::get('waf.autoban_window_minutes', 10));
        $ttl = max(5, (int) Config::get('waf.autoban_ttl_minutes', 60)) * 60;
        $offenders = $this->db->all(
            "SELECT e.client_ip, COUNT(*) AS n, COUNT(DISTINCT e.site_id) AS sites, GROUP_CONCAT(DISTINCT e.rule_ids SEPARATOR ',') AS rules
             FROM waf_events e JOIN sites s ON s.id = e.site_id
             WHERE e.action = 'blocked' AND s.waf_autoban = 1 AND s.waf_mode = 'block' AND e.occurred_at >= ?
             GROUP BY e.client_ip HAVING n >= ? ORDER BY n DESC LIMIT 50",
            [gmdate('Y-m-d H:i:s', $now - $window * 60), $threshold],
        );
        $banned = [];
        foreach ($offenders as $o) {
            $cidr = Firewall::normalize((string) $o['client_ip']);
            if ($cidr === null || $this->db->scalar('SELECT 1 FROM blocked_ips WHERE ip = ?', [$cidr])) {
                continue;
            }
            $rules = implode(',', array_slice(array_unique(array_filter(explode(',', (string) $o['rules']))), 0, 5));
            $reason = "{$o['n']} requests blocked in {$window} min on {$o['sites']} site(s); rules {$rules}";
            try {
                $banned[] = $firewall->ban($cidr, $reason, 'waf', $ttl);
            } catch (ValidationException) {
                // Protected (allowlisted, Cloudflare, our own): never banned.
            }
        }
        return $banned;
    }

    private static function path(string $uri): string
    {
        $path = (string) (@parse_url('http://x' . (str_starts_with($uri, '/') ? $uri : "/{$uri}"), PHP_URL_PATH) ?: '/');
        return Waf::validPath($path) ? $path : '/';
    }
}
