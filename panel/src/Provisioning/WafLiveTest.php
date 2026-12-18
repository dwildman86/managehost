<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Live firewall tests, on the server: a request an administrator wrote is
 * sent through the site's real nginx and ModSecurity, with the site's own
 * rules file (paranoia level, threshold, exclusions), and the verdict is read
 * back out of ModSecurity's audit log. Nothing is simulated.
 *
 * Each site's vhost has a second, loopback-only server block for this (see
 * nginx-site.conf.php). It runs the same rules, then answers 204 itself, so
 * the request never reaches the site's code. A marker rule there, matching a
 * one-time token header, makes ModSecurity write an audit entry for every
 * test request, including those no rule flags. The collector (WafEvents)
 * leaves entries with that marker out, so tests never count as attacks,
 * never reach the events list and never get anyone banned.
 */
final class WafLiveTest
{
    public const HEADER = 'X-MH-WAF-Test';
    /** Only in the test entrance: logs every test request (no other rule uses this id). */
    public const MARKER_RULE = '10990';
    /** CRS's reporting rules: summaries of the others, not matches of their own. */
    private const SUMMARY_RULES = ['980130', '980140', '980145', '980170'];
    /** How much each matching CRS rule adds to the anomaly score, by its severity. */
    private const SEVERITY_SCORE = [2 => 5, 3 => 4, 4 => 3, 5 => 2];
    private const SEVERITY_NAME = [0 => 'emergency', 1 => 'alert', 2 => 'critical', 3 => 'error', 4 => 'warning', 5 => 'notice', 6 => 'info', 7 => 'debug'];

    public function __construct(private readonly Database $db)
    {
    }

    /** The loopback port of the test entrance (0: live tests are off). */
    public static function port(): int
    {
        $port = (int) Config::get('waf.test_port', 8781);
        return $port > 0 && $port < 65536 ? $port : 0;
    }

    /**
     * Run one queued test. Failures are recorded on the test, for the page to show.
     * @param callable(int): void $refreshVhost re-renders the site's vhost (when it predates the test entrance)
     */
    public function run(int $testId, callable $refreshVhost, ?string $auditLog = null): void
    {
        $test = $this->db->first('SELECT * FROM waf_live_tests WHERE id = ?', [$testId]);
        if ($test === null || $test['status'] !== 'queued') {
            return;
        }
        $this->db->update('waf_live_tests', ['status' => 'running'], 'id = ?', [$testId]);
        try {
            $result = $this->send($test, $refreshVhost, $auditLog ?? Waf::auditLog());
            $this->db->update('waf_live_tests', $result + ['status' => 'done', 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$testId]);
        } catch (\Throwable $e) {
            $this->db->update('waf_live_tests', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 500), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$testId]);
        }
    }

    /**
     * @param array<string, mixed> $test
     * @param callable(int): void $refreshVhost
     * @return array<string, mixed> the columns to record
     */
    private function send(array $test, callable $refreshVhost, string $auditLog): array
    {
        $port = self::port();
        if ($port === 0) {
            throw new \RuntimeException('Live tests are switched off on this server (waf.test_port).');
        }
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [(int) $test['site_id']]);
        if ($site === null) {
            throw new \RuntimeException('The site is not on this server.');
        }
        if (!Waf::available()) {
            throw new \RuntimeException('The firewall is not available on this server (ModSecurity did not load in its nginx).');
        }
        if ($site['waf_mode'] === 'off') {
            throw new \RuntimeException('The firewall is off for this site.');
        }
        if (NodeProvisioner::closed($site)) {
            throw new \RuntimeException('The site is suspended or frozen, so its firewall is not running.');
        }
        $vhost = (string) @file_get_contents(Paths::nginxSite((string) $site['domain']));
        if (!str_contains($vhost, "listen 127.0.0.1:{$port};")) {
            $refreshVhost((int) $site['id']); // an older vhost: add the test entrance (nginx reloads)
            usleep(300000);
        }

        $token = bin2hex(random_bytes(16));
        clearstatcache(true, $auditLog);
        $offset = (int) @filesize($auditLog);
        $code = self::request($port, (string) $site['domain'], $test, $token);

        // ModSecurity writes the entry once nginx has answered, in its log phase.
        $line = null;
        for ($i = 0; $i < 30 && $line === null; $i++) {
            $line = self::find($auditLog, $offset, $token);
            if ($line === null) {
                usleep(100000);
            }
        }
        if ($line === null) {
            throw new \RuntimeException("The firewall didn't record the request (HTTP {$code}). Check that the site's firewall settings have been applied on this server.");
        }
        $r = self::analyse($line, $token);
        if ($r === null) {
            throw new \RuntimeException('The firewall\'s record of the request could not be read.');
        }
        $threshold = (int) $site['waf_threshold'];
        $over = $r['blocking'] || $r['score'] >= $threshold;
        return [
            'verdict' => !$over ? 'allowed' : ($r['engine'] === 'Enabled' ? 'blocked' : 'would_block'),
            'mode' => (string) $site['waf_mode'],
            'score' => $r['score'],
            'threshold' => $threshold,
            'rules' => json_encode($r['rules'], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
            'http_status' => $r['http_status'] ?: $code,
        ];
    }

    /** @param array<string, mixed> $test */
    private static function request(int $port, string $domain, array $test, string $token): int
    {
        $method = (string) $test['method'];
        $headers = ['Host: ' . $domain, self::HEADER . ': ' . $token];
        $hasAgent = false;
        foreach ((array) json_decode((string) ($test['headers'] ?? '[]'), true) as $h) {
            if (is_array($h) && count($h) === 2 && preg_match('/^[A-Za-z0-9-]{1,64}$/D', (string) $h[0]) && !preg_match('/[\r\n\0]/', (string) $h[1])) {
                $headers[] = "{$h[0]}: {$h[1]}";
                $hasAgent = $hasAgent || strcasecmp((string) $h[0], 'User-Agent') === 0;
            }
        }
        if (!$hasAgent) {
            $headers[] = 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
        }
        $headers[] = 'Accept: text/html,application/json;q=0.9,*/*;q=0.8';
        $body = (string) ($test['body'] ?? '');
        if ($test['content_type'] !== null && $test['content_type'] !== '') {
            $headers[] = 'Content-Type: ' . $test['content_type'];
        }
        $ch = curl_init("http://127.0.0.1:{$port}" . $test['path']);
        $opts = [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOPROXY => '*', CURLOPT_PROXY => '', CURLOPT_TIMEOUT => 20, CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => false, CURLOPT_PATH_AS_IS => true,
        ];
        if ($method === 'HEAD') {
            $opts[CURLOPT_NOBODY] = true;
        }
        if ($body !== '') {
            $opts[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($ch, $opts);
        if (curl_exec($ch) === false) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new \RuntimeException("The test request could not be sent: {$error}");
        }
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $code;
    }

    /** The audit-log line written since $offset for the request carrying $token. */
    private static function find(string $path, int $offset, string $token): ?string
    {
        clearstatcache(true, $path);
        $size = (int) @filesize($path);
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return null;
        }
        fseek($fh, $size < $offset ? 0 : $offset); // rotated meanwhile: the new file is short
        $found = null;
        while (($line = fgets($fh)) !== false) {
            if (str_ends_with($line, "\n") && str_contains($line, $token)) {
                $found = $line;
                break;
            }
        }
        fclose($fh);
        return $found;
    }

    /**
     * What the firewall made of a test request, from its audit-log line: every rule that matched (not only
     * those that tipped it over), the anomaly score, whether it blocked, and the engine mode.
     * @return array{rules: list<array<string, mixed>>, score: int, blocking: bool, engine: string, http_status: int}|null
     */
    public static function analyse(string $line, string $token): ?array
    {
        $doc = json_decode($line, true);
        $t = is_array($doc) ? ($doc['transaction'] ?? null) : null;
        if (!is_array($t)) {
            return null;
        }
        $headers = array_change_key_case(is_array($t['request']['headers'] ?? null) ? $t['request']['headers'] : [], CASE_LOWER);
        if (!hash_equals($token, (string) ($headers[strtolower(self::HEADER)] ?? ''))) {
            return null;
        }
        $rules = [];
        $total = null;
        $sum = 0;
        $blocking = false;
        foreach ((array) ($t['messages'] ?? []) as $m) {
            $d = is_array($m['details'] ?? null) ? $m['details'] : [];
            $id = (string) ($d['ruleId'] ?? '');
            if (!ctype_digit($id) || $id === self::MARKER_RULE || in_array($id, self::SUMMARY_RULES, true)) {
                continue;
            }
            if (in_array($id, Waf::BLOCKING_RULES, true)) {
                $blocking = true;
                if (preg_match('/Total Score: (\d+)/', (string) ($m['message'] ?? ''), $s)) {
                    $total = (int) $s[1];
                }
                continue;
            }
            $severity = ctype_digit((string) ($d['severity'] ?? '')) ? (int) $d['severity'] : null;
            $engine = in_array($id, Waf::ENGINE_RULES, true);
            $blocking = $blocking || $engine;
            $field = self::field((string) ($d['match'] ?? ''), (string) ($d['data'] ?? ''));
            if (isset($rules[$id])) {
                if ($field !== null && !in_array($field, $rules[$id]['fields'], true) && count($rules[$id]['fields']) < 8) {
                    $rules[$id]['fields'][] = $field;
                }
                continue;
            }
            $pl = null;
            $family = null;
            foreach ((array) ($d['tags'] ?? []) as $tag) {
                if (preg_match('#^paranoia-level/(\d)$#', (string) $tag, $p)) {
                    $pl = (int) $p[1];
                } elseif ($family === null && Waf::validTag((string) $tag)) {
                    $family = (string) $tag;
                }
            }
            $points = !$engine && (int) $id >= 900000 ? (self::SEVERITY_SCORE[$severity] ?? 0) : 0;
            $sum += $points;
            $rules[$id] = [
                'id' => (int) $id,
                'msg' => mb_substr((string) ($m['message'] ?? ''), 0, 200),
                'data' => mb_substr((string) ($d['data'] ?? ''), 0, 300),
                'severity' => self::SEVERITY_NAME[$severity] ?? null,
                'points' => $points,
                'pl' => $pl,
                'family' => $family,
                'fields' => $field !== null ? [$field] : [],
                'engine' => $engine,
            ];
            if (count($rules) >= 40) {
                break;
            }
        }
        return [
            'rules' => array_values($rules),
            'score' => $total ?? $sum,
            'blocking' => $blocking,
            'engine' => (string) ($t['producer']['secrules_engine'] ?? ''),
            'http_status' => (int) ($t['response']['http_code'] ?? 0),
        ];
    }

    /**
     * The request field a rule matched, as an exclusion target (ARGS:q, REQUEST_COOKIES:session), or null when
     * it matched something an exclusion can't name that way (the URI, the whole body, a TX variable).
     */
    public static function field(string $match, string $data): ?string
    {
        $candidates = [];
        if (preg_match_all("/against variable `([^']{1,200})'/", $match, $m)) {
            $candidates = $m[1];
        }
        if (preg_match('/ within ([A-Z_]+:[^:\s]{1,150}):/', $data, $m)) { // libinjection: "XSS data found within ARGS:q: ..."
            $candidates[] = $m[1];
        }
        foreach ($candidates as $c) {
            if (str_contains($c, ':') && Waf::targets($c) !== null) {
                return $c;
            }
        }
        return null;
    }

    /** Control plane: tests are kept for 30 days. */
    public static function prune(Database $db): void
    {
        $db->query('DELETE FROM waf_live_tests WHERE created_at < UTC_TIMESTAMP() - INTERVAL 30 DAY LIMIT 10000');
    }
}
