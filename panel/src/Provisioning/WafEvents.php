<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Collects WAF events on each server: reads ModSecurity's JSON audit log
 * incrementally (offset + inode, so rotation is handled), keeps only requests
 * the WAF blocked or would have blocked, and writes them through the node's
 * restricted view (a server only ever records its own events).
 *
 * Exact per-minute counts go to site_metrics; detail rows are capped per site
 * per run, so an attack can't flood the database. Request headers, cookies
 * and bodies are never stored: only the method, URI, user agent and the rules
 * that matched (with the matched data, shortened).
 */
final class WafEvents
{
    public const MAX_DETAIL_PER_SITE = 500;
    private const MAX_BYTES_PER_RUN = 50_000_000;

    public function __construct(private readonly Database $db)
    {
    }

    public function collect(int $serverId, ?string $logPath = null, ?string $statePath = null): int
    {
        $logPath ??= Waf::auditLog();
        $statePath ??= rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/waf.json';
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];

        $sites = [];
        foreach ($this->db->all("SELECT s.id, s.domain FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE p.status = 'active'", [$serverId]) as $s) {
            $sites[strtolower((string) $s['domain'])] = (int) $s['id'];
        }

        $events = $this->read($logPath, $state);
        $detail = [];
        $counts = [];
        foreach ($events as $event) {
            $siteId = $sites[$event['host']] ?? $sites[preg_replace('/^www\./', '', $event['host'])] ?? null;
            if ($siteId === null) {
                continue;
            }
            $minute = substr($event['occurred_at'], 0, 16) . ':00';
            $counts[$siteId][$minute][$event['action']] = ($counts[$siteId][$minute][$event['action']] ?? 0) + 1;
            $detail[$siteId] ??= 0;
            if (++$detail[$siteId] > self::MAX_DETAIL_PER_SITE) {
                continue;
            }
            unset($event['host']);
            $this->db->query(
                'INSERT IGNORE INTO waf_events (site_id, server_id, occurred_at, unique_id, action, client_ip, method, uri, status, score, rule_ids, messages, user_agent)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$siteId, $serverId, $event['occurred_at'], $event['unique_id'], $event['action'], $event['client_ip'], $event['method'], $event['uri'],
                 $event['status'], $event['score'], $event['rule_ids'], json_encode($event['messages'], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), $event['user_agent']],
            );
        }
        foreach ($counts as $siteId => $minutes) {
            foreach ($minutes as $minute => $c) {
                $this->db->query(
                    'INSERT INTO site_metrics (site_id, server_id, minute, waf_blocked, waf_detected) VALUES (?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE waf_blocked = waf_blocked + VALUES(waf_blocked), waf_detected = waf_detected + VALUES(waf_detected)',
                    [$siteId, $serverId, $minute, $c['blocked'] ?? 0, $c['detected'] ?? 0],
                );
            }
        }
        if (!is_dir(dirname($statePath))) {
            @mkdir(dirname($statePath), 0700, true);
        }
        file_put_contents($statePath, json_encode($state));
        return count($events);
    }

    /**
     * New relevant events since the saved offset.
     * @param array<string, mixed> $state updated in place
     * @return list<array<string, mixed>>
     */
    private function read(string $path, array &$state): array
    {
        clearstatcache(true, $path);
        $stat = is_link($path) ? false : @stat($path);
        if ($stat === false) {
            return [];
        }
        $offset = (int) ($state['offset'] ?? 0);
        if (($state['inode'] ?? null) !== $stat['ino'] || $offset > $stat['size']) {
            $offset = isset($state['inode']) ? 0 : (int) $stat['size']; // first run: no backfill
        }
        $state['inode'] = $stat['ino'];
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return [];
        }
        fseek($fh, $offset);
        $out = [];
        $read = 0;
        $tz = self::systemTimezone();
        while (($line = fgets($fh)) !== false) {
            if (!str_ends_with($line, "\n")) {
                break; // still being written
            }
            $read += strlen($line);
            $event = self::parse($line, $tz);
            if ($event !== null) {
                $out[] = $event;
            }
            if ($read >= self::MAX_BYTES_PER_RUN) {
                break;
            }
        }
        fclose($fh);
        $state['offset'] = $offset + $read;
        return $out;
    }

    /**
     * One audit-log line to an event, or null when the WAF did not (or would
     * not have) blocked the request.
     * @return array<string, mixed>|null
     */
    public static function parse(string $line, ?\DateTimeZone $tz = null): ?array
    {
        $doc = json_decode($line, true);
        $t = is_array($doc) ? ($doc['transaction'] ?? null) : null;
        if (!is_array($t) || !is_array($t['messages'] ?? null)) {
            return null;
        }
        $ids = [];
        $messages = [];
        $score = null;
        $blocking = false;
        foreach ($t['messages'] as $m) {
            $d = is_array($m['details'] ?? null) ? $m['details'] : [];
            $id = (string) ($d['ruleId'] ?? '');
            if (!ctype_digit($id)) {
                continue;
            }
            if ($id === WafLiveTest::MARKER_RULE) {
                return null; // a live test from the panel (only the test entrance has this rule): not an attack
            }
            if (in_array($id, Waf::BLOCKING_RULES, true)) {
                $blocking = true;
                if (preg_match('/Total Score: (\d+)/', (string) ($m['message'] ?? ''), $s)) {
                    $score = (int) $s[1];
                }
                continue;
            }
            if (in_array($id, Waf::ENGINE_RULES, true)) {
                $blocking = true;
            }
            if ($id === '980130' || $id === '980140' || isset($ids[$id])) {
                continue; // CRS's correlation summary, or a rule matching twice
            }
            $ids[$id] = true;
            if (count($messages) < 10) {
                $pl = null;
                foreach ((array) ($d['tags'] ?? []) as $tag) {
                    if (preg_match('#^paranoia-level/(\d)$#', (string) $tag, $p)) {
                        $pl = (int) $p[1];
                    }
                }
                $messages[] = [
                    'id' => (int) $id,
                    'msg' => mb_substr((string) ($m['message'] ?? ''), 0, 200),
                    'data' => mb_substr((string) ($d['data'] ?? ''), 0, 300),
                    'pl' => $pl,
                ];
            }
        }
        if (!$blocking) {
            return null;
        }
        $req = is_array($t['request'] ?? null) ? $t['request'] : [];
        $headers = array_change_key_case(is_array($req['headers'] ?? null) ? $req['headers'] : [], CASE_LOWER);
        $host = strtolower(preg_replace('/:\d+$/', '', trim((string) ($headers['host'] ?? ''))) ?? '');
        $ip = (string) ($t['client_ip'] ?? '');
        if ($host === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }
        try {
            $when = new \DateTimeImmutable((string) ($t['time_stamp'] ?? 'now'), $tz ?? new \DateTimeZone('UTC'));
        } catch (\Exception) {
            $when = new \DateTimeImmutable('now');
        }
        $engine = (string) ($t['producer']['secrules_engine'] ?? '');
        return [
            'host' => $host,
            'occurred_at' => gmdate('Y-m-d H:i:s', $when->getTimestamp()),
            'unique_id' => mb_substr((string) ($t['unique_id'] ?? bin2hex(random_bytes(8))), 0, 64),
            'action' => $engine === 'Enabled' ? 'blocked' : 'detected',
            'client_ip' => $ip,
            'method' => mb_substr((string) ($req['method'] ?? ''), 0, 16),
            'uri' => mb_substr((string) ($req['uri'] ?? ''), 0, 1024),
            'status' => (int) ($t['response']['http_code'] ?? 0),
            'score' => $score,
            'rule_ids' => mb_substr(implode(',', array_keys($ids)), 0, 255),
            'messages' => $messages,
            'user_agent' => mb_substr((string) ($headers['user-agent'] ?? ''), 0, 255),
        ];
    }

    /** ModSecurity writes local time; nginx runs in the system time zone. */
    private static function systemTimezone(): \DateTimeZone
    {
        $name = trim((string) @file_get_contents('/etc/timezone'));
        if ($name === '' && is_link('/etc/localtime')) {
            $name = (string) preg_replace('#^.*/zoneinfo/#', '', (string) readlink('/etc/localtime'));
        }
        try {
            return new \DateTimeZone($name !== '' ? $name : 'UTC');
        } catch (\Exception) {
            return new \DateTimeZone('UTC');
        }
    }

    /** Control plane: keep WAF events for a while (counts live on in site_metrics). */
    public static function prune(Database $db): void
    {
        $db->query('DELETE FROM waf_events WHERE occurred_at < UTC_TIMESTAMP() - INTERVAL ? DAY LIMIT 50000', [(int) Config::get('waf.retention_days', 30)]);
    }
}
