<?php
declare(strict_types=1);

namespace ManageHost\Apm;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/** A site's kept traces: the list, one trace put together, and pruning (control server). */
final class Traces
{
    public const RANGES = ['1h' => 3600, '24h' => 86400, '7d' => 7 * 86400];
    public const PAGE = 50;

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @param array{range?: string, only?: string, route?: string, q?: string, min_ms?: int, kind?: string} $filters
     * @return list<array<string, mixed>>
     */
    public function list(int $siteId, array $filters, int $page = 1, ?int $now = null): array
    {
        [$where, $args] = $this->where($siteId, $filters, $now ?? time());
        $offset = (max(1, $page) - 1) * self::PAGE;
        return $this->db->all(
            "SELECT id, trace_id, server_id, has_root, started_at, duration_ms, name, kind, method, route, http_status, error, error_type, error_message,
                    span_count, dropped_spans, service, reason, deployment_id
               FROM traces WHERE {$where} ORDER BY started_at DESC, id DESC LIMIT " . (self::PAGE + 1) . " OFFSET {$offset}",
            $args,
        );
    }

    /** @param array<string, mixed> $filters @return array{0: string, 1: list<mixed>} */
    private function where(int $siteId, array $filters, int $now): array
    {
        $seconds = self::RANGES[$filters['range'] ?? '24h'] ?? self::RANGES['24h'];
        $where = 'site_id = ? AND started_at >= ? AND has_root = 1';
        $args = [$siteId, gmdate('Y-m-d H:i:s', $now - $seconds)];
        if (($filters['only'] ?? '') === 'errors') {
            $where .= ' AND error = 1';
        } elseif (($filters['only'] ?? '') === 'slow') {
            $where .= " AND reason = 'slow'";
        }
        if (in_array($filters['kind'] ?? '', Tracing::KINDS, true)) {
            $where .= ' AND kind = ?';
            $args[] = $filters['kind'];
        }
        if (($filters['route'] ?? '') !== '') {
            $where .= ' AND route = ?';
            $args[] = mb_substr((string) $filters['route'], 0, 255);
        }
        if (($filters['min_ms'] ?? 0) > 0) {
            $where .= ' AND duration_ms >= ?';
            $args[] = (int) $filters['min_ms'];
        }
        if (($filters['q'] ?? '') !== '') {
            $like = '%' . addcslashes(mb_substr((string) $filters['q'], 0, 200), '%_\\') . '%';
            $where .= ' AND (name LIKE ? OR route LIKE ? OR error_type LIKE ? OR error_message LIKE ? OR trace_id = ?)';
            array_push($args, $like, $like, $like, $like, strtolower(trim((string) $filters['q'])));
        }
        return [$where, $args];
    }

    /** @return array{total: int, errors: int, slow: int, p95: ?int, last_at: ?string} */
    public function summary(int $siteId, string $range, ?int $now = null): array
    {
        $now ??= time();
        $since = gmdate('Y-m-d H:i:s', $now - (self::RANGES[$range] ?? self::RANGES['24h']));
        $row = $this->db->first(
            "SELECT COUNT(*) AS total, SUM(error) AS errors, SUM(reason = 'slow') AS slow FROM traces WHERE site_id = ? AND started_at >= ? AND has_root = 1",
            [$siteId, $since],
        ) ?? [];
        return [
            'total' => (int) ($row['total'] ?? 0),
            'errors' => (int) ($row['errors'] ?? 0),
            'slow' => (int) ($row['slow'] ?? 0),
            'last_at' => $this->db->scalar('SELECT MAX(created_at) FROM traces WHERE site_id = ?', [$siteId]) ?: null,
        ];
    }

    /** Routes with kept traces in the range, slowest first: the filter's choices. @return list<string> */
    public function routes(int $siteId, string $range, ?int $now = null): array
    {
        $since = gmdate('Y-m-d H:i:s', ($now ?? time()) - (self::RANGES[$range] ?? self::RANGES['24h']));
        return array_map('strval', array_column($this->db->all(
            'SELECT route, MAX(duration_ms) AS slowest FROM traces WHERE site_id = ? AND started_at >= ? AND has_root = 1 AND route IS NOT NULL
              GROUP BY route ORDER BY slowest DESC LIMIT 100',
            [$siteId, $since],
        ), 'route'));
    }

    /**
     * One trace, every part of it joined up: spans in tree order with their depth and
     * times from the trace's start, the summary of its first part, and what's missing.
     * @return ?array{trace: array<string, mixed>, spans: list<array<string, mixed>>, total_us: int, parts: int, servers: list<int>}
     */
    public function find(int $siteId, string $traceId): ?array
    {
        if (preg_match('/^[0-9a-f]{32}$/', $traceId) !== 1) {
            return null;
        }
        $rows = $this->db->all('SELECT * FROM traces WHERE site_id = ? AND trace_id = ? ORDER BY has_root DESC, started_at LIMIT 50', [$siteId, $traceId]);
        if ($rows === []) {
            return null;
        }
        // Each part's span times are from its own first span: line them up on the trace's start.
        $t0 = min(array_map(static fn ($r) => self::micros((string) $r['started_at']), $rows));
        $spans = [];
        foreach ($rows as $r) {
            $offset = self::micros((string) $r['started_at']) - $t0;
            foreach (Tracing::unpack((string) $r['spans']) as $s) {
                if (!is_array($s) || !is_string($s['id'] ?? null) || isset($spans[$s['id']])) {
                    continue;
                }
                $s['s'] = (int) $s['s'] + $offset;
                $s['server_id'] = (int) $r['server_id'];
                $spans[$s['id']] = $s;
            }
        }
        $ordered = self::tree(array_values($spans));
        $total = 1;
        foreach ($ordered as $s) {
            $total = max($total, (int) $s['s'] + (int) $s['d']);
        }
        $trace = $rows[0];
        unset($trace['spans']);
        return [
            'trace' => $trace,
            'spans' => $ordered,
            'total_us' => $total,
            'parts' => count($rows),
            'servers' => array_values(array_unique(array_map('intval', array_column($rows, 'server_id')))),
        ];
    }

    /**
     * Spans in the order a waterfall shows them: each parent followed by its children by start
     * time, with 'depth'. Spans whose parent isn't here (a part that didn't arrive) start new trees.
     * @param list<array<string, mixed>> $spans
     * @return list<array<string, mixed>>
     */
    public static function tree(array $spans): array
    {
        $ids = [];
        foreach ($spans as $s) {
            $ids[$s['id']] = true;
        }
        $children = [];
        $roots = [];
        foreach ($spans as $s) {
            $parent = (string) ($s['p'] ?? '');
            if ($parent !== '' && isset($ids[$parent]) && $parent !== $s['id']) {
                $children[$parent][] = $s;
            } else {
                $s['orphan'] = $parent !== '';
                $roots[] = $s;
            }
        }
        $byStart = static fn ($a, $b) => [(int) $a['s'], (string) $a['id']] <=> [(int) $b['s'], (string) $b['id']];
        usort($roots, $byStart);
        $out = [];
        $seen = [];
        $walk = static function (array $s, int $depth) use (&$walk, &$out, &$seen, &$children, $byStart): void {
            if (isset($seen[$s['id']]) || $depth > 64) {
                return; // a loop in bad data, or absurdly deep
            }
            $seen[$s['id']] = true;
            $s['depth'] = $depth;
            $out[] = $s;
            $kids = $children[$s['id']] ?? [];
            usort($kids, $byStart);
            foreach ($kids as $k) {
                $walk($k, $depth + 1);
            }
        };
        foreach ($roots as $r) {
            $walk($r, 0);
        }
        return $out;
    }

    /** Microseconds since the epoch of a DATETIME(3). */
    private static function micros(string $datetime): int
    {
        [$sec, $frac] = array_pad(explode('.', $datetime, 2), 2, '0');
        return (int) strtotime($sec . ' UTC') * 1_000_000 + (int) str_pad(substr($frac, 0, 6), 6, '0');
    }

    /** Traces past the retention period, a batch at a time. */
    public static function prune(Database $db, ?int $now = null): int
    {
        $before = gmdate('Y-m-d H:i:s', ($now ?? time()) - max(1, (int) Config::get('tracing.retention_days', 7)) * 86400);
        $total = 0;
        do {
            $n = $db->query('DELETE FROM traces WHERE created_at < ? LIMIT 5000', [$before])->rowCount();
            $total += $n;
        } while ($n === 5000);
        return $total;
    }
}
