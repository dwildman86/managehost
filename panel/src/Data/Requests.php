<?php
declare(strict_types=1);

namespace ManageHost\Data;

use ManageHost\Core\Database;

/**
 * The panel's side of the Data tab: put a request where the database's
 * server picks it up (Agent), wait for the answer, then clear the result so
 * customer data isn't kept in the control database. The request itself (who,
 * what, when, how many rows) stays as the log.
 */
final class Requests
{
    public const KINDS = ['tables', 'structure', 'rows', 'query', 'save', 'delete'];

    /** @var (\Closure(int): void)|null run instead of waiting (tests: the agent in-process) */
    public static ?\Closure $inline = null;

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @param array<string, mixed> $database @param array<string, mixed> $request
     * @return array<string, mixed> the answer
     */
    public function ask(array $database, string $kind, array $request, ?int $userId, bool $writes = false, ?string $summary = null): array
    {
        $id = $this->submit($database, $kind, $request, $userId, $writes, $summary);
        if (self::$inline !== null) {
            (self::$inline)((int) $database['server_id']);
        }
        return $this->wait($id);
    }

    /** @param array<string, mixed> $database @param array<string, mixed> $request */
    public function submit(array $database, string $kind, array $request, ?int $userId, bool $writes = false, ?string $summary = null): int
    {
        if (!in_array($kind, self::KINDS, true)) {
            throw new BrowserException("Unknown request: {$kind}");
        }
        if (($database['status'] ?? '') !== 'active' || empty($database['server_id'])) {
            throw new BrowserException('The database isn\'t ready yet.');
        }
        return $this->db->insert('db_requests', [
            'database_id' => (int) $database['id'],
            'server_id' => (int) $database['server_id'],
            'user_id' => $userId,
            'kind' => $kind,
            'request' => json_encode($request, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            'writes' => $writes ? 1 : 0,
            'summary' => $summary === null ? null : mb_substr($summary, 0, 2000),
            'status' => 'queued',
            'created_at' => self::now(),
        ]);
    }

    /** @return array<string, mixed> */
    public function wait(int $id, ?float $seconds = null): array
    {
        $deadline = microtime(true) + ($seconds ?? Browser::timeout() + 10);
        $pickup = microtime(true) + 8;
        $sleep = 40_000;
        while (true) {
            $row = $this->db->first('SELECT status, result, error FROM db_requests WHERE id = ?', [$id]);
            if ($row === null) {
                throw new BrowserException('The request has gone.');
            }
            if ($row['status'] === 'done') {
                $this->db->query('UPDATE db_requests SET result = NULL WHERE id = ?', [$id]);
                $out = json_decode((string) $row['result'], true);
                return is_array($out) ? $out : [];
            }
            if ($row['status'] === 'failed') {
                throw new BrowserException((string) $row['error']);
            }
            $now = microtime(true);
            if ($row['status'] === 'queued' && $now > $pickup) {
                // Nobody picked it up: make sure nobody does later.
                if ($this->db->query("UPDATE db_requests SET status = 'expired', error = 'Not picked up', finished_at = UTC_TIMESTAMP(3) WHERE id = ? AND status = 'queued'", [$id])->rowCount() === 1) {
                    throw new BrowserException('The database\'s server didn\'t answer. Its database agent (managehost-dbagent) may be stopped, or the server not updated yet; or it is busy with another long query. Try again in a moment.');
                }
                continue;
            }
            if ($now > $deadline) {
                throw new BrowserException('Still running on the database\'s server. It stops by itself at the time limit; check the History tab for how it ended.');
            }
            usleep($sleep);
            $sleep = min(250_000, (int) ($sleep * 1.5));
        }
    }

    /** Clear old answers nobody collected and keep the log for 90 days (control maintenance). */
    public static function prune(Database $db): void
    {
        $db->query("UPDATE db_requests SET result = NULL WHERE result IS NOT NULL AND created_at < UTC_TIMESTAMP(3) - INTERVAL 10 MINUTE");
        $db->query("UPDATE db_requests SET status = 'expired', error = 'Not picked up' WHERE status = 'queued' AND created_at < UTC_TIMESTAMP(3) - INTERVAL 10 MINUTE");
        $db->query('DELETE FROM db_requests WHERE created_at < UTC_TIMESTAMP(3) - INTERVAL 90 DAY LIMIT 10000');
    }

    public static function now(): string
    {
        $t = microtime(true);
        return gmdate('Y-m-d H:i:s', (int) $t) . sprintf('.%03d', (int) (($t - floor($t)) * 1000));
    }
}
