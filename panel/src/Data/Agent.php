<?php
declare(strict_types=1);

namespace ManageHost\Data;

use ManageHost\Core\Database;
use PDO;

/**
 * managehost-dbagent: picks up the panel's Data tab requests for the databases
 * on this server, a few times a second, and answers them (Browser).
 *
 * Requests older than a minute are never started: the panel has stopped
 * waiting for them, and a late write would surprise whoever asked.
 */
final class Agent
{
    /** Seconds a queued request stays worth starting. */
    public const FRESH = 60;

    private ?PDO $root = null;

    /** @param \Closure(): PDO $connect MySQL root on this server */
    public function __construct(private readonly Database $db, private readonly \Closure $connect, private readonly int $serverId)
    {
    }

    /** Answer what's waiting. Returns how many requests were handled. */
    public function tick(): int
    {
        $done = 0;
        $queued = $this->db->all(
            'SELECT id FROM db_requests WHERE server_id = ? AND status = \'queued\' AND created_at > UTC_TIMESTAMP(3) - INTERVAL ' . self::FRESH . ' SECOND ORDER BY id LIMIT 20',
            [$this->serverId],
        );
        foreach ($queued as $q) {
            $claimed = $this->db->query("UPDATE db_requests SET status = 'running', started_at = UTC_TIMESTAMP(3) WHERE id = ? AND status = 'queued'", [$q['id']])->rowCount();
            if ($claimed !== 1) {
                continue;
            }
            $this->answer((int) $q['id']);
            $done++;
        }
        return $done;
    }

    private function answer(int $id): void
    {
        $started = microtime(true);
        $req = $this->db->first('SELECT * FROM db_requests WHERE id = ?', [$id]);
        try {
            $database = $req === null ? null : $this->db->first("SELECT id, name, server_id, status FROM `databases` WHERE id = ? AND server_id = ?", [$req['database_id'], $this->serverId]);
            if ($database === null) {
                throw new BrowserException('This database is no longer on that server.');
            }
            $payload = json_decode((string) $req['request'], true);
            $browser = new Browser($this->root(), $database);
            $kind = (string) $req['kind'];
            if (in_array($kind, ['query', 'save', 'delete'], true) && (int) $req['writes'] === 1) {
                $payload['write'] = true;
            } elseif ($kind === 'query') {
                $payload['write'] = false;
            } elseif (in_array($kind, ['save', 'delete'], true)) {
                throw new BrowserException('Changes need to be confirmed in the panel first.');
            }
            $result = $browser->handle($kind, is_array($payload) ? $payload : []);
            $json = json_encode($result, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            $this->db->query(
                "UPDATE db_requests SET status = 'done', result = ?, rows_returned = ?, affected = ?, duration_ms = ?, finished_at = UTC_TIMESTAMP(3) WHERE id = ?",
                [$json, isset($result['rows']) && is_array($result['rows']) ? count($result['rows']) : null, isset($result['affected']) ? (int) $result['affected'] : null, (int) round((microtime(true) - $started) * 1000), $id],
            );
        } catch (\Throwable $e) {
            $message = $e instanceof BrowserException || $e instanceof \mysqli_sql_exception ? $e->getMessage() : 'The database server could not answer: ' . $e->getMessage();
            if (!$e instanceof BrowserException) {
                fwrite(STDERR, sprintf("[%s] request #%d: %s\n", gmdate('c'), $id, $e->getMessage()));
            }
            if ($e instanceof \PDOException) {
                $this->root = null;
            }
            $this->db->query(
                "UPDATE db_requests SET status = 'failed', error = ?, duration_ms = ?, finished_at = UTC_TIMESTAMP(3) WHERE id = ?",
                [mb_substr($message, 0, 2000), (int) round((microtime(true) - $started) * 1000), $id],
            );
        }
    }

    private function root(): PDO
    {
        if ($this->root !== null) {
            try {
                $this->root->query('SELECT 1');
                return $this->root;
            } catch (\Throwable) {
                $this->root = null;
            }
        }
        $this->root = ($this->connect)();
        $this->root->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        return $this->root;
    }

    /** The service: answer requests until stopped. */
    public function run(callable $stop): void
    {
        $idle = 0;
        $failures = 0;
        while (!$stop()) {
            try {
                $n = $this->tick();
                $failures = 0;
            } catch (\Throwable $e) {
                fwrite(STDERR, sprintf("[%s] %s\n", gmdate('c'), $e->getMessage()));
                // The control database went away: systemd starts a fresh process with a new connection.
                if (++$failures >= 5) {
                    throw $e;
                }
                $n = 0;
                sleep(2);
            }
            if ($n > 0) {
                $idle = 0;
                continue;
            }
            // Quick while someone is using the Data tab, gentler when nobody is.
            $idle++;
            usleep($idle < 200 ? 150_000 : 500_000);
            if ($idle === 600) {
                Browser::closeAll();
            }
        }
        Browser::closeAll();
    }
}
