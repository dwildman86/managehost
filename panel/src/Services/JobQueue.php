<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;

/**
 * Jobs are the only channel between the unprivileged panel and the root
 * provisioning worker. The panel writes validated payloads; the worker
 * re-validates them before touching the system.
 */
final class JobQueue
{
    public const MAX_ATTEMPTS = 3;

    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $payload */
    public function dispatch(string $type, array $payload, ?int $createdBy, ?int $siteId = null, ?int $databaseId = null): int
    {
        return $this->db->insert('jobs', [
            'type' => $type,
            'payload' => json_encode($payload, JSON_THROW_ON_ERROR),
            'status' => 'queued',
            'created_by' => $createdBy,
            'site_id' => $siteId,
            'database_id' => $databaseId,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /** Atomically claim the oldest queued job. @return array<string, mixed>|null */
    public function claim(): ?array
    {
        return $this->db->transaction(function (Database $db): ?array {
            $job = $db->first("SELECT * FROM jobs WHERE status = 'queued' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED");
            if ($job === null) {
                return null;
            }
            $db->update('jobs', [
                'status' => 'running',
                'attempts' => (int) $job['attempts'] + 1,
                'started_at' => gmdate('Y-m-d H:i:s'),
            ], 'id = ?', [$job['id']]);
            $job['attempts'] = (int) $job['attempts'] + 1;
            $job['payload'] = json_decode((string) $job['payload'], true, 32, JSON_THROW_ON_ERROR);
            return $job;
        });
    }

    public function log(int $jobId, string $line): void
    {
        $this->db->query(
            "UPDATE jobs SET log = CONCAT(COALESCE(log, ''), ?) WHERE id = ?",
            ['[' . gmdate('H:i:s') . '] ' . $line . "\n", $jobId],
        );
    }

    public function complete(int $jobId): void
    {
        $this->db->update('jobs', ['status' => 'done', 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$jobId]);
    }

    public function fail(int $jobId, string $error, bool $retry): void
    {
        $this->log($jobId, 'ERROR: ' . $error . ($retry ? ' (will retry)' : ''));
        $this->db->update('jobs', [
            'status' => $retry ? 'queued' : 'failed',
            'finished_at' => $retry ? null : gmdate('Y-m-d H:i:s'),
        ], 'id = ?', [$jobId]);
    }

    /** Remove secrets (e.g. one-time database passwords) from a stored payload. */
    public function scrub(int $jobId, array $keys): void
    {
        $payload = $this->db->scalar('SELECT payload FROM jobs WHERE id = ?', [$jobId]);
        $data = json_decode((string) $payload, true) ?: [];
        foreach ($keys as $key) {
            if (array_key_exists($key, $data)) {
                $data[$key] = '[scrubbed]';
            }
        }
        $this->db->update('jobs', ['payload' => json_encode($data, JSON_THROW_ON_ERROR)], 'id = ?', [$jobId]);
    }

    /** Requeue jobs left "running" by a crashed worker. */
    public function recoverStale(int $minutes = 30): int
    {
        return $this->db->query(
            "UPDATE jobs SET status = IF(attempts >= ?, 'failed', 'queued'), log = CONCAT(COALESCE(log, ''), '[recovered] worker stopped while running this job\n')
             WHERE status = 'running' AND started_at < (UTC_TIMESTAMP() - INTERVAL ? MINUTE)",
            [self::MAX_ATTEMPTS, $minutes],
        )->rowCount();
    }
}
