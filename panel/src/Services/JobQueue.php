<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;

/**
 * Jobs are the only channel between the unprivileged panel, the root control
 * worker and the node agents.
 *
 *  - server_id NULL  → control-plane job (Cloudflare, certificates, orchestration)
 *  - server_id = N   → runs on node N (system changes on that server)
 *
 * fanOut() queues one child per node and holds the "then" jobs back until every
 * child has succeeded (a barrier), which is how multi-node operations such as
 * "build everywhere, then switch everywhere" stay consistent.
 */
final class JobQueue
{
    public const MAX_ATTEMPTS = 3;

    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $payload */
    public function dispatch(string $type, array $payload, ?int $createdBy, ?int $siteId = null, ?int $databaseId = null, ?int $serverId = null, ?int $barrierId = null, int $delaySeconds = 0, int $priority = 0): int
    {
        return $this->db->insert('jobs', [
            'type' => $type,
            'payload' => json_encode($payload, JSON_THROW_ON_ERROR),
            'status' => 'queued',
            'created_by' => $createdBy,
            'site_id' => $siteId,
            'database_id' => $databaseId,
            'server_id' => $serverId,
            'barrier_id' => $barrierId,
            'run_after' => $delaySeconds > 0 ? gmdate('Y-m-d H:i:s', time() + $delaySeconds) : null,
            'priority' => $priority,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /**
     * Queue children in parallel and the follow-up jobs once all succeed.
     * Each job spec: ['type' => …, 'payload' => […], 'server_id' => ?int, 'site_id' => ?int, 'database_id' => ?int]
     * @param list<array<string, mixed>> $children
     * @param list<array<string, mixed>> $then
     * @param list<array<string, mixed>> $onFail jobs queued instead when any child fails for good
     */
    public function fanOut(array $children, array $then, ?int $createdBy, array $onFail = []): ?int
    {
        if ($children === []) {
            foreach ($then as $job) {
                $this->dispatchSpec($job, $createdBy);
            }
            return null;
        }
        return $this->db->transaction(function () use ($children, $then, $createdBy, $onFail): int {
            $barrier = $this->db->insert('job_barriers', [
                'remaining' => count($children),
                'then_jobs' => json_encode($then, JSON_THROW_ON_ERROR),
                'fail_jobs' => $onFail ? json_encode($onFail, JSON_THROW_ON_ERROR) : null,
                'created_by' => $createdBy,
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            foreach ($children as $child) {
                $this->dispatchSpec($child, $createdBy, $barrier);
            }
            return $barrier;
        });
    }

    /** @param array<string, mixed> $spec */
    private function dispatchSpec(array $spec, ?int $createdBy, ?int $barrierId = null): int
    {
        return $this->dispatch(
            (string) $spec['type'],
            (array) ($spec['payload'] ?? []),
            $createdBy,
            isset($spec['site_id']) ? (int) $spec['site_id'] : null,
            isset($spec['database_id']) ? (int) $spec['database_id'] : null,
            isset($spec['server_id']) ? (int) $spec['server_id'] : null,
            $barrierId,
            (int) ($spec['delay'] ?? 0),
            (int) ($spec['priority'] ?? 0),
        );
    }

    /**
     * Atomically claim the oldest queued job for this server. The control
     * worker also takes control-plane jobs (server_id NULL).
     * @return array<string, mixed>|null
     */
    public function claim(int $serverId = 1, bool $control = true, bool $local = true): ?array
    {
        return $this->db->transaction(function (Database $db) use ($serverId, $control, $local): ?array {
            $job = $db->first(
                "SELECT * FROM jobs WHERE status = 'queued' AND (run_after IS NULL OR run_after <= UTC_TIMESTAMP())
                   AND ((? AND server_id = ?) OR (? AND server_id IS NULL)) ORDER BY priority DESC, id LIMIT 1 FOR UPDATE SKIP LOCKED",
                [$local ? 1 : 0, $serverId, $control ? 1 : 0],
            );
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

    /** Replace a job's log with its output (log viewer results). */
    public function setOutput(int $jobId, string $output): void
    {
        $this->db->update('jobs', ['log' => $output], 'id = ?', [$jobId]);
    }

    public function complete(int $jobId): void
    {
        $this->db->update('jobs', ['status' => 'done', 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$jobId]);
    }

    /** Put a job back to run again later (waiting for a server to reboot, a drain to settle…). */
    public function defer(int $jobId, int $seconds, string $reason): void
    {
        $this->log($jobId, "waiting {$seconds}s: {$reason}");
        $this->db->query(
            "UPDATE jobs SET status = 'queued', attempts = GREATEST(attempts - 1, 0), run_after = UTC_TIMESTAMP() + INTERVAL ? SECOND WHERE id = ?",
            [max(1, $seconds), $jobId],
        );
    }

    public function fail(int $jobId, string $error, bool $retry): void
    {
        $this->log($jobId, 'ERROR: ' . $error . ($retry ? ' (will retry)' : ''));
        $this->db->update('jobs', [
            'status' => $retry ? 'queued' : 'failed',
            'finished_at' => $retry ? null : gmdate('Y-m-d H:i:s'),
        ], 'id = ?', [$jobId]);
    }

    /**
     * Control plane only: release the follow-up jobs of every barrier whose
     * children have all succeeded, and block barriers with a failed child.
     * Barrier state is derived from the children rather than counted by the
     * nodes, so a node can never release (or forge) control-plane work.
     */
    public function releaseBarriers(): int
    {
        $released = 0;
        foreach ($this->db->all('SELECT id FROM job_barriers WHERE remaining > 0 AND failed = 0 ORDER BY id LIMIT 200') as $row) {
            $released += $this->db->transaction(function (Database $db) use ($row): int {
                $barrier = $db->first('SELECT * FROM job_barriers WHERE id = ? FOR UPDATE', [$row['id']]);
                if ($barrier === null || (int) $barrier['remaining'] === 0 || (int) $barrier['failed'] === 1) {
                    return 0;
                }
                $counts = ['done' => 0, 'failed' => 0, 'other' => 0];
                foreach ($db->all('SELECT status, COUNT(*) AS n FROM jobs WHERE barrier_id = ? GROUP BY status', [$barrier['id']]) as $c) {
                    $counts[in_array($c['status'], ['done', 'failed'], true) ? $c['status'] : 'other'] += (int) $c['n'];
                }
                if ($counts['failed'] > 0) {
                    if ($counts['other'] > 0) {
                        return 0; // let the siblings finish before reacting
                    }
                    $db->update('job_barriers', ['failed' => 1, 'remaining' => 0], 'id = ?', [$barrier['id']]);
                    foreach (json_decode((string) ($barrier['fail_jobs'] ?? ''), true) ?: [] as $spec) {
                        $this->dispatchSpec($spec, $barrier['created_by'] !== null ? (int) $barrier['created_by'] : null);
                    }
                    return 0;
                }
                if ($counts['other'] > 0) {
                    $db->update('job_barriers', ['remaining' => $counts['other']], 'id = ?', [$barrier['id']]);
                    return 0;
                }
                $db->update('job_barriers', ['remaining' => 0], 'id = ?', [$barrier['id']]);
                foreach (json_decode((string) $barrier['then_jobs'], true) ?: [] as $spec) {
                    $this->dispatchSpec($spec, $barrier['created_by'] !== null ? (int) $barrier['created_by'] : null);
                }
                return 1;
            });
        }
        return $released;
    }

    /** Remove secrets (passwords, sealed keys) from a stored payload. @param list<string> $keys */
    public function scrub(int $jobId, array $keys): void
    {
        $payload = $this->db->scalar('SELECT payload FROM jobs WHERE id = ?', [$jobId]);
        $data = json_decode((string) $payload, true) ?: [];
        $changed = false;
        foreach ($keys as $key) {
            if (array_key_exists($key, $data)) {
                $data[$key] = '[scrubbed]';
                $changed = true;
            }
        }
        if ($changed) {
            $this->db->update('jobs', ['payload' => json_encode($data, JSON_THROW_ON_ERROR)], 'id = ?', [$jobId]);
        }
    }

    /** Requeue jobs left "running" by a crashed worker on this server. */
    public function recoverStale(int $minutes = 30, ?int $serverId = null, bool $control = true): int
    {
        return $this->db->query(
            "UPDATE jobs SET status = IF(attempts >= ?, 'failed', 'queued'), log = CONCAT(COALESCE(log, ''), '[recovered] worker stopped while running this job\n')
             WHERE status = 'running' AND started_at < (UTC_TIMESTAMP() - INTERVAL ? MINUTE)
               AND (? IS NULL OR server_id = ? OR (? AND server_id IS NULL))",
            [self::MAX_ATTEMPTS, $minutes, $serverId, $serverId, $control ? 1 : 0],
        )->rowCount();
    }
}
