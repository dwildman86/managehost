<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * Queue workers, the scheduler and Redis for a site (panel side). Every change
 * queues one control-plane job that re-plans the services on every server.
 */
final class AppConfigService
{
    public const MAX_WORKERS = 10;

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /** @param array<string, mixed> $site */
    public function saveWorker(array $site, string $name, string $command, int $processes, ?int $actor): void
    {
        $name = strtolower(trim($name));
        $errors = [];
        if (!preg_match('/^[a-z0-9][a-z0-9-]{0,39}$/', $name)) {
            $errors['worker_name'] = 'Use lowercase letters, digits and hyphens (e.g. default, emails).';
        }
        if (($e = self::commandError($command)) !== null) {
            $errors['worker_command'] = $e;
        }
        if ($processes < 1 || $processes > 16) {
            $errors['worker_processes'] = 'Between 1 and 16 processes.';
        }
        $exists = $this->db->scalar('SELECT id FROM site_workers WHERE site_id = ? AND name = ?', [$site['id'], $name]);
        if (!$exists && (int) $this->db->scalar('SELECT COUNT(*) FROM site_workers WHERE site_id = ?', [$site['id']]) >= self::MAX_WORKERS) {
            $errors['worker_name'] = 'A site can have up to ' . self::MAX_WORKERS . ' worker programs.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $this->db->query(
            'INSERT INTO site_workers (site_id, name, command, processes, created_at) VALUES (?, ?, ?, ?, UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE command = VALUES(command), processes = VALUES(processes)',
            [$site['id'], $name, trim($command), $processes],
        );
        $this->apply($site, $actor);
    }

    /** @param array<string, mixed> $site */
    public function deleteWorker(array $site, int $workerId, ?int $actor): void
    {
        $this->db->query('DELETE FROM site_workers WHERE id = ? AND site_id = ?', [$workerId, $site['id']]);
        $this->apply($site, $actor);
    }

    /** @param array<string, mixed> $site */
    public function setScheduler(array $site, string $command, ?int $actor): void
    {
        $command = trim($command);
        if ($command !== '' && ($e = self::commandError($command)) !== null) {
            throw new ValidationException(['scheduler_command' => $e]);
        }
        $this->db->update('sites', ['scheduler_command' => $command ?: null], 'id = ?', [$site['id']]);
        $this->apply($site, $actor);
    }

    /** @param array<string, mixed> $site */
    public function setRedis(array $site, bool $enabled, int $maxMemoryMb, ?int $actor): void
    {
        if ($maxMemoryMb < 16 || $maxMemoryMb > 8192) {
            throw new ValidationException(['redis_maxmemory_mb' => 'Between 16 MB and 8 GB.']);
        }
        $this->db->update('sites', ['redis_enabled' => $enabled ? 1 : 0, 'redis_maxmemory_mb' => $maxMemoryMb], 'id = ?', [$site['id']]);
        $this->apply($site, $actor);
    }

    /** Queue one re-plan (coalesced: nothing new if one is already waiting). @param array<string, mixed> $site */
    public function apply(array $site, ?int $actor): void
    {
        if (!in_array($site['status'], ['active', 'suspended'], true)) {
            return; // applied when provisioning finishes
        }
        if ($this->db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'site.app_sync' AND status = 'queued' LIMIT 1", [$site['id']])) {
            return;
        }
        $this->jobs->dispatch('site.app_sync', ['site_id' => (int) $site['id']], $actor, (int) $site['id']);
    }

    private static function commandError(string $command): ?string
    {
        $command = trim($command);
        if ($command === '') {
            return 'Enter a command, e.g. php artisan queue:work --sleep=3 --tries=3';
        }
        if (strlen($command) > 500 || preg_match('/[\x00-\x1f\x7f]/', $command)) {
            return 'One line, up to 500 characters.';
        }
        return null;
    }
}
