<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\SiteCommand;

/**
 * Site console: queue a php, composer or artisan command to run as a site's
 * user on the server that hosts it (the first placement), as a site.command job.
 */
final class ConsoleService
{
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * @param array<string, mixed> $site
     * @return int the job ID
     */
    public function run(array $site, string $command, string $dir, int $timeout, ?int $actor, ?int $serverId = null): int
    {
        $command = trim($command);
        if ($site['status'] !== 'active') {
            throw new ValidationException(['command' => "The site is {$site['status']}: commands run only on active sites."]);
        }
        if (($why = \ManageHost\Security\Containment::deployBlocked($this->db, (int) $site['id'])) !== null) {
            throw new ValidationException(['command' => $why]);
        }
        try {
            $argv = SiteCommand::resolve($command, (string) $site['php_version']);
        } catch (ProvisioningException $e) {
            throw new ValidationException(['command' => $e->getMessage()]);
        }
        if ($argv[0] === 'desk-cloud' && \ManageHost\Provisioning\AppPresets::cloudUser($site) === null) {
            throw new ValidationException(['command' => 'desk-cloud commands run on GhostParse Desk cloud sites only.']);
        }
        $dir = trim(str_replace('\\', '/', $dir), '/');
        if ($dir !== '' && (!preg_match('#^[\w.@+-]+(/[\w.@+-]+)*$#', $dir) || preg_match('#(^|/)\.\.?(/|$)#', $dir))) {
            throw new ValidationException(['dir' => 'The folder must be a path inside the site, like current or public/app.']);
        }
        $servers = array_map('intval', array_column((new Placements($this->db))->forSite((int) $site['id']), 'server_id'));
        if ($servers === []) {
            throw new ValidationException(['command' => 'The site is not placed on any server yet.']);
        }
        $serverId = in_array($serverId, $servers, true) ? $serverId : $servers[0];
        $timeout = $timeout > 0 ? SiteCommand::clampTimeout($timeout) : SiteCommand::defaultTimeout();
        // Commands may run migrations: open a schema window on the site's databases for as long as the
        // command may run, and hold the command until it is open. Each server closes it when its time is up.
        $open = DatabaseService::schemaJobs($this->db, (int) $site['id'], true, (int) ceil($timeout / 60) + 5);
        $id = $this->jobs->dispatch('site.command', [
            'site_id' => (int) $site['id'],
            'command' => $command,
            'dir' => $dir,
            'timeout' => $timeout,
        ], $actor, (int) $site['id'], null, $serverId, null, $open !== [] ? 86400 : 0);
        if ($open !== []) {
            // Started either way: if a window failed to open, the command still runs and only table changes fail.
            $unhold = [['type' => 'job.unhold', 'payload' => ['job_id' => $id], 'site_id' => (int) $site['id']]];
            $this->jobs->fanOut($open, $unhold, $actor, $unhold);
        }
        $this->db->insert('audit_log', [
            'user_id' => $actor,
            'action' => 'site.command',
            'details' => mb_substr("{$site['domain']}: {$command}" . ($dir !== '' ? " (in {$dir})" : '') . " · job #{$id}", 0, 1000),
            'ip' => $_SERVER['REMOTE_ADDR'] ?? 'cli',
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        return $id;
    }

    /** Recent console commands for a site. @return list<array<string, mixed>> */
    public function history(int $siteId, int $limit = 15): array
    {
        $rows = $this->db->all(
            "SELECT j.id, j.status, j.payload, j.created_at, j.finished_at, u.name AS user_name
               FROM jobs j LEFT JOIN users u ON u.id = j.created_by
              WHERE j.site_id = ? AND j.type = 'site.command' ORDER BY j.id DESC LIMIT " . max(1, min(100, $limit)),
            [$siteId],
        );
        foreach ($rows as &$row) {
            $payload = json_decode((string) $row['payload'], true) ?: [];
            $row['command'] = (string) ($payload['command'] ?? '');
            $row['dir'] = (string) ($payload['dir'] ?? '');
            unset($row['payload']);
        }
        return $rows;
    }
}
