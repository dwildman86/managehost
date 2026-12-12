<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Control-plane side of a deployment.
 *
 *   1. resolve the commit once (so every node builds exactly the same code)
 *   2. build the release on every node in parallel   (nothing live changes)
 *   3. only when every build succeeded: switch every node's `current` link
 *   4. record the result; on failure clean up, or put back the previous release
 *
 * Rollback skips straight to step 3 with an earlier release: instant, because
 * the old release is still on disk.
 */
final class Deployer
{
    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    public function start(int $deploymentId, ?int $actor): void
    {
        $d = $this->deployment($deploymentId);
        $site = $this->site((int) $d['site_id']);
        if (!$site['deploy_repo'] || !$site['deploy_branch']) {
            $this->fail($deploymentId, 'No repository is configured for this site');
            throw new ProvisioningException('No repository is configured for this site');
        }
        $this->db->update('deployments', ['status' => 'building'], 'id = ?', [$deploymentId]);
        try {
            $key = $site['deploy_key_sealed'] ? Sealer::fromVault((string) $site['deploy_key_sealed']) : null;
            $git = new Git($this->system);
            $cache = Paths::repoCache((string) $site['system_user']);
            $git->mirror($cache, (string) $site['deploy_repo'], $key);
            $commit = $git->resolve($cache, (string) ($d['commit_sha'] ?: $site['deploy_branch']));
            if ($d['commit_sha'] && !$git->onBranch($cache, $commit['sha'], (string) $site['deploy_branch'])) {
                throw new ProvisioningException("Commit {$commit['sha']} is not on {$site['deploy_branch']}");
            }
            $this->db->update('deployments', ['commit_sha' => $commit['sha'], 'commit_message' => $commit['message'], 'branch' => $site['deploy_branch']], 'id = ?', [$deploymentId]);
            $this->system->log("deploying {$site['deploy_branch']} @ " . substr($commit['sha'], 0, 12) . " – {$commit['message']}");

            $children = [];
            foreach ((new Placements($this->db))->forSite((int) $site['id']) as $i => $p) {
                if (!$p['public_key']) {
                    throw new ProvisioningException("Node {$p['server_name']} has no key yet");
                }
                $this->db->query(
                    "INSERT INTO deployment_nodes (deployment_id, server_id, status) VALUES (?, ?, 'queued') ON DUPLICATE KEY UPDATE status = 'queued', log = NULL",
                    [$deploymentId, $p['server_id']],
                );
                $children[] = ['type' => 'release.build', 'server_id' => (int) $p['server_id'], 'site_id' => (int) $site['id'], 'payload' => [
                    'site_id' => (int) $site['id'],
                    'deployment_id' => $deploymentId,
                    'release_id' => $d['release_id'],
                    'commit' => $commit['sha'],
                    'deploy_key' => $key !== null ? Sealer::seal($key, (string) $p['public_key']) : '',
                    // Release commands (migrations…) run once, on the first node, before anything switches.
                    'run_release_commands' => $i === 0,
                ]];
            }
            if ($children === []) {
                throw new ProvisioningException('The site is not placed on any server');
            }
        } catch (\Throwable $e) {
            $this->fail($deploymentId, $e->getMessage());
            throw $e;
        } finally {
            if (isset($key)) {
                sodium_memzero($key);
            }
        }
        $fail = [['type' => 'site.deploy_finish', 'site_id' => (int) $site['id'], 'payload' => ['site_id' => (int) $site['id'], 'deployment_id' => $deploymentId, 'ok' => false, 'phase' => 'build']]];
        // Release commands (migrations) need to change tables: open a schema window on the site's
        // databases first, and close it once the builds are over, whichever way they end.
        $open = trim((string) $site['release_commands']) !== '' ? \ManageHost\Services\DatabaseService::schemaJobs($this->db, (int) $site['id'], true, 60) : [];
        if ($open !== []) {
            $this->jobs->fanOut($open, [[
                'type' => 'site.deploy_build', 'site_id' => (int) $site['id'],
                'payload' => ['site_id' => (int) $site['id'], 'deployment_id' => $deploymentId, 'children' => $children],
            ]], $actor, [...$fail, ...\ManageHost\Services\DatabaseService::schemaJobs($this->db, (int) $site['id'], false)]);
            $this->system->log('allowing table changes on ' . count($open) . ' database(s) for the release commands');
            return;
        }
        $this->build((int) $site['id'], $deploymentId, $children, $actor);
    }

    /**
     * Build the release on every server (after any schema window opened).
     * @param list<array<string, mixed>> $children
     */
    public function build(int $siteId, int $deploymentId, array $children, ?int $actor): void
    {
        $close = \ManageHost\Services\DatabaseService::schemaJobs($this->db, $siteId, false);
        $this->jobs->fanOut(
            $children,
            [['type' => 'site.deploy_activate', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId, 'deployment_id' => $deploymentId]], ...$close],
            $actor,
            [['type' => 'site.deploy_finish', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId, 'deployment_id' => $deploymentId, 'ok' => false, 'phase' => 'build']], ...$close],
        );
        $this->system->log('building on ' . count($children) . ' server(s)');
    }

    /** Switch every server to the release (deploys after building; rollbacks directly). */
    public function activateAll(int $deploymentId, ?int $actor): void
    {
        $d = $this->deployment($deploymentId);
        $site = $this->site((int) $d['site_id']);
        $this->db->update('deployments', ['status' => 'built'], 'id = ?', [$deploymentId]);
        $children = [];
        foreach ((new Placements($this->db))->serverIds((int) $site['id']) as $serverId) {
            $this->db->query("INSERT IGNORE INTO deployment_nodes (deployment_id, server_id, status) VALUES (?, ?, 'built')", [$deploymentId, $serverId]);
            $children[] = ['type' => 'release.activate', 'server_id' => $serverId, 'site_id' => (int) $site['id'], 'payload' => [
                'site_id' => (int) $site['id'], 'deployment_id' => $deploymentId, 'release_id' => $d['release_id'],
            ]];
        }
        $base = ['site_id' => (int) $site['id'], 'deployment_id' => $deploymentId];
        $this->jobs->fanOut(
            $children,
            [['type' => 'site.deploy_finish', 'site_id' => (int) $site['id'], 'payload' => $base + ['ok' => true]]],
            $actor,
            [['type' => 'site.deploy_finish', 'site_id' => (int) $site['id'], 'payload' => $base + ['ok' => false, 'phase' => 'activate', 'previous' => $site['current_release']]]],
        );
        $this->system->log("switching " . count($children) . " server(s) to release {$d['release_id']}");
    }

    public function finish(int $deploymentId, bool $ok, string $phase = '', ?string $previous = null, ?int $actor = null): void
    {
        $d = $this->deployment($deploymentId);
        $siteId = (int) $d['site_id'];
        if ($ok) {
            $this->db->transaction(function (Database $db) use ($d, $siteId, $deploymentId): void {
                $db->query("UPDATE deployments SET status = 'superseded' WHERE site_id = ? AND status = 'active' AND id <> ?", [$siteId, $deploymentId]);
                $db->update('deployments', ['status' => 'active', 'finished_at' => gmdate('Y-m-d H:i:s'), 'error' => null], 'id = ?', [$deploymentId]);
                $db->update('sites', ['current_release' => $d['release_id']], 'id = ?', [$siteId]);
            });
            $this->system->log("release {$d['release_id']} is live on every server");
            (new \ManageHost\Apm\DeployGuard($this->db))->start($deploymentId, time());
            (new Clusters($this->db, $this->jobs, $this->system))->releaseJoining($siteId);
            return;
        }

        $errors = [];
        foreach ($this->db->all("SELECT n.log, s.name FROM deployment_nodes n JOIN servers s ON s.id = n.server_id WHERE n.deployment_id = ? AND n.status = 'failed'", [$deploymentId]) as $row) {
            $lines = array_values(array_filter(explode("\n", trim((string) $row['log']))));
            $errors[] = "{$row['name']}: " . ($lines ? end($lines) : 'failed');
        }
        $message = ($phase === 'activate' ? 'Switching failed' : 'Build failed') . ($errors ? ' – ' . implode('; ', $errors) : '');
        $this->fail($deploymentId, $message);
        $this->system->log($message);

        $placements = new Placements($this->db);
        if ($phase === 'build' && $d['kind'] === 'deploy') {
            $placements->fanOut($this->jobs, $siteId, 'release.discard', ['release_id' => $d['release_id']], $actor);
            $this->system->log('nothing was switched; the half-built release is being removed');
        } elseif ($phase === 'activate' && $previous) {
            // Some servers may have switched: put every server back on the previous release.
            $placements->fanOut($this->jobs, $siteId, 'release.activate', ['release_id' => $previous, 'deployment_id' => null], $actor);
            $this->system->log("restoring release {$previous} on every server");
        }
    }

    private function fail(int $deploymentId, string $message): void
    {
        $this->db->update('deployments', ['status' => 'failed', 'error' => mb_substr($message, 0, 1000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$deploymentId]);
    }

    /** @return array<string, mixed> */
    private function deployment(int $id): array
    {
        $d = $this->db->first('SELECT * FROM deployments WHERE id = ?', [$id]) ?? throw new ProvisioningException("Deployment {$id} not found");
        if (!preg_match('/^\d{14}-\d+$/', (string) $d['release_id'])) {
            throw new ProvisioningException('Invalid release id');
        }
        return $d;
    }

    /** @return array<string, mixed> */
    private function site(int $id): array
    {
        return $this->db->first('SELECT * FROM sites WHERE id = ?', [$id]) ?? throw new ProvisioningException("Site {$id} not found");
    }
}
