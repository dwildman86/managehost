<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\SshKey;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Provisioning\Git;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\Releases;

/**
 * Git deployments from the panel's side: repository settings, deploy keys,
 * starting deploys and rollbacks, and verifying push webhooks.
 */
final class DeployService
{
    public const MAX_WEBHOOK_BYTES = 2_000_000;

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * @param array<string, mixed> $site
     * @param array<string, string> $in
     */
    public function configure(array $site, array $in): void
    {
        $repo = trim($in['deploy_repo'] ?? '');
        $branch = trim($in['deploy_branch'] ?? '') ?: 'main';
        $docroot = trim($in['docroot'] ?? '', " /") ?: 'public';
        $preset = trim($in['app_preset'] ?? (string) ($site['app_preset'] ?? ''));
        $errors = [];
        if (!AppPresets::valid($preset)) {
            $errors['app_preset'] = 'Choose an application from the list.';
            $preset = '';
        }
        if ($preset !== '') {
            // The preset decides where the web root is; its shared paths are added to the site's own.
            $docroot = AppPresets::deploy($preset)['docroot'];
            $in['shared_paths'] = implode("\n", array_unique([...AppPresets::deploy($preset)['shared_paths'], ...preg_split('/[\s,]+/', trim($in['shared_paths'] ?? '')) ?: []]));
        }
        if ($repo !== '' && !Git::validRepo($repo)) {
            $errors['deploy_repo'] = 'Use an SSH (git@host:org/repo.git) or HTTPS repository URL.';
        }
        if (!Git::validBranch($branch)) {
            $errors['deploy_branch'] = 'That is not a valid branch name.';
        }
        if ($preset === '' && (!preg_match('#^[A-Za-z0-9._-]{1,100}(/[A-Za-z0-9._-]{1,100}){0,3}$#', $docroot) || preg_match('#(^|/)\.\.?(/|$)#', $docroot))) {
            $errors['docroot'] = 'A relative folder such as public or web.';
        }
        try {
            $shared = Releases::sharedPaths($in['shared_paths'] ?? '');
        } catch (ProvisioningException $e) {
            $errors['shared_paths'] = $e->getMessage();
            $shared = [];
        }
        $keep = (int) ($in['keep_releases'] ?? 5);
        if ($keep < 2 || $keep > 20) {
            $errors['keep_releases'] = 'Keep between 2 and 20 releases.';
        }
        foreach (['build_commands', 'release_commands'] as $f) {
            if (strlen($in[$f] ?? '') > 4000) {
                $errors[$f] = 'Keep commands under 4,000 characters; put longer logic in a script in the repository.';
            }
        }
        if ($repo !== '' && empty($site['deploy_repo']) && ($site['shared_storage'] ?? 'local') === 'network') {
            $errors['deploy_repo'] = 'This site keeps its whole public folder on network storage, which git deployments don\'t use. Connecting a repository to it isn\'t supported: create a new site for the git version.';
        }
        $storage = ($in['shared_storage'] ?? $site['shared_storage'] ?? 'local') === 'network' ? 'network' : 'local';
        if ($storage === 'network' && ($site['shared_storage'] ?? 'local') !== 'network') {
            $missing = $this->db->all(
                "SELECT s.name FROM site_placements p JOIN servers s ON s.id = p.server_id
                  WHERE p.site_id = ? AND p.status <> 'removing' AND (s.shared_storage_path IS NULL OR COALESCE(s.shared_storage_ok, 0) = 0)",
                [$site['id']],
            );
            if ($missing) {
                $errors['shared_storage'] = 'Network storage is not mounted on ' . implode(', ', array_column($missing, 'name')) . '. Mount it and set its path on the server page first.';
            }
            if ($repo === '') {
                $errors['shared_storage'] = 'Without git deployments, use "Move files to network storage" on the site\'s Overview instead: it moves the whole public folder.';
            }
        } elseif ($storage === 'local' && ($site['shared_storage'] ?? 'local') === 'network') {
            $errors['shared_storage'] = 'Moving shared paths back from network storage to local disk is not automatic: copy the data back first, then ask an administrator.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }

        $data = [
            'deploy_repo' => $repo ?: null,
            'deploy_branch' => $branch,
            'docroot' => $docroot,
            'app_preset' => $preset ?: null,
            'build_commands' => trim(str_replace("\r", '', $in['build_commands'] ?? '')) ?: null,
            'release_commands' => trim(str_replace("\r", '', $in['release_commands'] ?? '')) ?: null,
            'shared_paths' => $shared ? implode("\n", $shared) : null,
            'keep_releases' => $keep,
            'shared_storage' => $storage,
        ];
        if ($repo !== '' && (!$site['deploy_key_public'] || $repo !== $site['deploy_repo'])) {
            $data += $this->newKey($site);
        }
        if ($repo !== '' && !$site['webhook_secret']) {
            $data['webhook_secret'] = bin2hex(random_bytes(24));
        }
        $this->db->update('sites', $data, 'id = ?', [$site['id']]);
        if ($storage === 'network' && ($site['shared_storage'] ?? 'local') !== 'network' && $site['current_release']) {
            // Same user ID on every server first (sites from before 0.9), then redeploy: the build moves the shared paths across.
            (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.fix_uid', [], null, [
                ['type' => 'site.redeploy', 'site_id' => (int) $site['id'], 'payload' => ['site_id' => (int) $site['id']]],
            ]);
        }
        $presetChanged = ($preset ?: null) !== ($site['app_preset'] ?? null);
        if ($presetChanged && $preset !== '') {
            $this->applyPreset($site, $preset);
        }
        if ($presetChanged && $preset === AppPresets::DESK_CLOUD && empty($site['code_lock'])) {
            // desk-cloud's account runs Desk's code (setting organisations up): Desk mustn't be able to change it.
            $this->db->update('sites', ['code_lock' => 1], 'id = ?', [$site['id']]);
            if ($site['current_release']) {
                (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.code_lock', [], null);
            }
        }
        $wildcard = static fn (?string $p): bool => $p === AppPresets::DESK_CLOUD;
        if ($presetChanged && $wildcard($preset ?: null) !== $wildcard($site['app_preset'] ?? null)) {
            // Desk cloud answers for *.{domain}: a certificate and DNS records that cover it (or no longer do).
            if (!empty($site['cf_cert_id'])) {
                $this->jobs->dispatch('site.reissue_certificate', ['site_id' => (int) $site['id']], null, (int) $site['id']);
            }
            if (!empty($site['dns_record_ids'])) {
                $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $site['id']], null, (int) $site['id']);
            }
        }
        if (($docroot !== $site['docroot'] || $presetChanged) && $site['current_release']) {
            // nginx and PHP-FPM (the preset's environment) on every server.
            (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.vhost', [], null);
        }
    }

    /**
     * What a preset sets besides the deployment settings: its scheduler (unless
     * the site has one) and its WAF exclusions (once). Workers and cron pick up
     * the preset's environment when they are written.
     * @param array<string, mixed> $site
     */
    private function applyPreset(array $site, string $preset): void
    {
        $scheduler = AppPresets::deploy($preset)['scheduler'];
        $fresh = $this->db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]) ?? $site;
        if ($scheduler !== '' && trim((string) ($fresh['scheduler_command'] ?? '')) === '') {
            (new AppConfigService($this->db, $this->jobs))->setScheduler($fresh, $scheduler, null);
        } elseif ($fresh['current_release']) {
            (new AppConfigService($this->db, $this->jobs))->apply($fresh, null);
        }
        (new WafService($this->db, $this->jobs))->applyPreset($site, $preset);
    }

    /** @param array<string, mixed> $site */
    public function rotateKey(array $site): void
    {
        $this->db->update('sites', $this->newKey($site), 'id = ?', [$site['id']]);
    }

    /** @param array<string, mixed> $site */
    public function rotateWebhookSecret(array $site): void
    {
        $this->db->update('sites', ['webhook_secret' => bin2hex(random_bytes(24))], 'id = ?', [$site['id']]);
    }

    /**
     * @param array<string, mixed> $site
     * @return array{deploy_key_public: string, deploy_key_sealed: string}
     */
    private function newKey(array $site): array
    {
        $key = SshKey::generateEd25519('managehost-deploy@' . $site['domain']);
        $sealed = Sealer::toVault($key['private']);
        sodium_memzero($key['private']);
        return ['deploy_key_public' => $key['public'], 'deploy_key_sealed' => $sealed];
    }

    /** @param array<string, mixed> $site */
    public function deploy(array $site, ?int $actorId, string $trigger = 'panel', ?string $commit = null): int
    {
        if (!$site['deploy_repo']) {
            throw new ValidationException(['deploy' => 'Connect a repository first.']);
        }
        if (!in_array($site['status'], ['active', 'suspended'], true)) {
            throw new ValidationException(['deploy' => 'The site must finish provisioning before it can be deployed.']);
        }
        if (($why = \ManageHost\Security\Containment::deployBlocked($this->db, (int) $site['id'])) !== null) {
            throw new ValidationException(['deploy' => $why]);
        }
        if ($commit !== null && !preg_match('/^[0-9a-f]{40}$/', $commit)) {
            throw new ValidationException(['deploy' => 'Invalid commit.']);
        }
        return $this->db->transaction(function (Database $db) use ($site, $actorId, $trigger, $commit): int {
            $db->first('SELECT id FROM sites WHERE id = ? FOR UPDATE', [$site['id']]);
            if ($db->scalar("SELECT 1 FROM deployments WHERE site_id = ? AND status IN ('queued','building','built') LIMIT 1", [$site['id']])) {
                throw new ValidationException(['deploy' => 'A deployment is already in progress.']);
            }
            $id = $db->insert('deployments', [
                'site_id' => $site['id'],
                'release_id' => 'pending',
                'kind' => 'deploy',
                'commit_sha' => $commit,
                'branch' => $site['deploy_branch'],
                'status' => 'queued',
                'trigger_type' => $trigger,
                'triggered_by' => $actorId,
                'started_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $db->update('deployments', ['release_id' => gmdate('YmdHis') . '-' . $id], 'id = ?', [$id]);
            $this->jobs->dispatch('site.deploy', ['site_id' => (int) $site['id'], 'deployment_id' => $id], $actorId, (int) $site['id']);
            return $id;
        });
    }

    /**
     * Instant rollback to an earlier release still kept on the servers.
     * @param array<string, mixed> $site
     */
    public function rollback(array $site, int $deploymentId, ?int $actorId): int
    {
        if (($why = \ManageHost\Security\Containment::deployBlocked($this->db, (int) $site['id'])) !== null) {
            throw new ValidationException(['deploy' => $why]);
        }
        $target = $this->db->first("SELECT * FROM deployments WHERE id = ? AND site_id = ? AND status IN ('active','superseded')", [$deploymentId, $site['id']]);
        if ($target === null || !in_array($target['release_id'], $this->availableReleases($site), true)) {
            throw new ValidationException(['deploy' => 'That release is no longer available to roll back to.']);
        }
        if ($target['release_id'] === $site['current_release']) {
            throw new ValidationException(['deploy' => 'That release is already live.']);
        }
        return $this->db->transaction(function (Database $db) use ($site, $target, $actorId): int {
            $db->first('SELECT id FROM sites WHERE id = ? FOR UPDATE', [$site['id']]);
            if ($db->scalar("SELECT 1 FROM deployments WHERE site_id = ? AND status IN ('queued','building','built') LIMIT 1", [$site['id']])) {
                throw new ValidationException(['deploy' => 'A deployment is already in progress.']);
            }
            $id = $db->insert('deployments', [
                'site_id' => $site['id'],
                'release_id' => $target['release_id'],
                'kind' => 'rollback',
                'commit_sha' => $target['commit_sha'],
                'commit_message' => $target['commit_message'],
                'branch' => $target['branch'],
                'status' => 'built',
                'trigger_type' => 'panel',
                'triggered_by' => $actorId,
                'started_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $this->jobs->dispatch('site.rollback', ['site_id' => (int) $site['id'], 'deployment_id' => $id], $actorId, (int) $site['id']);
            return $id;
        });
    }

    /**
     * Releases still on disk: the newest keep_releases distinct successful releases.
     * @param array<string, mixed> $site
     * @return list<string>
     */
    public function availableReleases(array $site): array
    {
        // Mirrors Releases::prune(): the live release plus the newest (keep - 1) others.
        $rows = $this->db->all("SELECT DISTINCT release_id FROM deployments WHERE site_id = ? AND status IN ('active','superseded') AND release_id <> ? ORDER BY release_id DESC LIMIT " . (max(2, (int) $site['keep_releases']) - 1), [$site['id'], (string) $site['current_release']]);
        $ids = array_column($rows, 'release_id');
        return $site['current_release'] ? [(string) $site['current_release'], ...$ids] : $ids;
    }

    /**
     * Handle a push webhook (GitHub, GitLab, Bitbucket-compatible or generic).
     * @param array<string, string> $headers lower-cased header names
     * @return array{int, string}
     */
    public function webhook(int $siteId, array $headers, string $body): array
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
        if ($site === null || !$site['deploy_repo'] || !$site['webhook_secret'] || strlen($body) > self::MAX_WEBHOOK_BYTES) {
            return [404, 'not found'];
        }
        $secret = (string) $site['webhook_secret'];
        $signature = $headers['x-hub-signature-256'] ?? $headers['x-managehost-signature'] ?? '';
        $verified = ($signature !== '' && hash_equals('sha256=' . hash_hmac('sha256', $body, $secret), $signature))
            || (isset($headers['x-gitlab-token']) && hash_equals($secret, $headers['x-gitlab-token']));
        if (!$verified) {
            return [401, 'invalid signature'];
        }
        $event = $headers['x-github-event'] ?? $headers['x-gitlab-event'] ?? 'push';
        if ($event === 'ping') {
            return [200, 'pong'];
        }
        if (!in_array($event, ['push', 'Push Hook'], true)) {
            return [202, 'ignored event'];
        }
        $payload = json_decode($body, true);
        if (!is_array($payload)) {
            return [400, 'invalid payload'];
        }
        $ref = (string) ($payload['ref'] ?? '');
        if ($ref !== '' && $ref !== 'refs/heads/' . $site['deploy_branch']) {
            return [202, 'not the deploy branch'];
        }
        $after = (string) ($payload['after'] ?? '');
        $commit = preg_match('/^[0-9a-f]{40}$/', $after) && trim($after, '0') !== '' ? $after : null;
        try {
            $id = $this->deploy($site, null, 'webhook', $commit);
        } catch (ValidationException $e) {
            return [409, implode(' ', $e->errors)];
        }
        return [202, "deployment {$id} queued"];
    }
}
