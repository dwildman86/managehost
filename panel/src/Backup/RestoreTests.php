<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Services\DatabaseService;
use ManageHost\Services\DeployService;
use ManageHost\Services\EnvironmentService;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;
use ManageHost\Services\SiteService;
use ManageHost\Services\WordPressService;

/**
 * Restore tests: a site backup restored into a temporary copy of the site,
 * never over it.
 *
 * The copy is a site of its own (restore-test.<domain>, password-protected,
 * not indexed) on the same server, with its own copies of the site's
 * databases. Its settings point at those copies, and restored files that
 * name a live database are rewritten to name the copy, so nothing on the
 * copy can reach the live site's data. Scheduled tasks and queue workers
 * don't run there.
 *
 * Steps: start() creates the copy and its empty databases; once the copy is
 * active (site.activated) its server restores the backup into it and checks
 * the result (backup.restore_test); finish() records the checks. The
 * customer then opens the copy, says whether it works, and removes it. It is
 * removed on its own after backups.restore_test_hours (48).
 */
final class RestoreTests
{
    public const LABEL = 'restore-test';
    public const AUTH_USER = 'restore';

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    public static function hours(): int
    {
        return max(1, (int) Config::get('backups.restore_test_hours', 48));
    }

    /** The test in progress (preparing or ready) for a site, if any. @return array<string, mixed>|null */
    public function current(int $siteId): ?array
    {
        return $this->db->first("SELECT * FROM restore_tests WHERE site_id = ? AND status IN ('preparing','ready') ORDER BY id DESC LIMIT 1", [$siteId]);
    }

    /** @return list<array<string, mixed>> */
    public function history(int $siteId, int $limit = 10): array
    {
        return $this->db->all('SELECT * FROM restore_tests WHERE site_id = ? ORDER BY id DESC LIMIT ' . max(1, $limit), [$siteId]);
    }

    /**
     * Restore a backup into a new temporary copy of its site.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $backup
     * @return array<string, mixed> the restore_tests row
     */
    public function start(array $site, array $backup, int $actor): array
    {
        if (($site['environment'] ?? 'production') !== 'production') {
            throw new ValidationException(['restore_test' => 'Test restores from the live site\'s backups.']);
        }
        if ($site['status'] !== 'active') {
            throw new ValidationException(['restore_test' => 'The site must be active.']);
        }
        if ($backup['kind'] !== 'site' || (int) $backup['site_id'] !== (int) $site['id'] || $backup['status'] !== 'done') {
            throw new ValidationException(['restore_test' => 'Choose a finished backup of this site.']);
        }
        if (($backup['scope'] ?? 'full') !== 'full') {
            throw new ValidationException(['restore_test' => 'Choose a full backup: a database-only backup has no files to test with.']);
        }
        if ($this->current((int) $site['id']) !== null) {
            throw new ValidationException(['restore_test' => 'A restore test is already open for this site. Remove it first.']);
        }
        $domain = self::LABEL . '.' . $site['domain'];
        if ($this->db->scalar('SELECT 1 FROM sites WHERE domain = ?', [$domain])) {
            throw new ValidationException(['restore_test' => "The last copy ({$domain}) is still being removed. Try again in a few minutes."]);
        }
        $owner = $this->db->first('SELECT * FROM users WHERE id = ?', [$site['user_id']])
            ?? throw new ValidationException(['restore_test' => 'The site has no owner.']);

        $password = random_password(20);
        $now = time();
        $testId = $this->db->insert('restore_tests', [
            'site_id' => $site['id'],
            'backup_id' => $backup['id'],
            'backup_taken_at' => $backup['finished_at'] ?? $backup['started_at'],
            'domain' => $domain,
            'status' => 'preparing',
            'auth_user' => self::AUTH_USER,
            'auth_password' => $password,
            'created_by' => $actor,
            'created_at' => gmdate('Y-m-d H:i:s', $now),
            'expires_at' => gmdate('Y-m-d H:i:s', $now + self::hours() * 3600),
        ]);

        try {
            $git = !empty($site['deploy_repo']);
            $testSiteId = (new SiteService($this->db, $this->jobs))->create($owner, $domain, (string) $site['php_version'], false, $actor, (string) $site['app_type'], [(new Placements($this->db))->primaryServerId((int) $site['id'])], [
                'environment' => 'restore_test',
                'parent_site_id' => $site['id'],
                'restore_test_id' => $testId,
                'docroot' => $site['docroot'],
                // A site deployed from git gets its code the same way: the live site's release, deployed after the restore.
                'deploy_repo' => $site['deploy_repo'],
                'deploy_branch' => $git ? $site['deploy_branch'] : null,
                'deploy_key_public' => $site['deploy_key_public'],
                'deploy_key_sealed' => $site['deploy_key_sealed'],
                'build_commands' => $site['build_commands'],
                'release_commands' => $site['release_commands'],
                'shared_paths' => $site['shared_paths'],
                'keep_releases' => 1,
                'redis_enabled' => $site['redis_enabled'],
                'redis_maxmemory_mb' => min(128, (int) $site['redis_maxmemory_mb']),
                'basic_auth_user' => self::AUTH_USER,
                'basic_auth_hash' => EnvironmentService::hashPassword($password),
            ]);
            $this->db->update('restore_tests', ['test_site_id' => $testSiteId], 'id = ?', [$testId]);
            $testSite = $this->db->first('SELECT * FROM sites WHERE id = ?', [$testSiteId]);

            // The site's settings, without the platform's own (they are set for the copy below).
            $this->db->query(
                'INSERT INTO site_env (site_id, name, value, sealed, is_secret, managed, updated_at)
                 SELECT ?, name, value, sealed, is_secret, 0, UTC_TIMESTAMP() FROM site_env WHERE site_id = ? AND managed = 0',
                [$testSiteId, $site['id']],
            );

            // An empty copy of each database, which the restore fills.
            $copies = [];
            $passwords = [];
            $databases = new DatabaseService($this->db, $this->jobs);
            foreach ($this->db->all("SELECT name FROM `databases` WHERE site_id = ? AND status = 'active' ORDER BY id", [$site['id']]) as $i => $d) {
                [, $name, , $dbPassword] = $databases->create($owner, 'rt' . $testId . ($i < 26 ? chr(97 + $i) : (string) $i), $testSiteId, $actor, true);
                $copies[(string) $d['name']] = $name;
                $passwords[(string) $d['name']] = $dbPassword;
            }
            $this->db->update('restore_tests', ['copies' => json_encode($copies, JSON_THROW_ON_ERROR)], 'id = ?', [$testId]);
            $this->pointSettingsAtCopies($site, $testSite, $copies, $passwords, $actor);
            foreach ($passwords as &$p) {
                sodium_memzero($p);
            }
        } catch (\Throwable $e) {
            $this->db->update('restore_tests', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000)], 'id = ?', [$testId]);
            if (isset($testSiteId)) {
                $this->remove($this->db->first('SELECT * FROM restore_tests WHERE id = ?', [$testId]), $actor);
            }
            throw $e;
        }
        return $this->db->first('SELECT * FROM restore_tests WHERE id = ?', [$testId]);
    }

    /**
     * The copy's settings name its own databases: WordPress's (platform-managed), and
     * any variable whose value is a live database's name, with the matching password.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $testSite
     * @param array<string, string> $copies live name => copy name
     * @param array<string, string> $passwords live name => copy password
     */
    private function pointSettingsAtCopies(array $site, array $testSite, array $copies, array $passwords, int $actor): void
    {
        $managedDb = (string) $this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_NAME' AND managed = 1", [$site['id']]);
        if ($managedDb !== '' && isset($copies[$managedDb])) {
            $prefix = (string) ($this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_PREFIX' AND managed = 1", [$site['id']]) ?: 'wp_');
            (new WordPressService($this->db, $this->jobs))->settings($testSite, $copies[$managedDb], $copies[$managedDb], $passwords[$managedDb], $prefix, $actor);
        }
        $env = new EnvironmentService($this->db, $this->jobs);
        $vars = $this->db->all('SELECT name, value, is_secret FROM site_env WHERE site_id = ? AND managed = 0', [$testSite['id']]);
        foreach ($vars as $var) {
            $live = (string) ($var['value'] ?? '');
            if ((int) $var['is_secret'] === 1 || !isset($copies[$live])) {
                continue;
            }
            $env->set($testSite, (string) $var['name'], $copies[$live], false, $actor, false);
            // The password beside it: DB_DATABASE → DB_PASSWORD, MYSQL_DATABASE → MYSQL_PASSWORD…
            $prefix = (string) substr((string) $var['name'], 0, (int) strrpos((string) $var['name'], '_') + 1);
            foreach ($vars as $other) {
                if ($prefix !== '' && str_starts_with((string) $other['name'], $prefix) && preg_match('/PASS(WORD)?$/', (string) $other['name'])) {
                    $env->set($testSite, (string) $other['name'], $passwords[$live], true, $actor, false);
                }
            }
        }
    }

    /**
     * Once the copy is active: its server restores the backup into it and checks it.
     * @param array<string, mixed> $testSite
     */
    public function restore(array $testSite, ?int $actor): void
    {
        $test = $this->db->first('SELECT * FROM restore_tests WHERE id = ?', [$testSite['restore_test_id']]);
        $backup = $test ? $this->db->first('SELECT * FROM backups WHERE id = ?', [$test['backup_id']]) : null;
        $parent = $test ? $this->db->first('SELECT domain FROM sites WHERE id = ?', [$test['site_id']]) : null;
        if ($test === null || $test['status'] !== 'preparing') {
            return;
        }
        if ($backup === null || $parent === null) {
            $this->db->update('restore_tests', ['status' => 'failed', 'error' => 'The backup no longer exists.'], 'id = ?', [$test['id']]);
            return;
        }
        $this->jobs->fanOut([[
            'type' => 'backup.restore_test',
            'site_id' => (int) $testSite['id'],
            'server_id' => (new Placements($this->db))->primaryServerId((int) $testSite['id']),
            'payload' => [
                'site_id' => (int) $testSite['id'],
                'test_id' => (int) $test['id'],
                // A node can only read its own backups: what it needs to fetch this one is passed along.
                'backup_id' => (int) $backup['id'],
                'storage_key' => (string) $backup['storage_key'],
                'target_id' => $backup['target_id'] ?? null,
                'encrypted' => (int) $backup['encrypted'],
                'key_id' => $backup['key_id'] ?? null,
                'domain' => (string) $parent['domain'],
                'copies' => json_decode((string) $test['copies'], true) ?: [],
            ],
        ]], [
            ['type' => 'backup.restore_test_done', 'site_id' => (int) $testSite['id'], 'payload' => ['test_id' => (int) $test['id']]],
        ], $actor, [
            ['type' => 'backup.restore_test_failed', 'site_id' => (int) $testSite['id'], 'payload' => ['test_id' => (int) $test['id']]],
        ]);
    }

    /** Control plane: record the server's checks; a site from git then deploys the live site's release. */
    public function finish(int $testId, ?int $actor): void
    {
        $test = $this->db->first('SELECT * FROM restore_tests WHERE id = ?', [$testId]);
        if ($test === null || $test['status'] !== 'preparing') {
            return;
        }
        $job = $this->db->first("SELECT payload FROM jobs WHERE type = 'backup.restore_test' AND site_id = ? AND status = 'done' ORDER BY id DESC LIMIT 1", [$test['test_site_id']]);
        $checks = (array) ((json_decode((string) ($job['payload'] ?? ''), true) ?: [])['checks'] ?? []);
        $testSite = $this->db->first('SELECT * FROM sites WHERE id = ?', [$test['test_site_id']]);
        if ($testSite !== null && !empty($testSite['deploy_repo'])) {
            $commit = $this->db->scalar("SELECT commit_sha FROM deployments WHERE site_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1", [$test['site_id']]);
            try {
                (new DeployService($this->db, $this->jobs))->deploy($testSite, $actor, 'panel', $commit ? (string) $commit : null);
                $checks[] = ['check' => 'code', 'ok' => null, 'detail' => 'Code is deploying from git (' . ($commit ? substr((string) $commit, 0, 7) : (string) $testSite['deploy_branch']) . '), the same release as the live site. Give it a few minutes before opening the copy.'];
            } catch (\Throwable $e) {
                $checks[] = ['check' => 'code', 'ok' => false, 'detail' => 'Could not deploy the code: ' . $e->getMessage()];
            }
        }
        $now = time();
        $this->db->update('restore_tests', [
            'status' => 'ready',
            'checks' => json_encode($checks, JSON_THROW_ON_ERROR),
            'ready_at' => gmdate('Y-m-d H:i:s', $now),
            'expires_at' => gmdate('Y-m-d H:i:s', $now + self::hours() * 3600),
        ], 'id = ?', [$testId]);
    }

    /** Control plane: the restore failed; the copy is removed, the reason kept. */
    public function failed(int $testId, ?int $actor): void
    {
        $test = $this->db->first('SELECT * FROM restore_tests WHERE id = ?', [$testId]);
        if ($test === null || $test['status'] !== 'preparing') {
            return;
        }
        $log = (string) $this->db->scalar("SELECT log FROM jobs WHERE type = 'backup.restore_test' AND site_id = ? ORDER BY id DESC LIMIT 1", [$test['test_site_id']]);
        $error = 'The restore did not finish.';
        if (preg_match_all('/ERROR: (.+)$/m', $log, $m)) {
            $error = (string) preg_replace('/ \(will retry\)$/', '', (string) end($m[1]));
        }
        $this->db->update('restore_tests', ['status' => 'failed', 'error' => mb_substr($error, 0, 1000)], 'id = ?', [$testId]);
        $this->remove(['status' => 'failed'] + $test, $actor, false);
    }

    /** The customer's answer: does the restored copy work? */
    public function verdict(array $test, bool $works, string $note, int $actor): void
    {
        if (!in_array($test['status'], ['ready', 'removed'], true) || $test['ready_at'] === null) {
            throw new ValidationException(['verdict' => 'The copy is not ready yet.']);
        }
        if (!$works && trim($note) === '') {
            throw new ValidationException(['verdict_note' => 'Say what is wrong, so we can look into it.']);
        }
        $this->db->update('restore_tests', [
            'verdict' => $works ? 'works' : 'problem',
            'verdict_note' => trim($note) !== '' ? mb_substr(trim($note), 0, 1000) : null,
            'verdict_by' => $actor,
            'verdict_at' => gmdate('Y-m-d H:i:s'),
        ], 'id = ?', [$test['id']]);
    }

    /**
     * Remove the copy: its databases, then the site. The test's record stays.
     * @param array<string, mixed> $test
     */
    public function remove(array $test, ?int $actor, bool $mark = true): void
    {
        $actor ??= 0;
        if ($test['test_site_id']) {
            $databases = new DatabaseService($this->db, $this->jobs);
            foreach ($this->db->all("SELECT * FROM `databases` WHERE site_id = ? AND status IN ('active','pending','error')", [$test['test_site_id']]) as $d) {
                $databases->delete($d, $actor);
            }
            $testSite = $this->db->first('SELECT * FROM sites WHERE id = ?', [$test['test_site_id']]);
            if ($testSite !== null && $testSite['status'] !== 'deleting') {
                (new SiteService($this->db, $this->jobs))->delete($testSite, $actor);
            }
        }
        $this->db->update('restore_tests', [
            'status' => $mark || $test['status'] !== 'failed' ? 'removed' : 'failed',
            'auth_password' => null,
            'removed_at' => gmdate('Y-m-d H:i:s'),
        ], 'id = ?', [$test['id']]);
    }

    /** Control maintenance: remove copies past their time. Returns how many. */
    public function expire(?int $now = null): int
    {
        $at = gmdate('Y-m-d H:i:s', $now ?? time());
        $n = 0;
        foreach ($this->db->all("SELECT * FROM restore_tests WHERE status IN ('preparing','ready') AND expires_at < ?", [$at]) as $test) {
            $this->remove($test, null);
            $n++;
        }
        return $n;
    }

    /** Checks as shown to people. @return list<array{check: string, ok: bool|null, detail: string}> */
    public static function checks(array $test): array
    {
        return array_values(array_filter((array) (json_decode((string) ($test['checks'] ?? ''), true) ?: []), 'is_array'));
    }
}
