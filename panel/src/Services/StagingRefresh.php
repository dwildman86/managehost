<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\Anonymiser;

/**
 * "Refresh staging's data": production's databases copied into staging's own
 * (created on first use, with staging's settings pointed at them), personal
 * data replaced unless the administrator says otherwise. Every password in
 * the copies becomes one new password, returned once.
 */
final class StagingRefresh
{
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * @param array<string, mixed> $staging
     * @return array{refresh_id: int, password: ?string, created: list<string>}
     */
    public function start(array $staging, bool $anonymise, int $actor): array
    {
        if (($staging['environment'] ?? 'production') !== 'staging' || empty($staging['parent_site_id'])) {
            throw new ValidationException(['refresh' => 'Only a staging site takes data from its production site.']);
        }
        if ($staging['status'] !== 'active') {
            throw new ValidationException(['refresh' => 'Finish setting up the staging site first.']);
        }
        if ($this->db->scalar("SELECT 1 FROM staging_refreshes WHERE site_id = ? AND status IN ('queued','copying') LIMIT 1", [$staging['id']])) {
            throw new ValidationException(['refresh' => 'A refresh is already running.']);
        }
        $parent = $this->db->first('SELECT * FROM sites WHERE id = ?', [$staging['parent_site_id']]);
        if ($parent === null || $parent['status'] !== 'active') {
            throw new ValidationException(['refresh' => 'The production site isn\'t active.']);
        }
        [, $ruleErrors] = Anonymiser::rules((string) ($staging['staging_rules'] ?? ''));
        if ($ruleErrors !== []) {
            throw new ValidationException(['staging_rules' => implode(' ', $ruleErrors)]);
        }
        $sources = $this->db->all("SELECT * FROM `databases` WHERE site_id = ? AND status = 'active' ORDER BY id", [$parent['id']]);
        if ($sources === []) {
            throw new ValidationException(['refresh' => "{$parent['domain']} has no databases to copy."]);
        }
        $servers = array_unique(array_map(static fn ($d) => (int) $d['server_id'], $sources));
        if (count($servers) > 1) {
            throw new ValidationException(['refresh' => 'Production\'s databases are on more than one server; copy them by hand.']);
        }
        $serverId = $servers[0];
        $owner = $this->db->first('SELECT * FROM users WHERE id = ?', [$staging['user_id']]) ?? throw new ValidationException(['refresh' => 'The site has no owner.']);

        // Staging's own copy of each database, made the first time.
        $copies = [];
        $passwords = [];
        $created = [];
        $databases = new DatabaseService($this->db, $this->jobs);
        $known = [];
        foreach ($this->db->all('SELECT source_name, copy_name FROM staging_db_copies WHERE staging_site_id = ?', [$staging['id']]) as $c) {
            $known[(string) $c['source_name']] = (string) $c['copy_name'];
        }
        foreach ($sources as $i => $d) {
            $name = (string) $d['name'];
            $existing = isset($known[$name]) ? $this->db->first('SELECT * FROM `databases` WHERE name = ? AND site_id = ?', [$known[$name], $staging['id']]) : null;
            if ($existing !== null && !in_array($existing['status'], ['deleting', 'error'], true)) {
                if ((int) $existing['server_id'] !== $serverId) {
                    throw new ValidationException(['refresh' => "Staging's {$existing['name']} is on another server than production's {$name}."]);
                }
                $copies[$name] = (string) $existing['name'];
                continue;
            }
            [, $copy, , $password] = $databases->create($owner, 'stg' . (int) $staging['id'] . ($i < 26 ? chr(97 + $i) : (string) $i), (int) $staging['id'], $actor, true);
            if ((int) $this->db->scalar('SELECT server_id FROM `databases` WHERE name = ?', [$copy]) !== $serverId) {
                throw new ValidationException(['refresh' => 'Staging\'s databases would be on another server than production\'s; copy them by hand.']);
            }
            $this->db->query('REPLACE INTO staging_db_copies (staging_site_id, source_name, copy_name) VALUES (?, ?, ?)', [$staging['id'], $name, $copy]);
            $copies[$name] = $copy;
            $passwords[$name] = $password;
            $created[] = $copy;
        }
        if ($passwords !== []) {
            $this->pointSettingsAtCopies($parent, $staging, $copies, $passwords, $actor);
            foreach ($passwords as &$p) {
                sodium_memzero($p);
            }
            unset($p);
        }

        $password = $anonymise ? random_password(16) : null;
        $id = $this->db->insert('staging_refreshes', [
            'site_id' => $staging['id'], 'server_id' => $serverId, 'anonymise' => (int) $anonymise, 'status' => 'queued',
            'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->jobs->dispatch('site.staging_refresh', [
            'refresh_id' => $id,
            'copies' => $copies,
            'password_hash' => $password !== null ? password_hash($password, PASSWORD_BCRYPT) : '',
            'rules' => (string) ($staging['staging_rules'] ?? ''),
        ], $actor, (int) $staging['id'], null, $serverId);
        return ['refresh_id' => $id, 'password' => $password, 'created' => $created];
    }

    /** @param array<string, mixed> $staging */
    public function saveRules(array $staging, string $text): void
    {
        [, $errors] = Anonymiser::rules($text);
        if ($errors !== []) {
            throw new ValidationException(['staging_rules' => implode(' ', $errors)]);
        }
        $this->db->update('sites', ['staging_rules' => trim($text) === '' ? null : mb_substr($text, 0, 20000)], 'id = ?', [$staging['id']]);
    }

    /** @return list<array<string, mixed>> */
    public function recent(int $stagingId): array
    {
        try {
            return $this->db->all('SELECT * FROM staging_refreshes WHERE site_id = ? ORDER BY id DESC LIMIT 5', [$stagingId]);
        } catch (\PDOException) {
            return [];
        }
    }

    /**
     * Staging's settings name its own databases: WordPress's (platform-managed),
     * and any variable whose value is one of production's, with the new password.
     * @param array<string, mixed> $parent
     * @param array<string, mixed> $staging
     * @param array<string, string> $copies production name => copy name
     * @param array<string, string> $passwords production name => copy password (new copies only)
     */
    private function pointSettingsAtCopies(array $parent, array $staging, array $copies, array $passwords, int $actor): void
    {
        $managedDb = (string) $this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_NAME' AND managed = 1", [$parent['id']]);
        if ($managedDb !== '' && isset($passwords[$managedDb])) {
            $prefix = (string) ($this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_PREFIX' AND managed = 1", [$parent['id']]) ?: 'wp_');
            (new WordPressService($this->db, $this->jobs))->settings($staging, $copies[$managedDb], $copies[$managedDb], $passwords[$managedDb], $prefix, $actor);
        }
        $env = new EnvironmentService($this->db, $this->jobs);
        $vars = $this->db->all('SELECT name, value, is_secret FROM site_env WHERE site_id = ? AND managed = 0', [$staging['id']]);
        $changed = false;
        foreach ($vars as $var) {
            $live = (string) ($var['value'] ?? '');
            if ((int) $var['is_secret'] === 1 || !isset($passwords[$live])) {
                continue;
            }
            $env->set($staging, (string) $var['name'], $copies[$live], false, $actor, false);
            $prefix = (string) substr((string) $var['name'], 0, (int) strrpos((string) $var['name'], '_') + 1);
            foreach ($vars as $other) {
                if ($prefix !== '' && str_starts_with((string) $other['name'], $prefix) && preg_match('/PASS(WORD)?$/', (string) $other['name'])) {
                    $env->set($staging, (string) $other['name'], $passwords[$live], true, $actor, false);
                }
            }
            $changed = true;
        }
        if ($changed) {
            $env->publish($this->db->first('SELECT * FROM sites WHERE id = ?', [$staging['id']]), $actor);
        }
    }
}
