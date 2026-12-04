<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;

/**
 * Environment variables, secrets, staging environments and password protection.
 *
 * Secrets are sealed to the control vault as soon as they arrive: the panel
 * can replace a secret but can never display it again.
 */
final class EnvironmentService
{
    public const MAX_VARS = 200;
    public const RESERVED = ['REDIS_HOST', 'REDIS_PORT', 'REDIS_PASSWORD'];

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /** @param array<string, mixed> $site */
    public function set(array $site, string $name, string $value, bool $secret, ?int $actor, bool $publish = true): void
    {
        $name = strtoupper(trim($name));
        if (!preg_match('/^[A-Z_][A-Z0-9_]{0,63}$/', $name)) {
            throw new ValidationException(['env_name' => 'Names use capitals, digits and underscores, e.g. APP_KEY.']);
        }
        if (in_array($name, self::RESERVED, true)) {
            throw new ValidationException(['env_name' => "{$name} is managed by the platform."]);
        }
        if (strlen($value) > 16384) {
            throw new ValidationException(['env_value' => 'Values are limited to 16 KB.']);
        }
        $existing = $this->db->first('SELECT * FROM site_env WHERE site_id = ? AND name = ?', [$site['id'], $name]);
        if ($existing === null && (int) $this->db->scalar('SELECT COUNT(*) FROM site_env WHERE site_id = ?', [$site['id']]) >= self::MAX_VARS) {
            throw new ValidationException(['env_name' => 'A site can have up to ' . self::MAX_VARS . ' variables.']);
        }
        if ($existing !== null && (int) $existing['managed'] === 1) {
            throw new ValidationException(['env_name' => "{$name} is managed by the platform."]);
        }
        $row = [
            'value' => $secret ? null : $value,
            'sealed' => $secret ? Sealer::toVault($value) : null,
            'is_secret' => $secret ? 1 : 0,
            'updated_at' => gmdate('Y-m-d H:i:s'),
        ];
        if ($existing) {
            $this->db->update('site_env', $row, 'id = ?', [$existing['id']]);
        } else {
            $this->db->insert('site_env', $row + ['site_id' => $site['id'], 'name' => $name, 'managed' => 0]);
        }
        if ($publish) {
            $this->publish($site, $actor);
        }
    }

    /** @param array<string, mixed> $site */
    public function delete(array $site, int $varId, ?int $actor): void
    {
        $this->db->query('DELETE FROM site_env WHERE id = ? AND site_id = ? AND managed = 0', [$varId, $site['id']]);
        $this->publish($site, $actor);
    }

    /**
     * Save edits to existing variables in one go: names, values, the secret
     * flag, and removals. A secret's value can't be shown, so its box starts
     * empty and an empty box keeps it. Turning a secret into a plain variable
     * needs its value typed again. Only changed rows are written, and the
     * site is published once. Nothing is saved if any row is invalid.
     * @param array<string, mixed> $site
     * @param array<int|string, array{name?: string, value?: string, secret?: mixed, remove?: mixed}> $rows keyed by variable id
     * @return int rows changed
     */
    public function update(array $site, array $rows, ?int $actor): int
    {
        $current = [];
        foreach ($this->db->all('SELECT * FROM site_env WHERE site_id = ?', [$site['id']]) as $v) {
            $current[(int) $v['id']] = $v;
        }
        $errors = [];
        $plan = [];
        $names = [];
        foreach ($current as $v) {
            $names[(string) $v['name']] = (int) $v['id'];
        }
        foreach ($rows as $id => $row) {
            $id = (int) $id;
            $v = $current[$id] ?? null;
            if ($v === null || (int) $v['managed'] === 1 || !is_array($row)) {
                continue;
            }
            $label = (string) $v['name'];
            if (!empty($row['remove'])) {
                $plan[$id] = ['remove' => true];
                unset($names[$label]);
                continue;
            }
            $name = strtoupper(trim((string) ($row['name'] ?? $label)));
            $secret = !empty($row['secret']);
            $value = isset($row['value']) ? str_replace("\r\n", "\n", (string) $row['value']) : null;
            $wasSecret = (int) $v['is_secret'] === 1;
            if (!preg_match('/^[A-Z_][A-Z0-9_]{0,63}$/', $name)) {
                $errors[] = "{$label}: names use capitals, digits and underscores";
                continue;
            }
            if (in_array($name, self::RESERVED, true)) {
                $errors[] = "{$name} is managed by the platform";
                continue;
            }
            if ($value !== null && strlen($value) > 16384) {
                $errors[] = "{$name}: values are limited to 16 KB";
                continue;
            }
            $change = [];
            if ($name !== $label) {
                if (isset($names[$name]) && $names[$name] !== $id) {
                    $errors[] = "{$name} already exists";
                    continue;
                }
                unset($names[$label]);
                $names[$name] = $id;
                $change['name'] = $name;
            }
            if ($wasSecret) {
                $typed = $value !== null && $value !== '';
                if (!$secret && !$typed) {
                    $errors[] = "{$name}: type its value to make it a plain variable (a secret can't be shown)";
                    continue;
                }
                if ($typed) {
                    $change += $secret ? ['sealed' => Sealer::toVault($value)] : ['value' => $value, 'sealed' => null, 'is_secret' => 0];
                }
            } else {
                $value ??= (string) $v['value'];
                if ($secret) {
                    $change += ['value' => null, 'sealed' => Sealer::toVault($value), 'is_secret' => 1];
                } elseif ($value !== (string) $v['value']) {
                    $change['value'] = $value;
                }
            }
            if ($change) {
                $plan[$id] = $change;
            }
        }
        if ($errors) {
            throw new ValidationException(['env_edit' => implode('; ', array_slice($errors, 0, 6)) . '. Nothing was saved.']);
        }
        $now = gmdate('Y-m-d H:i:s');
        foreach ($plan as $id => $change) {
            if (!empty($change['remove'])) {
                $this->db->query('DELETE FROM site_env WHERE id = ? AND site_id = ? AND managed = 0', [$id, $site['id']]);
            } else {
                $this->db->update('site_env', $change + ['updated_at' => $now], 'id = ? AND site_id = ?', [$id, $site['id']]);
            }
        }
        if ($plan) {
            $this->publish($site, $actor);
        }
        return count($plan);
    }

    /**
     * Paste a .env file. Names that look sensitive are stored as secrets.
     * @param array<string, mixed> $site
     */
    public function import(array $site, string $text, ?int $actor): int
    {
        $count = 0;
        $errors = [];
        foreach (preg_split('/\R/', $text) ?: [] as $n => $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            if (!preg_match('/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/', $line, $m)) {
                $errors[] = 'line ' . ($n + 1);
                continue;
            }
            $value = $m[2];
            if (preg_match('/^"(.*)"$/s', $value, $q)) {
                $value = str_replace(['\\n', '\\"', '\\$', '\\\\'], ["\n", '"', '$', '\\'], $q[1]);
            } elseif (preg_match("/^'(.*)'$/s", $value, $q)) {
                $value = $q[1];
            } else {
                $value = trim((string) preg_replace('/\s+#.*$/', '', $value));
            }
            try {
                $this->set($site, $m[1], $value, self::looksSecret($m[1]), $actor, false);
                $count++;
            } catch (ValidationException $e) {
                $errors[] = strtoupper($m[1]) . ': ' . implode(' ', $e->errors);
            }
        }
        if ($count > 0) {
            $this->publish($site, $actor);
        }
        if ($errors) {
            throw new ValidationException(['env_import' => "Imported {$count}. Skipped " . implode('; ', array_slice($errors, 0, 5))]);
        }
        return $count;
    }

    public static function looksSecret(string $name): bool
    {
        return (bool) preg_match('/(KEY|SECRET|TOKEN|PASSWORD|PASS|PWD|DSN|PRIVATE|CREDENTIAL|AUTH|SALT)/i', $name)
            || (bool) preg_match('/_URL$/i', $name) && (bool) preg_match('/(DATABASE|DB|REDIS|MAIL|SMTP|QUEUE|AMQP|MONGO)/i', $name);
    }

    /** @param array<string, mixed> $site */
    public function publish(array $site, ?int $actor): void
    {
        if (!in_array($site['status'], ['active', 'suspended'], true)) {
            return;
        }
        if ($this->db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'site.env_sync' AND status = 'queued' LIMIT 1", [$site['id']])) {
            return;
        }
        $this->jobs->dispatch('site.env_sync', ['site_id' => (int) $site['id']], $actor, (int) $site['id']);
    }

    /**
     * Create a password-protected staging copy of a production site:
     * same code (another branch), same settings and variables, its own
     * hostname, files, databases and release history.
     * @param array<string, mixed> $parent
     * @return array{site_id: int, user: string, password: string}
     */
    public function createStaging(array $parent, string $label, string $branch, int $actor): array
    {
        if (($parent['environment'] ?? 'production') !== 'production') {
            throw new ValidationException(['staging' => 'Staging is created from a production site.']);
        }
        $label = strtolower(trim($label)) ?: 'staging';
        if (!preg_match('/^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/', $label)) {
            throw new ValidationException(['staging_label' => 'Use letters, digits and hyphens, e.g. staging.']);
        }
        $branch = trim($branch) ?: 'staging';
        if (!empty($parent['deploy_repo']) && !\ManageHost\Provisioning\Git::validBranch($branch)) {
            throw new ValidationException(['staging_branch' => 'That is not a valid branch name.']);
        }
        $owner = $this->db->first('SELECT * FROM users WHERE id = ?', [$parent['user_id']]) ?? throw new ValidationException(['staging' => 'The site has no owner.']);
        $password = random_password(20);
        $placements = new Placements($this->db);
        $sites = new SiteService($this->db, $this->jobs);
        $id = $sites->create($owner, "{$label}.{$parent['domain']}", (string) $parent['php_version'], false, $actor, (string) $parent['app_type'], [$placements->primaryServerId((int) $parent['id'])], [
            'environment' => 'staging',
            'parent_site_id' => $parent['id'],
            'docroot' => $parent['docroot'],
            'deploy_repo' => $parent['deploy_repo'],
            'deploy_branch' => empty($parent['deploy_repo']) ? null : $branch,
            'deploy_key_public' => $parent['deploy_key_public'],
            'deploy_key_sealed' => $parent['deploy_key_sealed'],
            'build_commands' => $parent['build_commands'],
            'release_commands' => $parent['release_commands'],
            'shared_paths' => $parent['shared_paths'],
            'keep_releases' => min(5, (int) $parent['keep_releases']),
            'webhook_secret' => $parent['deploy_repo'] ? bin2hex(random_bytes(24)) : null,
            'scheduler_command' => $parent['scheduler_command'],
            'redis_enabled' => $parent['redis_enabled'],
            'redis_maxmemory_mb' => min(256, (int) $parent['redis_maxmemory_mb']),
            'basic_auth_user' => 'staging',
            'basic_auth_hash' => self::hashPassword($password),
            // Without git there is no branch to deploy: production's files are copied in once it is installed.
            'copy_from_parent' => empty($parent['deploy_repo']) ? 1 : 0,
        ]);
        // Copy variables (secrets stay sealed – they are copied without ever being opened).
        $this->db->query(
            'INSERT INTO site_env (site_id, name, value, sealed, is_secret, managed, updated_at)
             SELECT ?, name, value, sealed, is_secret, 0, UTC_TIMESTAMP() FROM site_env WHERE site_id = ? AND managed = 0',
            [$id, $parent['id']],
        );
        $this->db->query('INSERT INTO site_env (site_id, name, value, sealed, is_secret, managed, updated_at) VALUES (?, ?, ?, NULL, 0, 0, UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE value = VALUES(value)', [$id, 'APP_ENV', 'staging']);
        $this->db->query(
            'INSERT INTO site_workers (site_id, name, command, processes, created_at) SELECT ?, name, command, 1, UTC_TIMESTAMP() FROM site_workers WHERE site_id = ?',
            [$id, $parent['id']],
        );
        // site.create publishes the environment and starts workers/Redis/scheduler once installed.
        return ['site_id' => $id, 'user' => 'staging', 'password' => $password];
    }

    /**
     * Turn password protection on (returns the new password) or off.
     * @param array<string, mixed> $site
     */
    public function setProtection(array $site, bool $enabled, ?int $actor): ?string
    {
        $password = $enabled ? random_password(20) : null;
        $this->db->update('sites', [
            'basic_auth_user' => $enabled ? ($site['environment'] === 'staging' ? 'staging' : 'preview') : null,
            'basic_auth_hash' => $password !== null ? self::hashPassword($password) : null,
        ], 'id = ?', [$site['id']]);
        (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.vhost', [], $actor);
        return $password;
    }

    public static function hashPassword(string $password): string
    {
        return crypt($password, '$6$rounds=50000$' . substr(strtr(base64_encode(random_bytes(12)), '+', '.'), 0, 16) . '$');
    }
}
