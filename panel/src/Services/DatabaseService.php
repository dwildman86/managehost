<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Core\Validator;

final class DatabaseService
{
    /** Presets whose apps create and alter their own tables at run time. */
    public const SELF_MIGRATING = [\ManageHost\Provisioning\AppPresets::WORDPRESS, \ManageHost\Provisioning\AppPresets::BEDROCK, \ManageHost\Provisioning\AppPresets::DESK, \ManageHost\Provisioning\AppPresets::DESK_CLOUD];

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * Queue creation of a Percona database and user. Returns [id, name, user, password];
     * the password is only ever shown once. When linked to a site, the database
     * belongs to the site's owner (so admins can create databases for customers).
     * Plan limits only apply when a customer acts on their own account, and not to
     * the platform's own temporary copies ($internal: restore tests).
     * @param array<string, mixed> $owner
     * @return array{int, string, string, string}
     */
    public function create(array $owner, string $suffix, ?int $siteId, int $actorId, bool $internal = false): array
    {
        $clean = Validator::dbSuffix($suffix);
        if ($clean === null) {
            throw new ValidationException(['name' => 'Use 1–16 lowercase letters, digits or underscores, starting with a letter.']);
        }
        $actorIsAdmin = $this->db->scalar('SELECT role FROM users WHERE id = ?', [$actorId]) === 'admin';
        if ($siteId !== null) {
            $site = $this->db->first('SELECT user_id FROM sites WHERE id = ?', [$siteId]);
            if ($site === null || (!$actorIsAdmin && (int) $site['user_id'] !== (int) $owner['id'])) {
                throw new ValidationException(['site_id' => 'Choose one of your own sites.']);
            }
            if ((int) $site['user_id'] !== (int) $owner['id']) {
                $owner = $this->db->first('SELECT * FROM users WHERE id = ?', [$site['user_id']]) ?? $owner;
            }
        }
        $name = 'u' . $owner['id'] . '_' . $clean;
        if (!Validator::dbIdentifier($name)) {
            throw new ValidationException(['name' => 'That name is too long.']);
        }
        if ($this->db->scalar('SELECT 1 FROM `databases` WHERE name = ?', [$name])) {
            throw new ValidationException(['name' => "A database named {$name} already exists."]);
        }
        $count = (int) $this->db->scalar("SELECT COUNT(*) FROM `databases` WHERE user_id = ?", [$owner['id']]);
        if (!$actorIsAdmin && !$internal && $count >= (int) $owner['max_databases']) {
            throw new ValidationException(['name' => "This account has reached its limit of {$owner['max_databases']} databases."]);
        }

        $password = random_password(28);
        $placements = new Placements($this->db);
        // Apps that change their own tables (WordPress plugins…), and databases with no site to deploy, keep full rights.
        $preset = $siteId !== null ? $this->db->scalar('SELECT app_preset FROM sites WHERE id = ?', [$siteId]) : null;
        $schemaChanges = $siteId === null || in_array($preset, self::SELF_MIGRATING, true) ? 'always' : 'deploys';
        // Databases live on the site's first server – or, when that server is in a database cluster, on the cluster's primary.
        $serverId = $siteId !== null
            ? \ManageHost\Provisioning\DbClusters::databaseServerFor($this->db, $siteId, $placements->primaryServerId($siteId))
            : $placements->defaultServerFor((int) $owner['id']);
        $clustered = \ManageHost\Provisioning\DbClusters::isClustered($this->db, $serverId);
        $id = $this->db->transaction(function (Database $db) use ($owner, $siteId, $name, $password, $actorId, $serverId, $clustered, $schemaChanges): int {
            $id = $db->insert('databases', [
                'user_id' => $owner['id'],
                'site_id' => $siteId,
                'server_id' => $serverId,
                'name' => $name,
                'db_user' => $name,
                'status' => 'pending',
                'schema_changes' => $schemaChanges,
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $create = ['type' => 'database.create', 'payload' => ['database_id' => $id, 'password' => $password], 'site_id' => $siteId, 'database_id' => $id, 'server_id' => $serverId];
            // Clustered: once created (and replicated), publish the endpoint and open access from the site's servers.
            $this->jobs->fanOut([$create], $clustered ? [['type' => 'db.cluster_sync', 'payload' => [], 'site_id' => $siteId]] : [], $actorId);
            return $id;
        });
        return [$id, $name, $name, $password];
    }

    /**
     * 'deploys': the app's user works with rows; table changes only in deploy and console
     * windows. 'always': full rights all the time.
     * @param array<string, mixed> $database
     */
    public function setSchemaChanges(array $database, string $mode, int $actorId): void
    {
        if (!in_array($mode, ['deploys', 'always'], true)) {
            throw new ValidationException(['schema_changes' => 'Choose when the app may change its tables.']);
        }
        if ($database['status'] !== 'active') {
            throw new ValidationException(['schema_changes' => 'The database is not ready yet.']);
        }
        $this->db->update('databases', ['schema_changes' => $mode], 'id = ?', [$database['id']]);
        $this->jobs->dispatch('database.grants', ['database_id' => (int) $database['id']], $actorId, null, (int) $database['id'], (int) $database['server_id']);
    }

    /**
     * Put a database back as it was at a moment (point-in-time recovery), on the
     * server holding it. Its current state is backed up first.
     * @param array<string, mixed> $database
     * @return int the job
     */
    public function rewind(array $database, int $at, int $actorId, ?int $now = null): int
    {
        $now ??= time();
        $days = max(1, (int) \ManageHost\Core\Config::get('backups.point_in_time_days', 7));
        if (!\ManageHost\Backup\PointInTime::enabled()) {
            throw new ValidationException(['at' => 'Point-in-time recovery needs backups to be on.']);
        }
        if ($database['site_id'] === null || $database['status'] !== 'active') {
            throw new ValidationException(['at' => 'Only an active database linked to a site can be put back to a moment.']);
        }
        if ($at >= $now - 60 || $at < $now - $days * 86400) {
            throw new ValidationException(['at' => "Choose a moment in the last {$days} days, at least a minute ago."]);
        }
        return $this->jobs->dispatch('database.rewind', ['database_id' => (int) $database['id'], 'at' => $at], $actorId, (int) $database['site_id'], (int) $database['id'], (int) $database['server_id']);
    }

    /**
     * Jobs that open (or close) a schema window on each of the site's databases that
     * need one, on the server holding it. [] when none does.
     * @return list<array<string, mixed>>
     */
    public static function schemaJobs(Database $db, int $siteId, bool $open, int $minutes = 30): array
    {
        $jobs = [];
        foreach ($db->all("SELECT id, server_id FROM `databases` WHERE site_id = ? AND status = 'active' AND schema_changes = 'deploys'", [$siteId]) as $d) {
            $jobs[] = [
                'type' => $open ? 'database.schema_open' : 'database.schema_close',
                'payload' => ['database_id' => (int) $d['id']] + ($open ? ['minutes' => $minutes] : []),
                'database_id' => (int) $d['id'],
                'server_id' => (int) $d['server_id'],
                'site_id' => $siteId,
            ];
        }
        return $jobs;
    }

    /** @param array<string, mixed> $database */
    public function resetPassword(array $database, int $actorId): string
    {
        $password = random_password(28);
        $this->jobs->dispatch('database.password', ['database_id' => (int) $database['id'], 'password' => $password], $actorId, null, (int) $database['id'], (int) $database['server_id']);
        return $password;
    }

    /**
     * After a new password: put it in the settings of the site the database
     * belongs to, so rotating it (after a break-in, say) doesn't leave the app
     * unable to connect. The platform's own DB_PASSWORD (WordPress) when its
     * DB_NAME names this database; otherwise each *_PASSWORD/*_PASS beside a
     * plain variable naming it (DB_DATABASE → DB_PASSWORD). Publishes once.
     * @param array<string, mixed> $database
     * @return list<string> the variables changed
     */
    public function passwordToSite(array $database, string $password, ?int $actorId): array
    {
        $site = !empty($database['site_id']) ? $this->db->first('SELECT * FROM sites WHERE id = ?', [$database['site_id']]) : null;
        if ($site === null) {
            return [];
        }
        $name = (string) $database['name'];
        $vars = $this->db->all('SELECT id, name, value, is_secret, managed FROM site_env WHERE site_id = ?', [$site['id']]);
        $changed = [];
        $seal = static fn (string $v): array => ['value' => null, 'sealed' => \ManageHost\Nodes\Sealer::toVault($v), 'is_secret' => 1, 'updated_at' => gmdate('Y-m-d H:i:s')];
        foreach ($vars as $var) {
            if ((int) $var['is_secret'] === 1 || (string) $var['value'] !== $name) {
                continue;
            }
            $managed = (int) $var['managed'];
            $prefix = (string) substr((string) $var['name'], 0, (int) strrpos((string) $var['name'], '_') + 1);
            foreach ($vars as $other) {
                if ($prefix === '' || (int) $other['managed'] !== $managed || !str_starts_with((string) $other['name'], $prefix) || !preg_match('/PASS(WORD)?$/', (string) $other['name'])) {
                    continue;
                }
                $this->db->update('site_env', $seal($password), 'id = ?', [$other['id']]);
                $changed[] = (string) $other['name'];
            }
        }
        if ($changed !== []) {
            (new EnvironmentService($this->db, $this->jobs))->publish($site, $actorId);
        }
        return array_values(array_unique($changed));
    }

    /** @param array<string, mixed> $database */
    public function delete(array $database, int $actorId): void
    {
        $this->db->update('databases', ['status' => 'deleting'], 'id = ?', [$database['id']]);
        $this->jobs->dispatch('database.delete', ['database_id' => (int) $database['id']], $actorId, null, (int) $database['id'], (int) $database['server_id']);
    }
}
