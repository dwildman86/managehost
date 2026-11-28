<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Core\Validator;

final class DatabaseService
{
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * Queue creation of a Percona database and user. Returns [id, name, user, password];
     * the password is only ever shown once.
     * @param array<string, mixed> $owner
     * @return array{int, string, string, string}
     */
    public function create(array $owner, string $suffix, ?int $siteId, int $actorId): array
    {
        $clean = Validator::dbSuffix($suffix);
        if ($clean === null) {
            throw new ValidationException(['name' => 'Use 1–16 lowercase letters, digits or underscores, starting with a letter.']);
        }
        $name = 'u' . $owner['id'] . '_' . $clean;
        if (!Validator::dbIdentifier($name)) {
            throw new ValidationException(['name' => 'That name is too long.']);
        }
        if ($this->db->scalar('SELECT 1 FROM `databases` WHERE name = ?', [$name])) {
            throw new ValidationException(['name' => "A database named {$name} already exists."]);
        }
        $count = (int) $this->db->scalar("SELECT COUNT(*) FROM `databases` WHERE user_id = ?", [$owner['id']]);
        if ($owner['role'] !== 'admin' && $count >= (int) $owner['max_databases']) {
            throw new ValidationException(['name' => "This account has reached its limit of {$owner['max_databases']} databases."]);
        }
        if ($siteId !== null && !$this->db->scalar('SELECT 1 FROM sites WHERE id = ? AND user_id = ?', [$siteId, $owner['id']])) {
            throw new ValidationException(['site_id' => 'Choose one of your own sites.']);
        }

        $password = random_password(28);
        $id = $this->db->transaction(function (Database $db) use ($owner, $siteId, $name, $password, $actorId): int {
            $id = $db->insert('databases', [
                'user_id' => $owner['id'],
                'site_id' => $siteId,
                'name' => $name,
                'db_user' => $name,
                'status' => 'pending',
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $this->jobs->dispatch('database.create', ['database_id' => $id, 'password' => $password], $actorId, $siteId, $id);
            return $id;
        });
        return [$id, $name, $name, $password];
    }

    /** @param array<string, mixed> $database */
    public function resetPassword(array $database, int $actorId): string
    {
        $password = random_password(28);
        $this->jobs->dispatch('database.password', ['database_id' => (int) $database['id'], 'password' => $password], $actorId, null, (int) $database['id']);
        return $password;
    }

    /** @param array<string, mixed> $database */
    public function delete(array $database, int $actorId): void
    {
        $this->db->update('databases', ['status' => 'deleting'], 'id = ?', [$database['id']]);
        $this->jobs->dispatch('database.delete', ['database_id' => (int) $database['id']], $actorId, null, (int) $database['id']);
    }
}
