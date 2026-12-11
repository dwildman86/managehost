<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Services\Placements;

/**
 * Per-customer backup keys.
 *
 * Every account that owns sites has a backup key of its own (32 random bytes,
 * as the platform key). The key is kept sealed to the control vault
 * (backup_keys), and the control worker seals a copy to each server that holds
 * one of the account's sites (node_backup_keys), taking it away again when the
 * server no longer does. A server therefore reads, and writes, the backups of
 * the accounts it hosts and nobody else's.
 *
 * Site backups are encrypted with the owner's active key, and say which key in
 * the file (Encryptor, MHBACKUP2) and in backups.key_id. Rotating makes a new
 * active key; older ones stay to open older backups. Server backups, and site
 * backups from before this (key_id NULL), use the platform key
 * (backups.encryption_key).
 *
 * Recovery: the vault key is in the server backup's config, which the platform
 * key opens; so the platform key plus the panel database recover every
 * customer key (docs/OPERATIONS.md).
 */
final class BackupKeys
{
    public function __construct(private readonly Database $db)
    {
    }

    /** Control: the account's active key row, created on first use. @return array<string, mixed> */
    public function ensure(int $userId): array
    {
        $row = $this->db->first('SELECT * FROM backup_keys WHERE user_id = ? AND retired_at IS NULL ORDER BY id DESC LIMIT 1', [$userId]);
        return $row ?? $this->create($userId);
    }

    /** Control: a new active key for the account; older keys stay to open older backups. @return array<string, mixed> */
    public function rotate(int $userId): array
    {
        $this->db->query('UPDATE backup_keys SET retired_at = UTC_TIMESTAMP() WHERE user_id = ? AND retired_at IS NULL', [$userId]);
        return $this->create($userId);
    }

    /** @return array<string, mixed> */
    private function create(int $userId): array
    {
        $key = Encryptor::generateKey();
        $keyId = 'c' . $userId . '-' . bin2hex(random_bytes(4));
        $this->db->insert('backup_keys', [
            'key_id' => $keyId,
            'user_id' => $userId,
            'sealed' => Sealer::toVault($key),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        sodium_memzero($key);
        return $this->db->first('SELECT * FROM backup_keys WHERE key_id = ?', [$keyId]);
    }

    /**
     * Control worker (holds the vault): give each server the keys of the
     * accounts whose sites it holds, sealed to its own key; take away the rest.
     * @return array{added: int, removed: int}
     */
    public function sync(): array
    {
        $servers = [];
        foreach ($this->db->all("SELECT id, public_key FROM servers WHERE public_key IS NOT NULL AND status <> 'retired'") as $s) {
            $servers[(int) $s['id']] = (string) $s['public_key'];
        }
        $wanted = [];
        foreach ($this->db->all(
            'SELECT DISTINCT p.server_id, s.user_id FROM site_placements p JOIN sites s ON s.id = p.site_id WHERE s.user_id IS NOT NULL',
        ) as $row) {
            if (isset($servers[(int) $row['server_id']])) {
                $wanted[(int) $row['server_id']][(int) $row['user_id']] = true;
            }
        }

        $added = 0;
        $keep = [];
        foreach ($wanted as $serverId => $users) {
            $fingerprint = self::fingerprint($servers[$serverId]);
            foreach (array_keys($users) as $userId) {
                $active = $this->ensure($userId);
                foreach ($this->db->all('SELECT * FROM backup_keys WHERE user_id = ? ORDER BY id', [$userId]) as $key) {
                    $keep[$serverId][$key['key_id']] = true;
                    $isActive = $key['key_id'] === $active['key_id'] ? 1 : 0;
                    $have = $this->db->first('SELECT active, server_key FROM node_backup_keys WHERE server_id = ? AND key_id = ?', [$serverId, $key['key_id']]);
                    if ($have !== null && $have['server_key'] === $fingerprint) {
                        if ((int) $have['active'] !== $isActive) {
                            $this->db->update('node_backup_keys', ['active' => $isActive, 'updated_at' => gmdate('Y-m-d H:i:s')], 'server_id = ? AND key_id = ?', [$serverId, $key['key_id']]);
                        }
                        continue;
                    }
                    $plain = Sealer::fromVault((string) $key['sealed']);
                    $sealed = Sealer::seal($plain, $servers[$serverId]);
                    sodium_memzero($plain);
                    $this->db->query(
                        'INSERT INTO node_backup_keys (server_id, key_id, user_id, active, sealed, server_key, updated_at) VALUES (?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())
                         ON DUPLICATE KEY UPDATE active = VALUES(active), sealed = VALUES(sealed), server_key = VALUES(server_key), updated_at = VALUES(updated_at)',
                        [$serverId, $key['key_id'], $userId, $isActive, $sealed, $fingerprint],
                    );
                    $added++;
                }
            }
        }

        $removed = 0;
        foreach ($this->db->all('SELECT server_id, key_id FROM node_backup_keys') as $row) {
            if (!isset($keep[(int) $row['server_id']][$row['key_id']])) {
                $this->db->query('DELETE FROM node_backup_keys WHERE server_id = ? AND key_id = ?', [$row['server_id'], $row['key_id']]);
                $removed++;
            }
        }
        return ['added' => $added, 'removed' => $removed];
    }

    /**
     * This server: the encryptor for new backups of an account's sites. Throws
     * KeyNotReady until the control worker has sent this server the key.
     */
    public function encryptorFor(int $userId): Encryptor
    {
        try {
            return $this->localEncryptorFor($userId);
        } catch (KeyNotReady $e) {
            // The control server holds the vault: it needn't wait for the next sync.
            if (!Placements::isControl() || !is_readable(Sealer::vaultKeyPath())) {
                throw $e;
            }
            $this->sync();
            return $this->localEncryptorFor($userId);
        }
    }

    private function localEncryptorFor(int $userId): Encryptor
    {
        $row = $this->db->first(
            'SELECT key_id, sealed FROM node_backup_keys WHERE server_id = ? AND user_id = ? AND active = 1 ORDER BY updated_at DESC LIMIT 1',
            [Placements::localServerId(), $userId],
        ) ?? throw new KeyNotReady('Waiting for this account\'s backup key: the control server sends it to this server within a minute of a site being placed here.');
        return $this->open((string) $row['key_id'], (string) $row['sealed'], false);
    }

    /** This server (or the control vault): the encryptor that opens backups made with a key. */
    public function encryptorById(string $keyId): Encryptor
    {
        $row = $this->db->first('SELECT sealed FROM node_backup_keys WHERE server_id = ? AND key_id = ?', [Placements::localServerId(), $keyId]);
        if ($row !== null) {
            return $this->open($keyId, (string) $row['sealed'], false);
        }
        if (Placements::isControl() && is_readable(Sealer::vaultKeyPath())) {
            $sealed = $this->db->scalar('SELECT sealed FROM backup_keys WHERE key_id = ?', [$keyId]);
            if ($sealed) {
                return $this->open($keyId, (string) $sealed, true);
            }
        }
        throw new ProvisioningException("This server doesn't hold backup key {$keyId}: it only holds the keys of the accounts whose sites it hosts.");
    }

    private function open(string $keyId, string $sealed, bool $vault): Encryptor
    {
        $key = $vault ? Sealer::fromVault($sealed) : Sealer::fromNode($sealed);
        try {
            return new Encryptor($key, $keyId);
        } finally {
            sodium_memzero($key);
        }
    }

    public static function fingerprint(string $publicKey): string
    {
        return substr(hash('sha256', $publicKey), 0, 16);
    }

    /** Keys per account, for the panel (ids and dates only). @return list<array<string, mixed>> */
    public function list(?int $userId = null): array
    {
        return $this->db->all(
            'SELECT k.key_id, k.user_id, k.created_at, k.retired_at, COALESCE(u.company, u.name) AS account,
                    (SELECT COUNT(*) FROM node_backup_keys n WHERE n.key_id = k.key_id) AS servers,
                    (SELECT COUNT(*) FROM backups b WHERE b.key_id = k.key_id AND b.status = \'done\') AS backups
               FROM backup_keys k LEFT JOIN users u ON u.id = k.user_id'
            . ($userId !== null ? ' WHERE k.user_id = ' . (int) $userId : '') . ' ORDER BY k.user_id, k.id',
        );
    }
}
