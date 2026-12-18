<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\SshKey;
use ManageHost\Core\ValidationException;

/**
 * SFTP/SSH access for a site. The site's Linux user is the login; SFTP users
 * are chrooted to the site home, shell (SSH) access is admin-only.
 */
final class AccessService
{
    public const MAX_KEYS = 20;

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /** @param array<string, mixed> $site */
    public function setMode(array $site, string $mode, bool $actorIsAdmin, int $actorId): void
    {
        if (!in_array($mode, ['disabled', 'sftp', 'ssh'], true)) {
            throw new ValidationException(['ssh_mode' => 'Choose an access mode.']);
        }
        if ($mode === 'ssh' && !$actorIsAdmin) {
            throw new ValidationException(['ssh_mode' => 'Only an administrator can enable shell access.']);
        }
        if ($site['status'] !== 'active' && $site['status'] !== 'suspended') {
            throw new ValidationException(['ssh_mode' => 'The site must finish provisioning first.']);
        }
        $this->db->update('sites', ['ssh_mode' => $mode], 'id = ?', [$site['id']]);
        $this->sync($site, $actorId);
    }

    /** @param array<string, mixed> $site */
    public function addKey(array $site, string $name, string $publicKey, int $actorId): void
    {
        $key = SshKey::parse($publicKey);
        if ($key === null) {
            throw new ValidationException(['public_key' => 'Paste a single OpenSSH public key (ssh-ed25519, ecdsa or RSA ≥ 2048 bits), without options.']);
        }
        $name = trim($name) !== '' ? mb_substr(trim($name), 0, 100) : ($key->comment ?: 'key');
        if ($this->db->scalar('SELECT 1 FROM ssh_keys WHERE site_id = ? AND fingerprint = ?', [$site['id'], $key->fingerprint()])) {
            throw new ValidationException(['public_key' => 'That key is already added to this site.']);
        }
        if ((int) $this->db->scalar('SELECT COUNT(*) FROM ssh_keys WHERE site_id = ?', [$site['id']]) >= self::MAX_KEYS) {
            throw new ValidationException(['public_key' => 'A site can have at most ' . self::MAX_KEYS . ' keys.']);
        }
        $this->db->insert('ssh_keys', [
            'site_id' => $site['id'],
            'name' => $name,
            'public_key' => $key->line(),
            'fingerprint' => $key->fingerprint(),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->sync($site, $actorId);
    }

    /** @param array<string, mixed> $site */
    public function removeKey(array $site, int $keyId, int $actorId): void
    {
        $this->db->query('DELETE FROM ssh_keys WHERE id = ? AND site_id = ?', [$keyId, $site['id']]);
        $this->sync($site, $actorId);
    }

    /** Remove every SSH key (after a break-in: the customer adds back only the ones they still trust). Returns how many. @param array<string, mixed> $site */
    public function removeAllKeys(array $site, int $actorId): int
    {
        $n = $this->db->query('DELETE FROM ssh_keys WHERE site_id = ?', [$site['id']])->rowCount();
        $this->sync($site, $actorId);
        return $n;
    }

    /**
     * Generate a password, hash it here (SHA-512 crypt) and send only the hash
     * to the worker. Returns the plaintext to show once.
     * @param array<string, mixed> $site
     */
    public function generatePassword(array $site, int $actorId): string
    {
        $password = random_password(20);
        $salt = substr(strtr(base64_encode(random_bytes(12)), '+', '.'), 0, 16);
        $hash = crypt($password, '$6$rounds=100000$' . $salt . '$');
        $this->db->update('sites', ['ssh_password_set' => 1], 'id = ?', [$site['id']]);
        (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.ssh_password', ['hash' => $hash], $actorId);
        return $password;
    }

    /** @param array<string, mixed> $site */
    public function removePassword(array $site, int $actorId): void
    {
        $this->db->update('sites', ['ssh_password_set' => 0], 'id = ?', [$site['id']]);
        (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.ssh_password', ['hash' => null], $actorId);
    }

    /** @param array<string, mixed> $site */
    private function sync(array $site, int $actorId): void
    {
        (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.ssh_sync', [], $actorId);
    }
}
