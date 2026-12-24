<?php
declare(strict_types=1);

namespace ManageHost\Email;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Services\JobQueue;

/**
 * The control side of API email servers: GhostParse release packages uploaded in the panel,
 * installs of them, restarts, and reading the status the agent reports (EmailAgent).
 */
final class EmailServers
{
    /** Each upload piece: under the panel's request limit, and one MEDIUMBLOB row. */
    public const CHUNK = 1048576;
    public const MAX_BYTES = 200 * 1048576;
    /** Releases kept (older ones are removed once nothing refers to them). */
    public const KEEP = 5;

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /** @return array<string, mixed> */
    public function server(int $id): array
    {
        $s = $this->db->first("SELECT * FROM servers WHERE id = ? AND kind = 'email'", [$id]);
        if ($s === null) {
            throw new ValidationException(['server' => 'That isn\'t an API email server.']);
        }
        return $s;
    }

    /** @return array<string, mixed>|null the agent's last report */
    public static function status(array $server): ?array
    {
        $st = json_decode((string) ($server['email_status'] ?? ''), true);
        return is_array($st) ? $st : null;
    }

    // ------------------------------------------------------------ releases

    public function startRelease(string $name, int $size, string $sha256, ?int $userId): int
    {
        $name = trim($name);
        $sha256 = strtolower(trim(preg_replace('/\s.*$/s', '', trim($sha256)) ?? ''));
        $errors = [];
        if (!preg_match('/^ghostparse-[A-Za-z0-9._+-]{1,150}\.tar\.gz$/', $name)) {
            $errors['file'] = 'Choose a GhostParse package made by deploy/package.sh (ghostparse-….tar.gz).';
        }
        if ($size < 1 || $size > self::MAX_BYTES) {
            $errors['file'] = 'That file is empty or larger than 200 MB.';
        }
        if ($sha256 !== '' && !preg_match('/^[0-9a-f]{64}$/', $sha256)) {
            $errors['sha256'] = 'The checksum is the 64 characters at the start of the package\'s .sha256 file.';
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        $this->db->query("DELETE FROM email_release_chunks WHERE release_id IN (SELECT id FROM email_releases WHERE status = 'uploading' AND created_at < ?)", [gmdate('Y-m-d H:i:s', time() - 86400)]);
        $this->db->query("DELETE FROM email_releases WHERE status = 'uploading' AND created_at < ?", [gmdate('Y-m-d H:i:s', time() - 86400)]);
        return $this->db->insert('email_releases', [
            'name' => $name, 'sha256' => $sha256 !== '' ? $sha256 : null, 'size_bytes' => $size, 'received_bytes' => 0,
            'status' => 'uploading', 'uploaded_by' => $userId, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /** One piece, in order. Returns the bytes received so far (send that offset next). */
    public function chunk(int $releaseId, int $offset, string $data): int
    {
        $r = $this->db->first("SELECT * FROM email_releases WHERE id = ? AND status = 'uploading'", [$releaseId]) ?? throw new ValidationException(['file' => 'That upload has finished or was removed.']);
        $have = (int) $r['received_bytes'];
        if ($offset !== $have) {
            return $have; // resend from here
        }
        if ($data === '' || strlen($data) > self::CHUNK || $have + strlen($data) > (int) $r['size_bytes']) {
            throw new ValidationException(['file' => 'That piece doesn\'t fit the file being uploaded.']);
        }
        $n = (int) $this->db->scalar('SELECT COUNT(*) FROM email_release_chunks WHERE release_id = ?', [$releaseId]);
        $this->db->transaction(function (Database $db) use ($releaseId, $n, $data, $have): void {
            $db->insert('email_release_chunks', ['release_id' => $releaseId, 'n' => $n, 'data' => $data]);
            $db->update('email_releases', ['received_bytes' => $have + strlen($data)], 'id = ?', [$releaseId]);
        });
        return $have + strlen($data);
    }

    /** Check the whole package and make it installable. @return array<string, mixed> */
    public function completeRelease(int $releaseId): array
    {
        $r = $this->db->first("SELECT * FROM email_releases WHERE id = ? AND status = 'uploading'", [$releaseId]) ?? throw new ValidationException(['file' => 'That upload has finished or was removed.']);
        if ((int) $r['received_bytes'] !== (int) $r['size_bytes']) {
            throw new ValidationException(['file' => 'The upload isn\'t complete yet.']);
        }
        $ctx = hash_init('sha256');
        $head = '';
        foreach ($this->db->all('SELECT data FROM email_release_chunks WHERE release_id = ? ORDER BY n', [$releaseId]) as $c) {
            $head = $head === '' ? substr((string) $c['data'], 0, 2) : $head;
            hash_update($ctx, (string) $c['data']);
        }
        $sum = hash_final($ctx);
        if ($head !== "\x1f\x8b") {
            $this->removeRelease($releaseId);
            throw new ValidationException(['file' => 'That isn\'t a .tar.gz file.']);
        }
        if ($r['sha256'] !== null && !hash_equals((string) $r['sha256'], $sum)) {
            $this->removeRelease($releaseId);
            throw new ValidationException(['sha256' => 'The file doesn\'t match the checksum: it changed or didn\'t upload completely. Nothing was kept; upload it again.']);
        }
        $this->db->update('email_releases', ['sha256' => $sum, 'status' => 'ready'], 'id = ?', [$releaseId]);
        $this->prune();
        return $this->db->first('SELECT id, name, sha256, size_bytes FROM email_releases WHERE id = ?', [$releaseId]) ?? [];
    }

    public function removeRelease(int $releaseId): void
    {
        if ($this->db->scalar("SELECT 1 FROM email_update_runs WHERE release_id = ? AND status IN ('queued','running')", [$releaseId])) {
            throw new ValidationException(['release' => 'That release is being installed.']);
        }
        $this->db->query('DELETE FROM email_release_chunks WHERE release_id = ?', [$releaseId]);
        $this->db->query('DELETE FROM email_releases WHERE id = ?', [$releaseId]);
    }

    /** Keep the newest few ready releases. */
    public function prune(): void
    {
        $ids = array_map('intval', array_column($this->db->all("SELECT id FROM email_releases WHERE status = 'ready' ORDER BY id DESC"), 'id'));
        foreach (array_slice($ids, self::KEEP) as $old) {
            try {
                $this->removeRelease($old);
            } catch (ValidationException) {
                // in use: kept until next time
            }
        }
    }

    /** @return list<array<string, mixed>> */
    public function releases(): array
    {
        return $this->db->all("SELECT r.id, r.name, r.sha256, r.size_bytes, r.created_at, u.name AS user_name FROM email_releases r LEFT JOIN users u ON u.id = r.uploaded_by WHERE r.status = 'ready' ORDER BY r.id DESC");
    }

    // --------------------------------------------------------------- actions

    public function install(int $serverId, int $releaseId, ?int $userId): int
    {
        $server = $this->server($serverId);
        if (!$server['public_key'] || $server['status'] === 'retired') {
            throw new ValidationException(['release' => 'Approve the server first.']);
        }
        $this->db->first("SELECT id FROM email_releases WHERE id = ? AND status = 'ready'", [$releaseId]) ?? throw new ValidationException(['release' => 'Choose an uploaded release.']);
        if ($this->busy($serverId)) {
            throw new ValidationException(['release' => 'An install or update is already running on this server.']);
        }
        $runId = $this->db->insert('email_update_runs', ['server_id' => $serverId, 'release_id' => $releaseId, 'status' => 'queued', 'requested_by' => $userId, 'created_at' => gmdate('Y-m-d H:i:s')]);
        $this->jobs->dispatch('email.update', ['run_id' => $runId], $userId, null, null, $serverId, null, 0, 5);
        return $runId;
    }

    public function restart(int $serverId, string $service, ?int $userId): int
    {
        $this->server($serverId);
        if (!in_array($service, EmailAgent::RESTARTABLE, true)) {
            throw new ValidationException(['service' => 'That service isn\'t one the panel restarts.']);
        }
        return $this->jobs->dispatch('email.restart', ['service' => $service], $userId, null, null, $serverId, null, 0, 5);
    }

    public function reloadNginx(int $serverId, ?int $userId): int
    {
        $this->server($serverId);
        return $this->jobs->dispatch('email.nginx_reload', [], $userId, null, null, $serverId, null, 0, 5);
    }

    public function recheck(int $serverId, ?int $userId): int
    {
        $this->server($serverId);
        return $this->jobs->dispatch('email.check', [], $userId, null, null, $serverId, null, 0, 5);
    }

    public function busy(int $serverId): bool
    {
        return (bool) $this->db->scalar("SELECT 1 FROM email_update_runs WHERE server_id = ? AND status IN ('queued','running')", [$serverId])
            || (bool) $this->db->scalar("SELECT 1 FROM jobs WHERE server_id = ? AND type IN ('server.patch','email.update') AND status IN ('queued','running')", [$serverId]);
    }

    /** @return list<array<string, mixed>> */
    public function runs(int $serverId, int $limit = 10): array
    {
        return $this->db->all('SELECT r.*, e.name AS release_name, u.name AS user_name FROM email_update_runs r LEFT JOIN email_releases e ON e.id = r.release_id LEFT JOIN users u ON u.id = r.requested_by WHERE r.server_id = ? ORDER BY r.id DESC LIMIT ' . max(1, $limit), [$serverId]);
    }

    /** A run stuck as queued or running with no job left to finish it (the agent was replaced mid-install). */
    public function expireStale(int $now): int
    {
        return $this->db->query(
            "UPDATE email_update_runs SET status = 'failed', finished_at = ?, output = CONCAT(COALESCE(output, ''), '\nStopped: the server didn''t finish it within 2 hours.') WHERE status IN ('queued','running') AND created_at < ?",
            [gmdate('Y-m-d H:i:s', $now), gmdate('Y-m-d H:i:s', $now - 7200)],
        )->rowCount();
    }
}
