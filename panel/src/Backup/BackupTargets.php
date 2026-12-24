<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;

/**
 * Customers' own S3-compatible storage for their backups.
 *
 * An account can give its own bucket (AWS S3, Backblaze B2, Wasabi, Cloudflare
 * R2, Katapult Object Storage...). From then on its sites' backups go there
 * instead of the platform's bucket. Nothing else changes:
 *
 *  - backups are still encrypted with the account's backup key before they
 *    leave the server, so the bucket only ever holds ciphertext;
 *  - servers still hold no storage credentials: the control server picks the
 *    bucket when it names each backup (BackupBroker, DirectStore) and hands the
 *    server presigned links for that one object;
 *  - retention, restores, downloads and restore tests work as before.
 *
 * The secret key is sealed to the control server's vault key. The endpoint is
 * checked to be a public HTTPS address (never the platform's own network) every
 * time a client is made, not only when it's saved.
 */
final class BackupTargets
{
    /** @var array<int, S3Client> */
    private array $clients = [];
    /** @var (callable(string): list<string>)|null */
    private $resolve;
    /** @var (callable(array<string, mixed>): S3Client)|null */
    private $factory;

    /**
     * @param (callable(string): list<string>)|null $resolve host => addresses (tests)
     * @param (callable(array<string, mixed>): S3Client)|null $factory config => client (tests)
     */
    public function __construct(private readonly Database $db, ?callable $resolve = null, ?callable $factory = null)
    {
        $this->resolve = $resolve;
        $this->factory = $factory;
    }

    public static function allowed(): bool
    {
        return (bool) Config::get('backups.customer_storage', true);
    }

    /** @return array<string, mixed>|null */
    public function forAccount(int $accountId): ?array
    {
        return $this->db->first('SELECT * FROM backup_targets WHERE user_id = ?', [$accountId]);
    }

    /**
     * The target new backups of a site go to: its account's bucket once that
     * has passed its check, otherwise the platform's (null).
     */
    public function forSite(?int $siteId): ?int
    {
        if ($siteId === null || !self::allowed()) {
            return null;
        }
        $id = $this->db->scalar(
            "SELECT t.id FROM backup_targets t JOIN sites s ON s.user_id = t.user_id WHERE s.id = ? AND t.status = 'ok' AND t.enabled = 1",
            [$siteId],
        );
        return $id !== null ? (int) $id : null;
    }

    /** The client for a backup's storage: the platform's bucket, or the account's own. */
    public function client(?int $targetId, S3Client $platform): S3Client
    {
        if ($targetId === null) {
            return $platform;
        }
        if (isset($this->clients[$targetId])) {
            return $this->clients[$targetId];
        }
        $t = $this->db->first('SELECT * FROM backup_targets WHERE id = ?', [$targetId]) ?? throw new S3Exception("backup storage #{$targetId} no longer exists");
        return $this->clients[$targetId] = $this->make($t);
    }

    /** The object key inside a target: its own prefix, then the usual layout. */
    public static function keyIn(?array $target, string $key): string
    {
        $prefix = $target !== null ? trim((string) $target['prefix'], '/') : '';
        return $prefix !== '' ? "{$prefix}/{$key}" : $key;
    }

    /**
     * Save an account's storage and check it works (write, read back, delete
     * a small object). Returns what was checked. The secret is only replaced
     * when a new one is given.
     * @param array<string, string> $in endpoint, region, bucket, prefix, access_key, secret_key, path_style
     */
    public function save(int $accountId, array $in, ?int $actorId, ?int $now = null): string
    {
        $now ??= time();
        $existing = $this->forAccount($accountId);
        $endpoint = rtrim(trim((string) ($in['endpoint'] ?? '')), '/');
        $bucket = trim((string) ($in['bucket'] ?? ''));
        $region = trim((string) ($in['region'] ?? '')) ?: 'us-east-1';
        $prefix = trim(trim((string) ($in['prefix'] ?? '')), '/');
        $access = trim((string) ($in['access_key'] ?? ''));
        $secret = (string) ($in['secret_key'] ?? '');
        $errors = [];
        if (!preg_match('~^https://[a-z0-9.-]+(:\d{2,5})?$~i', $endpoint)) {
            $errors['endpoint'] = 'Use the provider\'s HTTPS endpoint, e.g. https://s3.eu-west-2.amazonaws.com';
        }
        if (!preg_match('/^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$/', $bucket)) {
            $errors['bucket'] = 'Bucket names are 3–63 lower-case letters, digits, dots and hyphens.';
        }
        if (!preg_match('/^[a-z0-9-]{2,40}$/i', $region)) {
            $errors['region'] = 'A region like eu-west-2 (or auto).';
        }
        if ($prefix !== '' && (!preg_match('~^[A-Za-z0-9._\-/]{1,200}$~', $prefix) || preg_match('~(^|/)\.{1,2}(/|$)|//~', $prefix))) {
            $errors['prefix'] = 'Letters, digits, dots, dashes, underscores and slashes only.';
        }
        if ($access === '' || strlen($access) > 200) {
            $errors['access_key'] = 'Enter the access key ID.';
        }
        if ($secret === '' && $existing === null) {
            $errors['secret_key'] = 'Enter the secret access key.';
        }
        if ($errors === []) {
            try {
                $this->checkHost((string) parse_url($endpoint, PHP_URL_HOST));
            } catch (ValidationException $e) {
                $errors += $e->errors;
            }
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        $row = [
            'endpoint' => $endpoint, 'region' => $region, 'bucket' => $bucket, 'prefix' => $prefix,
            'path_style' => !empty($in['path_style']) ? 1 : 0, 'access_key' => $access,
            'secret_sealed' => $secret !== '' ? Sealer::toVault($secret) : (string) $existing['secret_sealed'],
            'status' => 'unchecked', 'last_error' => null, 'updated_at' => gmdate('Y-m-d H:i:s', $now), 'updated_by' => $actorId,
        ];
        if ($existing) {
            $this->db->update('backup_targets', $row, 'id = ?', [$existing['id']]);
            $id = (int) $existing['id'];
            unset($this->clients[$id]);
        } else {
            $id = $this->db->insert('backup_targets', $row + ['user_id' => $accountId, 'enabled' => 1, 'created_at' => gmdate('Y-m-d H:i:s', $now)]);
        }
        if ($secret === '') {
            // The panel can't open the sealed secret (only the control worker holds the vault key):
            // the worker checks it within a minute.
            return 'Saved. The details are being checked; this takes about a minute.';
        }
        return $this->check($id, $now, $secret);
    }

    /** Ask the control worker to check the storage again. */
    public function recheck(int $id): void
    {
        $this->db->update('backup_targets', ['status' => 'unchecked', 'last_error' => null], 'id = ?', [$id]);
    }

    /** Control worker, each minute: check storage saved without a fresh secret, or asked to be checked again. */
    public function checkPending(?int $now = null): int
    {
        $n = 0;
        foreach ($this->db->all("SELECT id FROM backup_targets WHERE status = 'unchecked' ORDER BY id LIMIT 10") as $row) {
            try {
                $this->check((int) $row['id'], $now);
            } catch (ValidationException) {
                // Recorded on the row.
            }
            $n++;
        }
        return $n;
    }

    /**
     * Write, read back and delete a small object. Marks the target ok or failed.
     * $secret: the one just typed in (the panel can't open the sealed copy).
     */
    public function check(int $id, ?int $now = null, ?string $secret = null): string
    {
        $now ??= time();
        $t = $this->db->first('SELECT * FROM backup_targets WHERE id = ?', [$id]) ?? throw new S3Exception('no such storage');
        $key = self::keyIn($t, '.managehost-check');
        $probe = tempnam(sys_get_temp_dir(), 'mh');
        $back = "{$probe}.back";
        try {
            $s3 = $this->make($t, $secret);
            unset($this->clients[$id]);
            $body = 'ManageHost storage check ' . gmdate('c', $now) . ' ' . bin2hex(random_bytes(8));
            file_put_contents($probe, $body);
            $s3->putFile($key, $probe);
            $s3->getFile($key, $back);
            if ((string) @file_get_contents($back) !== $body) {
                throw new S3Exception('what was read back differs from what was written');
            }
            $s3->delete($key);
            $this->db->update('backup_targets', ['status' => 'ok', 'last_error' => null, 'checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$id]);
            return "Wrote, read back and deleted a test object in {$t['bucket']}.";
        } catch (\Throwable $e) {
            $msg = mb_substr(self::plain($e->getMessage()), 0, 500);
            $this->db->update('backup_targets', ['status' => 'failed', 'last_error' => $msg, 'checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$id]);
            throw new ValidationException(['endpoint' => "The storage check failed: {$msg}"]);
        } finally {
            @unlink($probe);
            @unlink($back);
        }
    }

    /** Pause or resume sending backups to the account's bucket (back to the platform's while paused). */
    public function setEnabled(int $accountId, bool $on, ?int $now = null): void
    {
        $this->db->query('UPDATE backup_targets SET enabled = ?, updated_at = ? WHERE user_id = ?', [$on ? 1 : 0, gmdate('Y-m-d H:i:s', $now ?? time()), $accountId]);
    }

    /**
     * Forget an account's storage. Refused while backups still kept are stored
     * there: those need the credentials to be restored or pruned.
     */
    public function remove(int $accountId): void
    {
        $t = $this->forAccount($accountId);
        if ($t === null) {
            return;
        }
        $held = (int) $this->db->scalar("SELECT COUNT(*) FROM backups WHERE target_id = ? AND storage_key IS NOT NULL", [$t['id']]);
        if ($held > 0) {
            throw new ValidationException(['endpoint' => "{$held} backup(s) are still kept in this bucket. Pause it instead: new backups go to WILDYE storage, and these expire on their own."]);
        }
        $this->db->query('DELETE FROM backup_targets WHERE id = ?', [$t['id']]);
    }

    /** @param array<string, mixed> $t */
    private function make(array $t, ?string $secret = null): S3Client
    {
        $this->checkHost((string) parse_url((string) $t['endpoint'], PHP_URL_HOST));
        $config = [
            'endpoint' => (string) $t['endpoint'], 'region' => (string) $t['region'], 'bucket' => (string) $t['bucket'],
            'access_key' => (string) $t['access_key'], 'secret_key' => $secret ?? Sealer::fromVault((string) $t['secret_sealed']),
            'path_style' => (bool) $t['path_style'],
        ];
        return $this->factory !== null ? ($this->factory)($config) : S3Client::fromConfig($config);
    }

    /**
     * The endpoint must be somewhere on the internet: not this platform's
     * servers, a private network or the cloud metadata address.
     */
    public function checkHost(string $host): void
    {
        $host = strtolower($host);
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            throw new ValidationException(['endpoint' => 'That endpoint isn\'t a public address.']);
        }
        $addresses = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : ($this->resolve !== null ? ($this->resolve)($host) : self::lookup($host));
        if ($addresses === []) {
            throw new ValidationException(['endpoint' => "{$host} doesn't resolve."]);
        }
        $ours = array_filter([(string) Config::get('server.ipv4', ''), (string) Config::get('server.ipv6', '')]);
        foreach ($addresses as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false || in_array($ip, $ours, true)
                || $this->db->scalar('SELECT 1 FROM servers WHERE public_ipv4 = ? OR public_ipv6 = ? OR private_ip = ? LIMIT 1', [$ip, $ip, $ip])) {
                throw new ValidationException(['endpoint' => 'That endpoint isn\'t a public address.']);
            }
        }
    }

    /** @return list<string> */
    private static function lookup(string $host): array
    {
        $out = [];
        foreach ([DNS_A, DNS_AAAA] as $type) {
            foreach (@dns_get_record($host, $type) ?: [] as $r) {
                $out[] = (string) ($r['ip'] ?? $r['ipv6'] ?? '');
            }
        }
        return array_values(array_filter($out));
    }

    /** Provider errors without anything that looks like a credential. */
    private static function plain(string $message): string
    {
        return (string) preg_replace('/(Signature|Credential|X-Amz-[A-Za-z-]+)=[^&\s"]+/', '$1=…', strip_tags($message));
    }
}
