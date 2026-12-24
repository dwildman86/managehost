<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\Paths;

/**
 * A second copy of everything in the backup bucket (backups, database changes, logs) at another provider,
 * written with an S3 Object Lock: for backups.offsite.retain_days nobody can delete or overwrite it, not even
 * with the credentials the control server holds. If the control server is taken, the intruder can delete the
 * main bucket but not this one.
 *
 * Runs on the control server after each hourly backup run. Objects are already encrypted, so the second
 * provider only sees ciphertext. Nothing here ever deletes from that bucket: a lifecycle rule at the provider
 * removes copies once their lock has passed (docs/OPERATIONS.md, Locked copy at a second provider).
 */
final class Offsite
{
    public const MODES = ['COMPLIANCE', 'GOVERNANCE'];
    /** A copy still missing after this long raises an alert. */
    public const LATE_HOURS = 6;
    /** Give up on an object (and alert) after this many failed attempts. */
    public const MAX_ATTEMPTS = 5;

    public function __construct(
        private readonly Database $db,
        private readonly S3Client $from,
        private readonly S3Client $to,
        private readonly string $prefix,
        private readonly int $retainDays,
        private readonly string $mode = 'COMPLIANCE',
        private readonly ?string $tmpDir = null,
    ) {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('backups.enabled', false) && trim((string) Config::get('backups.offsite.bucket', '')) !== '';
    }

    public static function retainDays(): int
    {
        return max(1, min(3650, (int) Config::get('backups.offsite.retain_days', 30)));
    }

    public static function mode(): string
    {
        $mode = strtoupper((string) Config::get('backups.offsite.mode', 'COMPLIANCE'));
        return in_array($mode, self::MODES, true) ? $mode : 'COMPLIANCE';
    }

    /** Everything this platform writes to the bucket starts with this. */
    public static function prefix(): string
    {
        $prefix = trim((string) Config::get('backups.prefix', 'managehost'), '/');
        $host = preg_replace('/[^a-z0-9.\-]/', '', strtolower((string) Config::get('app.panel_domain', 'server'))) ?: 'server';
        return "{$prefix}/{$host}/";
    }

    public static function fromConfig(Database $db): ?self
    {
        if (!self::enabled()) {
            return null;
        }
        $c = (array) Config::get('backups.offsite', []);
        foreach (['endpoint', 'bucket', 'access_key', 'secret_key'] as $k) {
            if (trim((string) ($c[$k] ?? '')) === '') {
                throw new S3Exception("backups.offsite.{$k} is not configured");
            }
        }
        $to = new S3Client((string) $c['endpoint'], (string) ($c['region'] ?? 'us-east-1'), (string) $c['bucket'], (string) $c['access_key'], (string) $c['secret_key'], isset($c['path_style']) ? (bool) $c['path_style'] : null);
        return new self($db, S3Client::fromConfig((array) Config::get('backups.s3', [])), $to, self::prefix(), self::retainDays(), self::mode());
    }

    /**
     * Copy what's missing, newest first, until the time is up. Objects older than the retention aren't copied
     * (they'd be unlocked at once).
     * @return array{copied: int, bytes: int, failed: int, pending: int, errors: list<string>}
     */
    public function run(int $budgetSeconds = 2700, ?int $now = null): array
    {
        $now ??= time();
        $deadline = time() + $budgetSeconds;
        $done = array_flip(array_column($this->db->all("SELECT object_key FROM offsite_copies WHERE status = 'copied'"), 'object_key'));
        $gaveUp = array_flip(array_column($this->db->all('SELECT object_key FROM offsite_copies WHERE status = ? AND attempts >= ?', ['failed', self::MAX_ATTEMPTS]), 'object_key'));
        $todo = [];
        foreach ($this->from->list($this->prefix, 200000) as $o) {
            $modified = strtotime($o['modified']) ?: $now;
            if (isset($done[$o['key']]) || isset($gaveUp[$o['key']]) || $modified < $now - $this->retainDays * 86400) {
                continue;
            }
            $todo[] = $o + ['at' => $modified];
        }
        usort($todo, static fn ($a, $b) => $b['at'] <=> $a['at']);
        $result = ['copied' => 0, 'bytes' => 0, 'failed' => 0, 'pending' => count($todo), 'errors' => []];
        foreach ($todo as $o) {
            if (time() >= $deadline) {
                break;
            }
            try {
                $this->copy($o['key'], (int) $o['size'], $now);
                $result['copied']++;
                $result['bytes'] += (int) $o['size'];
                $result['pending']--;
            } catch (\Throwable $e) {
                $result['failed']++;
                $result['errors'][] = "{$o['key']}: {$e->getMessage()}";
                $this->db->query(
                    "INSERT INTO offsite_copies (object_key, size, status, attempts, error, updated_at) VALUES (?, ?, 'failed', 1, ?, ?)
                     ON DUPLICATE KEY UPDATE status = 'failed', attempts = attempts + 1, error = VALUES(error), updated_at = VALUES(updated_at)",
                    [$o['key'], (int) $o['size'], mb_substr($e->getMessage(), 0, 1000), gmdate('Y-m-d H:i:s')],
                );
            }
        }
        return $result;
    }

    /** Fetch one object, write it locked at the second provider, then check it's there, whole and locked. */
    public function copy(string $key, int $size, ?int $now = null): void
    {
        $now ??= time();
        $dir = $this->tmpDir ?? Paths::backups() . '/offsite-tmp';
        if (!is_dir($dir)) {
            mkdir($dir, 0700, true);
        }
        $free = @disk_free_space($dir);
        if ($free !== false && $free < $size + 512 * 1048576) {
            throw new \RuntimeException('not enough free disk on the control server to copy it (' . round($size / 1048576) . ' MB)');
        }
        $tmp = $dir . '/' . bin2hex(random_bytes(8));
        try {
            $this->from->getFile($key, $tmp);
            clearstatcache(true, $tmp);
            if ((int) filesize($tmp) !== $size) {
                throw new \RuntimeException('downloaded ' . filesize($tmp) . " bytes, the bucket lists {$size}");
            }
            $until = $now + $this->retainDays * 86400;
            $version = $this->to->putLocked($key, $tmp, $until, $this->mode);
            $there = $this->to->head($key);
            if ($there !== $size) {
                throw new \RuntimeException("the copy has {$there} bytes, not {$size}");
            }
            $lock = $this->to->retention($key, $version);
            if ($lock === null || $lock['until'] < $until - 60) {
                // Some storage applies the lock to single uploads only: set it on the version now.
                $this->to->lock($key, $version, $until, $this->mode);
                $lock = $this->to->retention($key, $version);
            }
            if ($lock === null || $lock['until'] < $until - 60) {
                throw new \RuntimeException('the copy was written but is not locked: turn Object Lock on for the bucket (it can only be chosen when the bucket is created)');
            }
            $this->db->query(
                "INSERT INTO offsite_copies (object_key, size, version_id, status, attempts, error, retain_until, copied_at, updated_at) VALUES (?, ?, ?, 'copied', 1, NULL, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE size = VALUES(size), version_id = VALUES(version_id), status = 'copied', error = NULL, retain_until = VALUES(retain_until), copied_at = VALUES(copied_at), updated_at = VALUES(updated_at)",
                [$key, $size, $version, gmdate('Y-m-d H:i:s', $lock['until']), gmdate('Y-m-d H:i:s'), gmdate('Y-m-d H:i:s')],
            );
        } finally {
            @unlink($tmp);
        }
    }

    /**
     * `mh backup offsite test`: the bucket has Object Lock on, and a small probe can be written locked (for a
     * day: it can't be removed before then) and read back.
     * @return list<string>
     */
    public function test(): array
    {
        $out = [];
        $lock = $this->to->objectLock();
        if ($lock === null || !$lock['enabled']) {
            throw new S3Exception('Object Lock is not on for this bucket. It can only be turned on when a bucket is created: make a new bucket with Object Lock (and versioning) on.');
        }
        $out[] = 'Object Lock is on' . ($lock['mode'] ? " (default: {$lock['mode']}, {$lock['days']} days)" : ' (no default retention: each copy sets its own)');
        $probe = tempnam(sys_get_temp_dir(), 'mh-offsite-');
        file_put_contents($probe, 'managehost offsite probe ' . gmdate('c') . "\n");
        try {
            $key = $this->prefix . 'probe/' . gmdate('Ymd-His') . '.txt';
            $version = $this->to->putLocked($key, $probe, time() + 86400, $this->mode);
            $r = $this->to->retention($key, $version);
            if ($r === null) {
                throw new S3Exception('a probe was written but came back unlocked');
            }
            $out[] = "a probe was written locked ({$r['mode']}) until " . gmdate('Y-m-d H:i', $r['until']) . " UTC: {$key}";
        } finally {
            @unlink($probe);
        }
        $out[] = "copies are kept locked for {$this->retainDays} days, mode {$this->mode}";
        return $out;
    }

    /**
     * Backups that should be at the second provider by now and aren't: finished more than LATE_HOURS ago,
     * inside the retention, with no copy (or copying failed every time).
     * @return list<array<string, mixed>>
     */
    public static function late(Database $db, ?int $now = null): array
    {
        $now ??= time();
        return $db->all(
            "SELECT b.id, b.kind, b.label, b.finished_at, b.storage_key, c.error, c.attempts FROM backups b
               LEFT JOIN offsite_copies c ON c.object_key = b.storage_key
              WHERE b.status = 'done' AND b.storage_key IS NOT NULL AND b.target_id IS NULL
                AND b.finished_at < ? AND b.finished_at > ?
                AND (c.id IS NULL OR c.status <> 'copied')
              ORDER BY b.id LIMIT 50",
            [gmdate('Y-m-d H:i:s', $now - self::LATE_HOURS * 3600), gmdate('Y-m-d H:i:s', $now - self::retainDays() * 86400)],
        );
    }
}
