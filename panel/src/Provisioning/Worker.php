<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\JobQueue;
use PDO;

/**
 * The root provisioning worker (systemd unit managehost-worker.service).
 * Polls the job queue and applies changes to the server.
 */
final class Worker
{
    private bool $stop = false;
    private int $lastMaintenance = 0;
    private ?PDO $mysql = null;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $queue,
        private readonly System $system,
        private ?Client $cloudflare = null,
        ?PDO $mysql = null,
    ) {
        $this->mysql = $mysql;
    }

    public function run(bool $once = false): void
    {
        if (function_exists('pcntl_async_signals')) {
            pcntl_async_signals(true);
            pcntl_signal(SIGTERM, fn () => $this->stop = true);
            pcntl_signal(SIGINT, fn () => $this->stop = true);
        }
        $recovered = $this->queue->recoverStale();
        if ($recovered > 0) {
            fwrite(STDOUT, "recovered {$recovered} stale job(s)\n");
        }
        while (!$this->stop) {
            $this->maintenance();
            $job = $this->queue->claim();
            if ($job === null) {
                if ($once) {
                    return;
                }
                sleep(2);
                continue;
            }
            $this->process($job);
            if ($once) {
                return;
            }
        }
    }

    /** Periodic housekeeping: expire temporary IP bans at Cloudflare. */
    private function maintenance(): void
    {
        if (time() - $this->lastMaintenance < 60) {
            return;
        }
        $this->lastMaintenance = time();
        try {
            if (Config::get('cloudflare.api_token')) {
                $expired = (new \ManageHost\Security\Firewall($this->db, $this->cloudflare ??= Client::fromConfig()))->expire();
                if ($expired > 0) {
                    fwrite(STDOUT, "expired {$expired} IP ban(s)\n");
                }
            }
        } catch (\Throwable $e) {
            fwrite(STDERR, "maintenance: {$e->getMessage()}\n");
        }
    }

    /** @param array<string, mixed> $job */
    public function process(array $job): void
    {
        $id = (int) $job['id'];
        $this->system->setLogger(fn (string $line) => $this->queue->log($id, $line));
        fwrite(STDOUT, sprintf("[%s] job #%d %s (attempt %d)\n", gmdate('c'), $id, $job['type'], $job['attempts']));

        try {
            $this->handle($job['type'], $job['payload']);
            $this->queue->complete($id);
            $this->scrubSecrets($id, $job['type']);
        } catch (\Throwable $e) {
            // Retry transient failures (Cloudflare/network); fail fast on validation problems.
            $transient = $e instanceof CloudflareException && ($e->httpStatus === 0 || $e->httpStatus === 429 || $e->httpStatus >= 500);
            $retry = $transient && $job['attempts'] < JobQueue::MAX_ATTEMPTS;
            $this->queue->fail($id, $e->getMessage(), $retry);
            if (!$retry) {
                $this->scrubSecrets($id, $job['type']);
            }
            fwrite(STDERR, "job #{$id} failed: {$e->getMessage()}\n");
            if ($retry) {
                sleep(5 * $job['attempts']);
            }
        }
    }

    /** @param array<string, mixed> $payload */
    private function handle(string $type, array $payload): void
    {
        switch ($type) {
            case 'site.create':
                $this->sites()->create((int) $payload['site_id']);
                break;
            case 'site.delete':
                $this->sites()->delete((int) $payload['site_id']);
                break;
            case 'site.php_version':
                $this->sites()->changePhpVersion((int) $payload['site_id'], (string) $payload['from'], (string) $payload['to']);
                break;
            case 'site.reissue_certificate':
                $this->sites()->reissueCertificate((int) $payload['site_id']);
                break;
            case 'site.suspend':
                $this->sites()->setSuspended((int) $payload['site_id'], true);
                break;
            case 'site.unsuspend':
                $this->sites()->setSuspended((int) $payload['site_id'], false);
                break;
            case 'site.ssh_sync':
                $this->sites()->syncSsh((int) $payload['site_id']);
                break;
            case 'site.ssh_password':
                $this->sites()->setSshPassword((int) $payload['site_id'], isset($payload['hash']) && is_string($payload['hash']) ? $payload['hash'] : null);
                break;
            case 'site.backup':
                \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->backupSite((int) $payload['site_id'], 'manual');
                break;
            case 'site.restore':
                \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->restoreSite((int) $payload['backup_id']);
                break;
            case 'server.backup':
                \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->backupServer('manual');
                break;
            case 'database.create':
                $this->databases()->create((int) $payload['database_id'], (string) $payload['password']);
                break;
            case 'database.password':
                $this->databases()->changePassword((int) $payload['database_id'], (string) $payload['password']);
                break;
            case 'database.delete':
                $this->databases()->delete((int) $payload['database_id']);
                break;
            default:
                throw new ProvisioningException("Unknown job type {$type}");
        }
    }

    private function scrubSecrets(int $id, string $type): void
    {
        if (str_starts_with($type, 'database.')) {
            $this->queue->scrub($id, ['password']);
        }
        if ($type === 'site.ssh_password') {
            $this->queue->scrub($id, ['hash']);
        }
    }

    private function sites(): SiteProvisioner
    {
        $cf = $this->cloudflare ??= Client::fromConfig();
        return new SiteProvisioner($this->db, $cf, $this->system, new OriginCertificates($cf, $this->system));
    }

    private function databases(): DatabaseProvisioner
    {
        if ($this->mysql === null) {
            $socket = (string) Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock');
            $user = (string) Config::get('provisioner.mysql_user', 'root');
            $password = (string) Config::get('provisioner.mysql_password', '');
            $this->mysql = Database::connect('', 0, null, $user, $password, $socket)->pdo();
        }
        return new DatabaseProvisioner($this->db, $this->mysql, $this->system);
    }
}
