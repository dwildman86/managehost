<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/**
 * Reads the tail of a site's log files on the server that holds them. The
 * panel asks through a job, so it never needs access to customer homes and the
 * same viewer works for every server in a cluster.
 */
final class LogReader
{
    public function __construct(private readonly System $system)
    {
    }

    public const MAX_LINES = 2000;
    private const MAX_READ = 4_000_000;

    public const FILES = [
        'access.log' => 'Web requests',
        'nginx-error.log' => 'Web server errors',
        'php-error.log' => 'PHP errors',
        'php-slow.log' => 'Slow PHP requests (over 10s)',
        'scheduler.log' => 'Scheduler',
        'redis.log' => 'Redis',
    ];

    public static function validFile(string $file): bool
    {
        return isset(self::FILES[$file]) || preg_match('/^worker-[a-z0-9][a-z0-9-]{0,39}\.log$/', $file) === 1;
    }

    public function tail(int $siteId, string $file, int $lines, string $filter, NodeProvisioner $node): string
    {
        if (!self::validFile($file)) {
            throw new ProvisioningException('Unknown log file');
        }
        $site = $node->load($siteId, false);
        $path = Paths::siteHome((string) $site['system_user']) . '/logs/' . $file;
        // logs/ belongs to the site user: never follow a link they planted.
        if (is_link($path) || !is_file($path)) {
            return '';
        }
        $lines = max(1, min(self::MAX_LINES, $lines));
        // Read as the site user: whatever the file is by the time we open it, root's privileges don't apply.
        [$code, $data] = $this->system->run(['runuser', '-u', (string) $site['system_user'], '--', 'tail', '-c', (string) self::MAX_READ, '--', $path], false);
        if ($code !== 0) {
            return '';
        }
        $start = strlen($data) >= self::MAX_READ ? 1 : 0;
        $rows = explode("\n", rtrim($data, "\n"));
        if ($start > 0) {
            array_shift($rows); // first row is probably partial
        }
        $filter = trim($filter);
        if ($filter !== '') {
            $rows = array_values(array_filter($rows, static fn (string $r) => stripos($r, $filter) !== false));
        }
        $rows = array_slice($rows, -$lines);
        return mb_scrub(implode("\n", $rows), 'UTF-8');
    }
}
