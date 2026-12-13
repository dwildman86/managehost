<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/**
 * Runs system commands and writes files for the root worker.
 * Commands are always executed as argument arrays — never through a shell —
 * so no value can be interpreted as shell syntax.
 */
class System
{
    /** @var \Closure(string): void */
    private \Closure $logger;

    public function __construct(?\Closure $logger = null)
    {
        $this->logger = $logger ?? static function (string $line): void {
        };
    }

    public function setLogger(\Closure $logger): void
    {
        $this->logger = $logger;
    }

    public function log(string $line): void
    {
        ($this->logger)($line);
    }

    /**
     * @param list<string> $command
     * @param string|null $stdinFile file fed to the command's standard input
     * @param array<string, string>|null $env extra environment variables
     * @return array{int, string} exit code and combined output
     */
    public function run(array $command, bool $check = true, ?string $stdinFile = null, ?array $env = null): array
    {
        $this->log('$ ' . implode(' ', array_map(static fn ($a) => preg_match('/^[\w.\/:=@,+-]+$/', $a) ? $a : escapeshellarg($a), $command)) . ($stdinFile ? " < {$stdinFile}" : ''));
        $fullEnv = $env === null ? null : [...getenv(), ...$env];
        $process = proc_open($command, [0 => ['file', $stdinFile ?? '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, null, $fullEnv);
        if (!is_resource($process)) {
            throw new ProvisioningException('Could not start ' . $command[0]);
        }
        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $code = proc_close($process);
        if ($check && $code !== 0) {
            throw new ProvisioningException(sprintf('%s exited with code %d: %s', $command[0], $code, mb_substr(trim($output), 0, 2000)));
        }
        return [$code, $output];
    }

    /**
     * Run a command and hand its standard output, as a stream, to $consume
     * (for output too large, or too sensitive, to hold or write in plain).
     * Standard error is kept for the error message.
     * @param list<string> $command
     * @param \Closure(resource): void $consume
     */
    public function runStream(array $command, \Closure $consume): void
    {
        $this->log('$ ' . implode(' ', array_map(static fn ($a) => preg_match('/^[\w.\/:=@,+-]+$/', $a) ? $a : escapeshellarg($a), $command)) . ' | (stream)');
        $err = tmpfile();
        $process = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => $err], $pipes);
        if (!is_resource($process)) {
            throw new ProvisioningException('Could not start ' . $command[0]);
        }
        try {
            $consume($pipes[1]);
        } finally {
            fclose($pipes[1]);
            $code = proc_close($process);
        }
        if ($code !== 0) {
            rewind($err);
            throw new ProvisioningException(sprintf('%s exited with code %d: %s', $command[0], $code, mb_substr(trim((string) stream_get_contents($err)), 0, 2000)));
        }
    }

    public function userExists(string $user): bool
    {
        return function_exists('posix_getpwnam') ? posix_getpwnam($user) !== false : $this->run(['id', '-u', $user], false)[0] === 0;
    }

    /** Write a file atomically with the given mode and ownership. */
    public function writeFile(string $path, string $content, int $mode = 0644, ?string $owner = null, ?string $group = null): void
    {
        $dir = dirname($path);
        if (!is_dir($dir) && !mkdir($dir, 0755, true) && !is_dir($dir)) {
            throw new ProvisioningException("Could not create directory {$dir}");
        }
        $tmp = $dir . '/.' . basename($path) . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $old = umask(0077);
        try {
            if (file_put_contents($tmp, $content) === false) {
                throw new ProvisioningException("Could not write {$path}");
            }
        } finally {
            umask($old);
        }
        chmod($tmp, $mode);
        if ($owner !== null) {
            chown($tmp, $owner);
        }
        if ($group !== null) {
            chgrp($tmp, $group);
        }
        if (!rename($tmp, $path)) {
            @unlink($tmp);
            throw new ProvisioningException("Could not move file into place: {$path}");
        }
        \ManageHost\Security\Integrity::recordManaged($path, $content, $mode, $owner, $group);
        $this->log("wrote {$path}");
    }

    public function removeFile(string $path): void
    {
        if (is_file($path) || is_link($path)) {
            unlink($path);
            \ManageHost\Security\Integrity::recordManaged($path, null);
            $this->log("removed {$path}");
        }
    }

    public function ensureDir(string $path, int $mode, ?string $owner = null, ?string $group = null): void
    {
        if (!is_dir($path) && !mkdir($path, $mode, true) && !is_dir($path)) {
            throw new ProvisioningException("Could not create directory {$path}");
        }
        chmod($path, $mode);
        if ($owner !== null) {
            chown($path, $owner);
        }
        if ($group !== null) {
            chgrp($path, $group);
        }
    }

    /** nginx >= 1.25.1 uses "http2 on;"; older builds need "listen ... http2". */
    public function nginxHasHttp2Directive(): bool
    {
        static $cached = null;
        if ($cached === null) {
            [, $out] = $this->run(['nginx', '-v'], false);
            $cached = preg_match('#nginx/(\d+)\.(\d+)\.(\d+)#', $out, $m)
                ? version_compare("{$m[1]}.{$m[2]}.{$m[3]}", '1.25.1', '>=')
                : true;
        }
        return $cached;
    }

    /** Only emit "listen [::]" when the kernel has IPv6, or nginx refuses to start. */
    public function ipv6Available(): bool
    {
        return is_readable('/proc/net/if_inet6') && trim((string) file_get_contents('/proc/net/if_inet6')) !== '';
    }

    public function reloadService(string $service): void
    {
        $this->run(['systemctl', 'reload', $service]);
    }
}
