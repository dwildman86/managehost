<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/**
 * Runs a PHP, Composer or Artisan command for a site, as the site's own user,
 * with the site's PHP version, in the site's directory. No shell is involved:
 * the command line is split into arguments here, and pipes, redirects and
 * chaining are refused rather than passed on as literal text.
 */
final class SiteCommand
{
    public const PROGRAMS = ['php', 'composer', 'artisan'];
    public const DEFAULT_TIMEOUT = 600;
    public const MAX_TIMEOUT = 1800;
    /** Output kept in the job log (the end of it, when longer). */
    public const MAX_OUTPUT = 256 * 1024;

    /** @var ?\Closure(string): void */
    private ?\Closure $onOutput = null;

    public function __construct(private readonly System $system)
    {
    }

    /** Called about once a second, and at the end, with everything shown so far. */
    public function onOutput(\Closure $callback): self
    {
        $this->onOutput = $callback;
        return $this;
    }

    /**
     * Split a command line into arguments, as a POSIX shell would for plain
     * words, single quotes, double quotes and backslashes; nothing is expanded.
     *
     * @return list<string>
     */
    public static function parse(string $line): array
    {
        $line = trim(str_replace(["\r", "\n"], ' ', $line));
        $args = [];
        $cur = '';
        $inWord = false;
        $len = strlen($line);
        for ($i = 0; $i < $len; $i++) {
            $c = $line[$i];
            if ($c === ' ' || $c === "\t") {
                if ($inWord) {
                    $args[] = $cur;
                    $cur = '';
                    $inWord = false;
                }
                continue;
            }
            $inWord = true;
            if ($c === "'") {
                $end = strpos($line, "'", $i + 1);
                if ($end === false) {
                    throw new ProvisioningException('Unclosed single quote');
                }
                $cur .= substr($line, $i + 1, $end - $i - 1);
                $i = $end;
            } elseif ($c === '"') {
                for ($i++; ; $i++) {
                    if ($i >= $len) {
                        throw new ProvisioningException('Unclosed double quote');
                    }
                    $d = $line[$i];
                    if ($d === '"') {
                        break;
                    }
                    if ($d === '\\' && $i + 1 < $len && in_array($line[$i + 1], ['"', '\\', '$', '`'], true)) {
                        $d = $line[++$i];
                    } elseif ($d === '`' || ($d === '$' && ($line[$i + 1] ?? '') === '(')) {
                        throw new ProvisioningException('Command substitution is not supported: commands run without a shell');
                    }
                    $cur .= $d;
                }
            } elseif ($c === '\\') {
                if ($i + 1 < $len) {
                    $cur .= $line[++$i];
                }
            } elseif (str_contains(';|&<>`', $c) || ($c === '$' && ($line[$i + 1] ?? '') === '(')) {
                throw new ProvisioningException("'{$c}' is not supported: commands run without a shell, so pipes, redirects and && can't be used. Quote it if it's part of an argument.");
            } else {
                $cur .= $c;
            }
        }
        if ($inWord) {
            $args[] = $cur;
        }
        return $args;
    }

    /**
     * Check a command and turn it into the program to run with the site's PHP.
     * "artisan …" is short for "php artisan …".
     *
     * @return list<string>
     */
    public static function resolve(string $line, string $phpVersion): array
    {
        if (!preg_match('/^\d+\.\d+$/', $phpVersion)) {
            throw new ProvisioningException('Invalid PHP version');
        }
        if (strlen($line) > 4000) {
            throw new ProvisioningException('The command is too long');
        }
        $args = self::parse($line);
        if ($args === []) {
            throw new ProvisioningException('Enter a command');
        }
        foreach ($args as $a) {
            if (str_contains($a, "\0")) {
                throw new ProvisioningException('Invalid character in the command');
            }
        }
        $program = array_shift($args);
        $php = "/usr/bin/php{$phpVersion}";
        return match ($program) {
            'php', 'php' . $phpVersion => [$php, ...$args],
            'composer' => [$php, '/usr/local/bin/composer', ...$args],
            'artisan' => [$php, 'artisan', ...$args],
            default => throw new ProvisioningException("Only php, composer and artisan commands can be run (not '{$program}')"),
        };
    }

    /**
     * The directory a command runs in: the live release for git sites, the
     * public folder otherwise, or a folder under the site's home.
     *
     * @param array<string, mixed> $site
     */
    public static function directory(array $site, string $relative = ''): string
    {
        $home = Paths::siteHome((string) $site['system_user']);
        $relative = trim(str_replace('\\', '/', $relative), '/');
        if ($relative === '') {
            return is_link("{$home}/current") ? "{$home}/current" : "{$home}/public";
        }
        if (!preg_match('#^[\w.@+-]+(/[\w.@+-]+)*$#', $relative) || preg_match('#(^|/)\.\.?(/|$)#', $relative)) {
            throw new ProvisioningException('The folder must be a path inside the site, like current or public/app');
        }
        $path = "{$home}/{$relative}";
        $real = realpath($path);
        $homeReal = realpath($home);
        if ($real === false || !is_dir($real)) {
            throw new ProvisioningException("The folder {$relative} doesn't exist");
        }
        if ($homeReal === false || ($real !== $homeReal && !str_starts_with($real, $homeReal . '/'))) {
            throw new ProvisioningException("The folder {$relative} is outside the site");
        }
        return $path;
    }

    public static function clampTimeout(int $seconds): int
    {
        return $seconds <= 0 ? self::DEFAULT_TIMEOUT : min($seconds, self::MAX_TIMEOUT);
    }

    /**
     * Run it. Returns the exit code (124 when it timed out) and the output.
     *
     * @param array<string, mixed> $site
     * @return array{int, string}
     */
    public function run(array $site, string $line, string $dir = '', int $timeout = 0): array
    {
        $user = (string) $site['system_user'];
        $version = (string) $site['php_version'];
        if (($site['status'] ?? 'active') !== 'active') {
            throw new ProvisioningException("The site is {$site['status']}: commands run only on active sites");
        }
        if (!$this->system->userExists($user)) {
            throw new ProvisioningException("The site user {$user} doesn't exist on this server");
        }
        $argv = self::resolve($line, $version);
        if (!is_executable($argv[0])) {
            throw new ProvisioningException("PHP {$version} isn't installed on this server");
        }
        if (($argv[1] ?? '') === '/usr/local/bin/composer' && !is_file('/usr/local/bin/composer')) {
            throw new ProvisioningException("Composer isn't installed on this server");
        }
        $cwd = self::directory($site, $dir);
        $timeout = $timeout > 0 ? self::clampTimeout($timeout) : self::defaultTimeout();
        $home = Paths::siteHome($user);
        $phpDir = Paths::phpBinDir($version);
        $this->system->ensureDir($phpDir, 0755, 'root', 'root');
        if (!is_link("{$phpDir}/php")) {
            @symlink("/usr/bin/php{$version}", "{$phpDir}/php");
        }
        $this->system->ensureDir("{$home}/tmp/.cache", 0700, $user, $user);

        $command = [
            'timeout', '--kill-after=15', (string) $timeout,
            'runuser', '-u', $user, ...Egress::exemptRunuserArgs($user), '--',  // composer works under an outbound allowlist
            'env', '-i', '-C', $cwd,
            "HOME={$home}/tmp",
            "PATH={$phpDir}:/usr/local/bin:/usr/bin:/bin",
            "COMPOSER_HOME={$home}/tmp/.cache/composer",
            'COMPOSER_NO_INTERACTION=1',
            'LANG=C.UTF-8',
            'TERM=dumb',
            ...array_map(static fn ($k, $v) => "{$k}={$v}", array_keys(AppPresets::phpEnv($site, $home)), AppPresets::phpEnv($site, $home)),
            ...$argv,
        ];
        $header = '$ ' . $line . "\n" . sprintf('# as %s, PHP %s, in %s (time limit %ds)', $user, $version, $cwd, $timeout) . "\n\n";
        $started = microtime(true);
        [$code, $output] = $this->stream($command, $header);
        $took = microtime(true) - $started;
        $footer = "\n" . match (true) {
            $code === 124 || $code === 137 => sprintf('# stopped: it ran longer than the %ds time limit', $timeout),
            default => sprintf('# exit code %d · %.1fs', $code, $took),
        } . "\n";
        $output = $header . self::tail($output) . (str_ends_with($output, "\n") || $output === '' ? '' : "\n") . $footer;
        $this->emit($output);
        return [$code, $output];
    }

    /** @param list<string> $command @return array{int, string} */
    private function stream(array $command, string $header): array
    {
        $process = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
        if (!is_resource($process)) {
            throw new ProvisioningException('Could not start the command');
        }
        stream_set_blocking($pipes[1], false);
        $buffer = '';
        $last = 0.0;
        $dirty = false;
        while (true) {
            $read = [$pipes[1]];
            $w = $e = null;
            $ready = @stream_select($read, $w, $e, 1);
            if ($ready > 0) {
                $chunk = fread($pipes[1], 65536);
                if ($chunk === '' || $chunk === false) {
                    if (feof($pipes[1])) {
                        break;
                    }
                } else {
                    $buffer .= $chunk;
                    if (strlen($buffer) > 2 * self::MAX_OUTPUT) {
                        $buffer = substr($buffer, -self::MAX_OUTPUT);
                    }
                    $dirty = true;
                }
            }
            if ($dirty && microtime(true) - $last >= 1.0) {
                $this->emit($header . self::tail($buffer));
                $last = microtime(true);
                $dirty = false;
            }
        }
        fclose($pipes[1]);
        $code = proc_close($process);
        return [$code, $buffer];
    }

    private static function tail(string $output): string
    {
        $output = str_replace("\r\n", "\n", $output);
        if (strlen($output) <= self::MAX_OUTPUT) {
            return $output;
        }
        $cut = substr($output, -self::MAX_OUTPUT);
        $nl = strpos($cut, "\n");
        return "# … earlier output cut; the last " . (self::MAX_OUTPUT / 1024) . " KB follow\n" . ($nl === false ? $cut : substr($cut, $nl + 1));
    }

    private function emit(string $text): void
    {
        if ($this->onOutput !== null) {
            ($this->onOutput)(mb_scrub($text, 'UTF-8'));
        }
    }

    /** The default time limit, from config. */
    public static function defaultTimeout(): int
    {
        return self::clampTimeout((int) Config::get('console.timeout', self::DEFAULT_TIMEOUT));
    }
}
