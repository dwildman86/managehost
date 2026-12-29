<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class Config
{
    /** @var array<string, mixed> */
    private static array $items = [];

    private static ?string $path = null;

    private static string $stamp = '';

    /** Whether this process read secrets.php (the panel's PHP-FPM pool can't). */
    private static bool $secretsRead = false;

    /** Tests: pretend to be the web process, which can't read secrets.php. */
    public static ?bool $secretsHiddenForTest = null;

    /**
     * The panel's web process (PHP-FPM) never reads secrets.php: keys kept
     * there (GhostParse's, for one) are only for the root worker and CLI.
     */
    public static function secretsHidden(): bool
    {
        return self::$secretsHiddenForTest ?? (PHP_SAPI !== 'cli' && self::$path !== null && !self::$secretsRead);
    }

    public static function load(string $path): void
    {
        self::$path = $path;
        self::$stamp = self::stamp($path);
        self::$secretsRead = false;
        if (!is_file($path)) {
            // Allow the CLI "setup" commands and tests to run before a config exists.
            self::$items = [];
            return;
        }
        $items = require $path;
        // Shipped defaults sit underneath the server's config, so settings added
        // by an update work without editing /etc/managehost/config.php.
        $defaults = defined('MH_ROOT') && is_file(MH_ROOT . '/config/defaults.php') ? require MH_ROOT . '/config/defaults.php' : [];
        self::$items = self::merge(is_array($defaults) ? $defaults : [], is_array($items) ? $items : []);

        // Root-only secrets (S3 credentials, backup encryption key) live in a
        // separate file the panel's PHP-FPM pool cannot read.
        $secrets = dirname($path) . '/secrets.php';
        if (@is_file($secrets) && @is_readable($secrets)) {
            $extra = require $secrets;
            if (is_array($extra)) {
                self::$items = self::merge(self::$items, $extra);
            }
            self::$secretsRead = true;
        }
    }

    /**
     * Load the configuration again if config.php or secrets.php changed since
     * it was loaded. Long-running processes (the worker) call this, so an
     * edited setting applies without restarting them. A file that fails to
     * load (e.g. half-saved) keeps the settings already in memory.
     */
    public static function reloadIfChanged(): bool
    {
        if (self::$path === null || self::stamp(self::$path) === self::$stamp) {
            return false;
        }
        $before = self::$items;
        try {
            self::load(self::$path);
        } catch (\Throwable) {
            self::$items = $before;
            return false;
        }
        if (self::$items === [] && $before !== []) {
            self::$items = $before;
            return false;
        }
        return true;
    }

    private static function stamp(string $path): string
    {
        clearstatcache();
        $parts = [];
        foreach ([$path, dirname($path) . '/secrets.php'] as $file) {
            $parts[] = @is_file($file) ? (@filemtime($file) . ':' . @filesize($file)) : '-';
        }
        return implode('|', $parts);
    }

    /**
     * Deep-merge settings: nested maps merge key by key, while lists
     * (php.versions, firewall.allowlist) are replaced as a whole.
     * @param array<mixed> $base
     * @param array<mixed> $over
     * @return array<mixed>
     */
    public static function merge(array $base, array $over): array
    {
        foreach ($over as $key => $value) {
            if (is_array($value) && !array_is_list($value) && isset($base[$key]) && is_array($base[$key]) && !array_is_list($base[$key])) {
                $base[$key] = self::merge($base[$key], $value);
            } else {
                $base[$key] = $value;
            }
        }
        return $base;
    }

    /** @param array<string, mixed> $items */
    public static function set(array $items): void
    {
        self::$items = $items;
        self::$path = null;
    }

    /** @return array<string, mixed> */
    public static function all(): array
    {
        return self::$items;
    }

    /** The config.php this process loaded (secrets.php sits beside it). */
    public static function path(): ?string
    {
        return self::$path;
    }

    /**
     * Whether a secret (from secrets.php) can be checked by this process. The
     * panel's PHP-FPM pool can't read secrets.php, so a page can't tell if
     * katapult.api_token is set; only the worker (root) can.
     */
    public static function secretKnown(string $key): bool
    {
        if ((string) self::get($key, '') !== '' || self::$secretsRead || self::$path === null) {
            return true;
        }
        // Not read: known to be unset only if this process may look and the file isn't there.
        // The panel's pool has open_basedir without secrets.php, so it can't even look.
        $secrets = dirname(self::$path) . '/secrets.php';
        $basedir = (string) ini_get('open_basedir');
        if ($basedir !== '' && !in_array($secrets, explode(PATH_SEPARATOR, $basedir), true)) {
            return false;
        }
        return !@file_exists($secrets);
    }

    /** True if the secret is set, or this process can't read secrets.php to tell. */
    public static function secretSetOrHidden(string $key): bool
    {
        return (string) self::get($key, '') !== '' || !self::secretKnown($key);
    }

    public static function loaded(): bool
    {
        return self::$items !== [];
    }

    /** Dot-notation lookup: Config::get('cloudflare.api_token'). */
    public static function get(string $key, mixed $default = null): mixed
    {
        $value = self::$items;
        foreach (explode('.', $key) as $segment) {
            if (!is_array($value) || !array_key_exists($segment, $value)) {
                return $default;
            }
            $value = $value[$segment];
        }
        return $value;
    }
}
