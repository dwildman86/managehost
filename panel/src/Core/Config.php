<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class Config
{
    /** @var array<string, mixed> */
    private static array $items = [];

    public static function load(string $path): void
    {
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
        }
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
    }

    /** @return array<string, mixed> */
    public static function all(): array
    {
        return self::$items;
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
