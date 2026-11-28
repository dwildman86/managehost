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
        self::$items = is_array($items) ? $items : [];
    }

    /** @param array<string, mixed> $items */
    public static function set(array $items): void
    {
        self::$items = $items;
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
