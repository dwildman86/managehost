<?php
declare(strict_types=1);

namespace ManageHost\Alerts;

use ManageHost\Core\Database;

/** Small pieces of state the control server keeps between runs (platform_watch). */
final class WatchState
{
    /** @return array<string, mixed>|null */
    public static function get(Database $db, string $name): ?array
    {
        try {
            $row = $db->scalar('SELECT value FROM platform_watch WHERE name = ?', [$name]);
        } catch (\PDOException) {
            return null; // before the migration
        }
        $v = $row !== null ? json_decode((string) $row, true) : null;
        return is_array($v) ? $v : null;
    }

    /** @param array<string, mixed> $value */
    public static function set(Database $db, string $name, array $value, ?int $now = null): void
    {
        $db->query(
            'INSERT INTO platform_watch (name, value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at)',
            [$name, json_encode($value, JSON_UNESCAPED_SLASHES), gmdate('Y-m-d H:i:s', $now ?? time())],
        );
    }
}
