<?php
declare(strict_types=1);

namespace ManageHost\Core;

/**
 * Ownership checks: customers only ever see their own resources. Missing and
 * forbidden rows both return 404 so IDs cannot be probed.
 */
final class Access
{
    /** @return array<string, mixed> */
    public static function site(int $id): array
    {
        return self::owned('SELECT s.*, u.email AS owner_email FROM sites s JOIN users u ON u.id = s.user_id WHERE s.id = ?', $id, 's.user_id');
    }

    /** @return array<string, mixed> */
    public static function database(int $id): array
    {
        return self::owned('SELECT d.* FROM `databases` d WHERE d.id = ?', $id, 'd.user_id');
    }

    /** @return array<string, mixed> */
    public static function zone(int $id): array
    {
        return self::owned('SELECT z.* FROM zones z WHERE z.id = ?', $id, 'z.user_id');
    }

    /** @return array<string, mixed> */
    private static function owned(string $sql, int $id, string $ownerColumn): array
    {
        $params = [$id];
        if (!Auth::isAdmin()) {
            $sql .= " AND {$ownerColumn} = ?";
            $params[] = Auth::accountId();
        }
        $row = Database::connection()->first($sql, $params);
        if ($row === null) {
            throw new HttpException(404);
        }
        return $row;
    }

    /** SQL fragment + params restricting a query to the current user's rows. @return array{string, list<int>} */
    public static function scope(string $column): array
    {
        return Auth::isAdmin() ? ['1 = 1', []] : ["{$column} = ?", [Auth::accountId()]];
    }
}
