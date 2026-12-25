<?php
declare(strict_types=1);

namespace ManageHost\Edge;

/**
 * The signatures on requests between ManageHost and the WILDYE edge, the same
 * as wildye-firewall's internal/control: HMAC-SHA256 with the edge server's
 * key over "METHOD\nPATH\nUNIX TIME\nhex(SHA256(body))". ManageHost's answer
 * to /config is signed with method "200" and path "/config".
 */
final class Signature
{
    public const MAX_SKEW = 300;

    public static function sign(string $key, string $method, string $path, int $time, string $body): string
    {
        return hash_hmac('sha256', "{$method}\n{$path}\n{$time}\n" . hash('sha256', $body), $key);
    }

    public static function verify(string $key, string $method, string $path, int $time, string $body, string $signature, ?int $now = null): bool
    {
        $now ??= time();
        if (abs($now - $time) > self::MAX_SKEW || !preg_match('/^[0-9a-f]{64}$/', $signature)) {
            return false;
        }
        return hash_equals(self::sign($key, $method, $path, $time, $body), $signature);
    }
}
