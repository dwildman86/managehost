<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Security\AsnDb;
use ManageHost\Security\GeoIp;
use ManageHost\Security\TorExits;

/**
 * The geo files the edges fetch (/edge/v1/data/{name}): countries, networks
 * and Tor exits. The signed config names each with its SHA-256, so an edge
 * only fetches what changed and only takes what matches. Country and network
 * files go out gzipped; each copy and its checksum are kept until the source
 * changes, so building a config doesn't read the files again.
 */
final class EdgeData
{
    public const NAMES = ['country', 'asn', 'tor'];

    /** @return array<string, string> name → SHA-256, for what this server has */
    public static function sums(): array
    {
        $out = [];
        foreach (self::NAMES as $name) {
            $p = self::payload($name);
            if ($p !== null) {
                $out[$name] = $p[1];
            }
        }
        return $out;
    }

    /** @return array{0: string, 1: string}|null the bytes to send (path) and their SHA-256 */
    public static function payload(string $name): ?array
    {
        $source = match ($name) {
            'country' => GeoIp::file(),
            'asn' => AsnDb::file(),
            'tor' => TorExits::file(),
            default => null,
        };
        if ($source === null || !is_file($source)) {
            return null;
        }
        $dir = GeoIp::dir() . '/edge';
        $out = $dir . '/' . $name . ($name === 'tor' ? '.txt' : '.bin.gz');
        $sumFile = $out . '.sha256';
        $mtime = (int) filemtime($source);
        if (!is_file($out) || (int) filemtime($out) !== $mtime || !is_file($sumFile)) {
            if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
                return null;
            }
            $raw = (string) file_get_contents($source);
            $bytes = $name === 'tor' ? $raw : (string) gzencode($raw, 6);
            $tmp = $out . '.' . getmypid();
            if (@file_put_contents($tmp, $bytes) === false || !@rename($tmp, $out)) {
                @unlink($tmp);
                return null;
            }
            @chmod($out, 0644);
            touch($out, $mtime);
            file_put_contents($sumFile, hash('sha256', $bytes));
            @chmod($sumFile, 0644);
        }
        return [$out, trim((string) file_get_contents($sumFile))];
    }
}
