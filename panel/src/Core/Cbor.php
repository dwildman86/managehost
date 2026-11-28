<?php
declare(strict_types=1);

namespace ManageHost\Core;

/**
 * Minimal CBOR (RFC 8949) decoder for WebAuthn: attestation objects and COSE
 * keys. Supports integers, byte/text strings, arrays, maps and simple values.
 */
final class Cbor
{
    /** Decode one item; returns [value, bytesConsumed]. @return array{mixed, int} */
    public static function decode(string $data, int $offset = 0): array
    {
        $start = $offset;
        $value = self::item($data, $offset, 0);
        return [$value, $offset - $start];
    }

    private static function item(string $data, int &$offset, int $depth): mixed
    {
        if ($depth > 16) {
            throw new \InvalidArgumentException('CBOR nesting too deep');
        }
        $initial = self::byte($data, $offset);
        $major = $initial >> 5;
        $info = $initial & 0x1f;

        if ($major === 7) {
            return match ($info) {
                20 => false,
                21 => true,
                22, 23 => null,
                25 => self::half(self::take($data, $offset, 2)),
                26 => unpack('G', self::take($data, $offset, 4))[1],
                27 => unpack('E', self::take($data, $offset, 8))[1],
                default => throw new \InvalidArgumentException("Unsupported CBOR simple value {$info}"),
            };
        }
        $length = self::argument($data, $offset, $info);

        return match ($major) {
            0 => $length,
            1 => -1 - $length,
            2, 3 => self::take($data, $offset, $length),
            4 => (function () use ($data, &$offset, $length, $depth): array {
                $out = [];
                for ($i = 0; $i < $length; $i++) {
                    $out[] = self::item($data, $offset, $depth + 1);
                }
                return $out;
            })(),
            5 => (function () use ($data, &$offset, $length, $depth): array {
                $out = [];
                for ($i = 0; $i < $length; $i++) {
                    $key = self::item($data, $offset, $depth + 1);
                    if (!is_int($key) && !is_string($key)) {
                        throw new \InvalidArgumentException('Unsupported CBOR map key');
                    }
                    $out[$key] = self::item($data, $offset, $depth + 1);
                }
                return $out;
            })(),
            default => throw new \InvalidArgumentException("Unsupported CBOR major type {$major}"),
        };
    }

    private static function argument(string $data, int &$offset, int $info): int
    {
        if ($info < 24) {
            return $info;
        }
        $value = match ($info) {
            24 => ord(self::take($data, $offset, 1)),
            25 => unpack('n', self::take($data, $offset, 2))[1],
            26 => unpack('N', self::take($data, $offset, 4))[1],
            27 => unpack('J', self::take($data, $offset, 8))[1],
            default => throw new \InvalidArgumentException('Indefinite-length CBOR is not supported'),
        };
        if ($value < 0 || $value > 1 << 24) {
            throw new \InvalidArgumentException('CBOR length out of range');
        }
        return $value;
    }

    private static function byte(string $data, int &$offset): int
    {
        return ord(self::take($data, $offset, 1));
    }

    private static function take(string $data, int &$offset, int $length): string
    {
        if ($length < 0 || $offset + $length > strlen($data)) {
            throw new \InvalidArgumentException('CBOR data is truncated');
        }
        $chunk = substr($data, $offset, $length);
        $offset += $length;
        return $chunk;
    }

    private static function half(string $bytes): float
    {
        $h = unpack('n', $bytes)[1];
        $exp = ($h >> 10) & 0x1f;
        $mant = $h & 0x3ff;
        $val = $exp === 0 ? $mant * 2 ** -24 : ($exp !== 31 ? ($mant + 1024) * 2 ** ($exp - 25) : ($mant === 0 ? INF : NAN));
        return ($h & 0x8000) ? -$val : $val;
    }
}
