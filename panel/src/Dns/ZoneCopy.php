<?php
declare(strict_types=1);

namespace ManageHost\Dns;

/** Makes one provider's records match another's. */
final class ZoneCopy
{
    /** The record types copied (NS only below the apex: the apex NS are each provider's own). */
    public const TYPES = KatapultDns::TYPES;

    /**
     * Every record. Proxied records can't be copied to a provider without a
     * proxy: they are returned so the caller can say so.
     * @return array{created: int, deleted: int, updated: int, skipped: list<string>}
     */
    public static function all(DnsProvider $from, DnsProvider $to, string $zone): array
    {
        $sum = ['created' => 0, 'deleted' => 0, 'updated' => 0, 'skipped' => []];
        $source = array_values(array_filter($from->list(), static fn ($r) => self::managed($r, $zone)));
        $keys = [];
        foreach ([...$source, ...array_filter($to->list(), static fn ($r) => self::managed($r, $zone))] as $r) {
            $keys[strtolower((string) $r['name']) . '|' . strtoupper((string) $r['type'])] = true;
        }
        foreach (array_keys($keys) as $key) {
            [$name, $type] = explode('|', $key);
            $r = self::reconcile($from, $to, $name, $type);
            foreach (['created', 'deleted', 'updated'] as $k) {
                $sum[$k] += $r[$k];
            }
            array_push($sum['skipped'], ...$r['skipped']);
        }
        return $sum;
    }

    /** One name and type. @return array{created: int, deleted: int, updated: int, skipped: list<string>} */
    public static function name(DnsProvider $from, DnsProvider $to, string $name, string $type): array
    {
        return self::reconcile($from, $to, strtolower(rtrim($name, '.')), strtoupper($type));
    }

    /** @return array{created: int, deleted: int, updated: int, skipped: list<string>} */
    private static function reconcile(DnsProvider $from, DnsProvider $to, string $name, string $type): array
    {
        $out = ['created' => 0, 'deleted' => 0, 'updated' => 0, 'skipped' => []];
        if (!in_array($type, self::TYPES, true)) {
            return $out;
        }
        $want = [];
        foreach ($from->list(['name' => $name, 'type' => $type]) as $r) {
            if (!empty($r['proxied']) && $to->provider() !== 'cloudflare') {
                $out['skipped'][] = "{$type} {$name} (proxied through Cloudflare)";
                continue;
            }
            $want[self::key($r)] = $r;
        }
        $have = [];
        foreach ($to->list(['name' => $name, 'type' => $type]) as $r) {
            $k = self::key($r);
            if (isset($have[$k]) || !isset($want[$k])) {
                $to->delete((string) $r['id']);
                $out['deleted']++;
                continue;
            }
            $have[$k] = $r;
        }
        foreach ($want as $k => $r) {
            $record = ['type' => $type, 'name' => $name, 'content' => (string) $r['content'], 'ttl' => (int) ($r['ttl'] ?? 1), 'proxied' => (bool) ($r['proxied'] ?? false), 'comment' => (string) ($r['comment'] ?? '')]
                + (isset($r['priority']) && $r['priority'] !== null ? ['priority' => (int) $r['priority']] : []);
            if (!isset($have[$k])) {
                $to->create($record);
                $out['created']++;
            } elseif (self::ttl($have[$k]) !== self::ttl($r) && self::ttl($r) > 1) {
                $to->update((string) $have[$k]['id'], $record);
                $out['updated']++;
            }
        }
        return $out;
    }

    /** @param array<string, mixed> $r */
    private static function managed(array $r, string $zone): bool
    {
        $type = strtoupper((string) $r['type']);
        return in_array($type, self::TYPES, true) && !($type === 'NS' && strtolower(rtrim((string) $r['name'], '.')) === $zone);
    }

    /** @param array<string, mixed> $r */
    private static function key(array $r): string
    {
        $content = strtolower(rtrim(trim((string) $r['content']), '.'));
        if (strtoupper((string) $r['type']) === 'TXT') {
            $content = preg_match('/^"(.*)"$/s', trim((string) $r['content']), $m) ? stripcslashes($m[1]) : trim((string) $r['content']);
        }
        return $content . '|' . (int) ($r['priority'] ?? 0);
    }

    /** @param array<string, mixed> $r */
    private static function ttl(array $r): int
    {
        return (int) ($r['ttl'] ?? 1);
    }
}
