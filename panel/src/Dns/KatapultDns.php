<?php
declare(strict_types=1);

namespace ManageHost\Dns;

use ManageHost\Cloud\KatapultClient;
use ManageHost\Cloud\KatapultException;

/**
 * A zone at Katapult DNS, in Cloudflare's record shape. Katapult has no proxy:
 * a proxied record can't be written here (sites in such a zone are on the
 * WILDYE firewall or direct).
 */
final class KatapultDns implements DnsProvider
{
    public const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'CAA', 'SRV', 'NS'];

    /** How Katapult names the zone apex and nests content, learned on first write. */
    private static ?string $apex = null;
    private static ?bool $nested = null;

    /** @var list<array<string, mixed>>|null the zone's records, read once for a run of lookups */
    private ?array $cache = null;
    private float $cachedAt = 0.0;

    public function __construct(private readonly KatapultClient $api, private readonly string $zone, private readonly int $defaultTtl = 300)
    {
    }

    public function provider(): string
    {
        return 'katapult';
    }

    public function list(array $filter = []): array
    {
        if ($this->cache !== null && microtime(true) - $this->cachedAt > 10) {
            $this->cache = null;
        }
        $this->cachedAt = $this->cache === null ? microtime(true) : $this->cachedAt;
        $this->cache ??= array_values(array_filter(array_map(fn ($r) => $this->fromKatapult($r), $this->api->dnsRecords($this->zone))));
        return array_values(array_filter($this->cache, static fn ($r) => (!isset($filter['name']) || $r['name'] === strtolower(rtrim($filter['name'], '.')))
            && (!isset($filter['type']) || $r['type'] === strtoupper($filter['type']))
            && (!isset($filter['content']) || $r['content'] === $filter['content'])));
    }

    public function create(array $record): array
    {
        $this->cache = null;
        $want = strtolower(rtrim((string) $record['name'], '.'));
        $apex = $want === $this->zone;
        foreach ($apex && self::$apex === null ? ['@', ''] : [null] as $form) {
            $made = $this->write(null, $record, $form);
            if (!$apex || $made['name'] === $want) {
                if ($apex) {
                    self::$apex ??= $form;
                }
                return $made;
            }
            $this->api->deleteDnsRecord((string) $made['id']);
        }
        throw new KatapultException("Katapult didn't create {$record['type']} {$want}: the zone apex couldn't be named");
    }

    public function update(string $id, array $record): array
    {
        if (!isset($record['name'], $record['type'], $record['content'])) {
            // A partial change (just the content, say): the rest stays as it is.
            $old = array_values(array_filter($this->list(), static fn ($r) => (string) $r['id'] === $id))[0]
                ?? throw new KatapultException("DNS record {$id} isn't in the zone {$this->zone}", 404);
            $record += $old;
        }
        $this->cache = null;
        return $this->write($id, $record, null);
    }

    public function delete(string $id): void
    {
        $this->cache = null;
        $this->api->deleteDnsRecord($id);
    }

    public function upsert(array $record): string
    {
        $existing = $this->list(['name' => (string) $record['name'], 'type' => (string) $record['type']]);
        return (string) ($existing !== [] ? $this->update((string) $existing[0]['id'], $record) : $this->create($record))['id'];
    }

    /** @param array<string, mixed> $record @return array<string, mixed> */
    private function write(?string $id, array $record, ?string $apexForm): array
    {
        if (!empty($record['proxied'])) {
            throw new KatapultException("{$record['type']} {$record['name']} can't be proxied: Katapult answers this zone's DNS, and only Cloudflare's own DNS can proxy. Move the zone's DNS back to Cloudflare first.");
        }
        $type = strtoupper((string) $record['type']);
        if (!in_array($type, self::TYPES, true)) {
            throw new KatapultException("{$type} records aren't supported at Katapult DNS by ManageHost");
        }
        $props = [
            'name' => $this->relative((string) $record['name'], $apexForm),
            'type' => $type,
            'ttl' => (int) ($record['ttl'] ?? 1) > 1 ? (int) $record['ttl'] : $this->defaultTtl,
        ];
        if (isset($record['priority']) && $record['priority'] !== null && $record['priority'] !== '') {
            $props['priority'] = (int) $record['priority'];
        }
        if (isset($record['data']) && is_array($record['data'])) {
            // Cloudflare's SRV/CAA fields, from the DNS page.
            $d = $record['data'];
            $record['content'] = $type === 'SRV' ? "{$d['weight']} {$d['port']} {$d['target']}" : "{$d['flags']} {$d['tag']} \"{$d['value']}\"";
            if ($type === 'SRV') {
                $props['priority'] = (int) $d['priority'];
            }
        }
        $content = self::content($type, (string) $record['content']);
        foreach (self::$nested === null ? [true, false] : [self::$nested] as $nested) {
            try {
                $res = $this->send($id, $props + ['content' => $nested ? [$type => $content] : $content]);
                self::$nested ??= $nested;
                return $this->fromKatapult($res) ?? throw new KatapultException("Katapult returned an unreadable {$type} record");
            } catch (KatapultException $e) {
                if (self::$nested !== null || !in_array($e->status, [400, 422], true) || !$nested) {
                    throw $e;
                }
            }
        }
        throw new KatapultException('unreachable');
    }

    /** @param array<string, mixed> $props @return array<string, mixed> */
    private function send(?string $id, array $props): array
    {
        return $id === null ? $this->api->createDnsRecord($this->zone, $props) : $this->api->updateDnsRecord($id, $props);
    }

    private function relative(string $name, ?string $apexForm): string
    {
        $name = strtolower(rtrim($name, '.'));
        if ($name === $this->zone) {
            return $apexForm ?? self::$apex ?? '@';
        }
        if (!str_ends_with($name, '.' . $this->zone)) {
            throw new KatapultException("{$name} isn't in the zone {$this->zone}");
        }
        return substr($name, 0, -strlen($this->zone) - 1);
    }

    /** Cloudflare's content string as Katapult's fields. @return array<string, mixed> */
    public static function content(string $type, string $content): array
    {
        $content = trim($content);
        switch ($type) {
            case 'A':
            case 'AAAA':
                return ['ip_address' => $content];
            case 'CNAME':
            case 'MX':
            case 'NS':
                return ['hostname' => rtrim($content, '.')];
            case 'TXT':
                // Cloudflare may hand TXT content back quoted.
                return ['content' => preg_match('/^"(.*)"$/s', $content, $m) ? stripcslashes($m[1]) : $content];
            case 'CAA':
                [$flag, $tag, $value] = array_pad(preg_split('/\s+/', $content, 3) ?: [], 3, '');
                return ['flag' => (int) $flag, 'tag' => $tag, 'value' => trim($value, '"')];
            case 'SRV':
                [$weight, $port, $target] = array_pad(preg_split('/\s+/', $content, 3) ?: [], 3, '');
                return ['weight' => (int) $weight, 'port' => (int) $port, 'target' => rtrim($target, '.')];
        }
        return ['content' => $content];
    }

    /** A Katapult record in Cloudflare's shape, or null for types ManageHost doesn't manage (SOA, apex NS…). @param array<string, mixed> $r @return array<string, mixed>|null */
    public function fromKatapult(array $r): ?array
    {
        $type = strtoupper((string) ($r['type'] ?? ''));
        $full = strtolower(rtrim((string) ($r['full_name'] ?? ''), '.'));
        if ($full === '' || $full === '@') {
            $n = (string) ($r['name'] ?? '');
            $full = $n === '' || $n === '@' ? $this->zone : strtolower($n) . '.' . $this->zone;
        }
        if (!in_array($type, self::TYPES, true) || ($type === 'NS' && $full === $this->zone)) {
            return null;
        }
        $a = (array) ($r['content_attributes'][$type] ?? $r['content_attributes'] ?? []);
        $content = match ($type) {
            'A', 'AAAA' => (string) ($a['ip_address'] ?? $r['content'] ?? ''),
            'CNAME', 'MX', 'NS' => rtrim((string) ($a['hostname'] ?? $r['content'] ?? ''), '.'),
            'TXT' => (string) ($a['content'] ?? $r['content'] ?? ''),
            'CAA' => isset($a['tag']) ? "{$a['flag']} {$a['tag']} \"{$a['value']}\"" : (string) ($r['content'] ?? ''),
            'SRV' => isset($a['target']) ? "{$a['weight']} {$a['port']} " . rtrim((string) $a['target'], '.') : (string) ($r['content'] ?? ''),
            default => (string) ($r['content'] ?? ''),
        };
        return [
            'id' => (string) ($r['id'] ?? ''), 'type' => $type, 'name' => $full, 'content' => $content,
            'ttl' => (int) ($r['ttl'] ?? 0) ?: $this->defaultTtl, 'proxied' => false,
            'priority' => isset($r['priority']) ? (int) $r['priority'] : null, 'comment' => '',
        ];
    }

    /** For tests: forget what was learned about the API. */
    public static function reset(): void
    {
        self::$apex = null;
        self::$nested = null;
    }
}
