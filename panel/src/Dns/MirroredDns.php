<?php
declare(strict_types=1);

namespace ManageHost\Dns;

/**
 * A zone on its way to another provider: the provider answering now is
 * written as usual, and each name and type changed is then copied to the
 * new one, so whichever the registrar points at has the same records.
 */
final class MirroredDns implements DnsProvider
{
    /** @var \Closure(string): void */
    private \Closure $onError;

    public function __construct(private readonly DnsProvider $source, private readonly DnsProvider $target, ?\Closure $onError = null)
    {
        $this->onError = $onError ?? static function (string $e): void {
        };
    }

    public function provider(): string
    {
        return $this->source->provider();
    }

    public function list(array $filter = []): array
    {
        return $this->source->list($filter);
    }

    public function create(array $record): array
    {
        $made = $this->source->create($record);
        $this->copy((string) $record['name'], (string) $record['type']);
        return $made;
    }

    public function update(string $id, array $record): array
    {
        $before = $this->source->list(['type' => (string) ($record['type'] ?? '')]);
        $old = array_values(array_filter($before, static fn ($r) => (string) $r['id'] === $id))[0] ?? null;
        $made = $this->source->update($id, $record);
        $this->copy((string) ($record['name'] ?? $made['name']), (string) ($record['type'] ?? $made['type']));
        if ($old !== null && $old['name'] !== ($made['name'] ?? $old['name'])) {
            $this->copy((string) $old['name'], (string) $old['type']);
        }
        return $made;
    }

    public function delete(string $id): void
    {
        $old = array_values(array_filter($this->source->list(), static fn ($r) => (string) $r['id'] === $id))[0] ?? null;
        $this->source->delete($id);
        if ($old !== null) {
            $this->copy((string) $old['name'], (string) $old['type']);
        }
    }

    public function upsert(array $record): string
    {
        $id = $this->source->upsert($record);
        $this->copy((string) $record['name'], (string) $record['type']);
        return $id;
    }

    private function copy(string $name, string $type): void
    {
        try {
            ZoneCopy::name($this->source, $this->target, $name, $type);
        } catch (\Throwable $e) {
            // The zone's next check copies everything again; the move can't finish until it succeeds.
            ($this->onError)("copying {$type} {$name}: " . $e->getMessage());
        }
    }
}
