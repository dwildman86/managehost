<?php
declare(strict_types=1);

namespace ManageHost\Dns;

/**
 * One zone's DNS records at whichever provider answers for it. Records use
 * Cloudflare's shape whatever the provider: id, type, name (the full name),
 * content, ttl (1: automatic), proxied, priority, comment.
 */
interface DnsProvider
{
    /** cloudflare or katapult */
    public function provider(): string;

    /**
     * @param array{name?: string, type?: string, content?: string} $filter
     * @return list<array<string, mixed>>
     */
    public function list(array $filter = []): array;

    /** @param array<string, mixed> $record @return array<string, mixed> the record, with its id */
    public function create(array $record): array;

    /** @param array<string, mixed> $record @return array<string, mixed> */
    public function update(string $id, array $record): array;

    public function delete(string $id): void;

    /** Create, or update the first record with the same name and type. @param array<string, mixed> $record */
    public function upsert(array $record): string;
}
