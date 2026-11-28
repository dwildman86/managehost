<?php
declare(strict_types=1);

namespace ManageHost\Cloudflare;

final class CloudflareException extends \RuntimeException
{
    /** @param list<array{code?: int, message?: string}> $errors */
    public function __construct(string $message, public readonly int $httpStatus = 0, public readonly array $errors = [])
    {
        parent::__construct($message);
    }

    public function hasCode(int $code): bool
    {
        foreach ($this->errors as $error) {
            if ((int) ($error['code'] ?? 0) === $code) {
                return true;
            }
        }
        return false;
    }
}
