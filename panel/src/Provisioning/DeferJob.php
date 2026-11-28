<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/** Thrown by a job handler to run the same job again after a delay (not a failure). */
final class DeferJob extends \RuntimeException
{
    public function __construct(public readonly int $seconds, string $reason)
    {
        parent::__construct($reason);
    }
}
