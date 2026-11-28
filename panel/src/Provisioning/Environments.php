<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/** Placeholder: implemented in a later phase of this change. */
final class Environments
{
    public function __construct(mixed ...$deps)
    {
    }

    public function __call(string $name, array $args): mixed
    {
        if (in_array($name, ['collect', 'schedule'], true)) {
            return null;
        }
        throw new ProvisioningException("Environments::{$name} is not available yet");
    }
}
