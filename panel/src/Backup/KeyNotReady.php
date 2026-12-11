<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Provisioning\ProvisioningException;

/** A server is waiting for the control worker to send it an account's backup key. */
final class KeyNotReady extends ProvisioningException
{
}
