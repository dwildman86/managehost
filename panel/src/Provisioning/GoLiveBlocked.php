<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/**
 * The site can't take over its DNS yet: records ManageHost didn't create are
 * in the way, or the zone's settings need an admin's choice. Provisioning
 * carries on without DNS; the site waits for "Go live".
 */
final class GoLiveBlocked extends ProvisioningException
{
}
