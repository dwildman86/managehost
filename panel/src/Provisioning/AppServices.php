<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;

/** Long-running application services for a site (workers, scheduler, Redis). Filled in below. */
final class AppServices
{
    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    public function sync(int $siteId): void
    {
    }

    /** Gracefully restart the site's queue workers after a release switch. */
    public function restartWorkers(int $siteId): void
    {
    }

    /** @param array<string, mixed> $site */
    public function remove(array $site): void
    {
    }
}
