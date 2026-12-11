<?php
declare(strict_types=1);

namespace ManageHost\Backup;

/** A server asked the backup broker for something it may not have. */
final class Refused extends \RuntimeException
{
}
