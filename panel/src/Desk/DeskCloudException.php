<?php
declare(strict_types=1);

namespace ManageHost\Desk;

/** desk-cloud refused a request (code: its HTTP status; 422 is a reason to show the customer) or didn't answer (0). */
final class DeskCloudException extends \RuntimeException
{
    public function status(): int
    {
        return $this->getCode();
    }
}
