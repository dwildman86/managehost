<?php
declare(strict_types=1);

namespace ManageHost\Email;

/** GhostParse refused a request (code: its HTTP status; 4xx messages are written for customers) or didn't answer (0). */
final class GhostParseException extends \RuntimeException
{
    public function status(): int
    {
        return $this->getCode();
    }
}
