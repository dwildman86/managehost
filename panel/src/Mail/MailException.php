<?php
declare(strict_types=1);

namespace ManageHost\Mail;

final class MailException extends \RuntimeException
{
    public function __construct(string $message, public readonly int $status = 0, public readonly string $errorCode = '')
    {
        parent::__construct($message);
    }
}
