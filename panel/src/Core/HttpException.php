<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class HttpException extends \RuntimeException
{
    public function __construct(public readonly int $status, string $message = '')
    {
        parent::__construct($message !== '' ? $message : match ($status) {
            403 => 'You do not have access to this page.',
            404 => 'Page not found.',
            405 => 'Method not allowed.',
            419 => 'Your session expired. Please go back and try again.',
            429 => 'Too many attempts. Please wait and try again.',
            default => 'Something went wrong.',
        });
    }
}
