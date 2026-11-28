<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\Database;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\View;
use ManageHost\Services\JobQueue;

abstract class Controller
{
    protected function db(): Database
    {
        return Database::connection();
    }

    protected function jobs(): JobQueue
    {
        return new JobQueue($this->db());
    }

    /** @param array<string, mixed> $data */
    protected function view(string $template, array $data = []): Response
    {
        return Response::html(View::render($template, $data));
    }

    protected function redirect(string $to, ?string $message = null, string $type = 'success'): Response
    {
        if ($message !== null) {
            Session::flash($type, $message);
        }
        return Response::redirect($to);
    }

    /** @return array<string, mixed> */
    protected function user(): array
    {
        return Auth::user() ?? [];
    }
}
