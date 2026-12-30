<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Reports\Usage;

/** Each site's disk, databases and traffic against its share. Customers see their own; admins see every site. */
final class UsageController extends Controller
{
    public function index(Request $request): Response
    {
        $admin = Auth::isAdmin();
        return $this->view('usage/index', [
            'title' => 'Usage',
            'admin' => $admin,
            'sites' => (new Usage($this->db()))->sites($admin ? null : Auth::accountId()),
            'mailPerHour' => (int) config('hosting.mail_per_hour', 200),
        ]);
    }
}
