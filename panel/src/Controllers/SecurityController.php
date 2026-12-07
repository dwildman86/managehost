<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Security\Checkup;

final class SecurityController extends Controller
{
    public function checkup(Request $request): Response
    {
        return $this->view('security', ['title' => 'Security checkup'] + (new Checkup($this->db()))->run());
    }
}
