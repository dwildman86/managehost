<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Reports\Capacity;

/** How full the servers are getting, and the sites and databases growing fastest (administrators). */
final class CapacityController extends Controller
{
    public function index(Request $request): Response
    {
        $capacity = new Capacity($this->db());
        try {
            $servers = $capacity->servers();
            $growth = $capacity->growth();
        } catch (\PDOException) {
            [$servers, $growth] = [[], ['sites' => [], 'databases' => []]];
        }
        return $this->view('capacity', ['title' => 'Capacity', 'servers' => $servers, 'growth' => $growth, 'warnDays' => (int) config('capacity.warn_days', 30)]);
    }
}
