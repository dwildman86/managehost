<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Reports\AttackStats;

/**
 * /public/attack-stats: attacks stopped platform-wide in the last 7 days, as
 * JSON, for the website's counter. Totals only and rounded (AttackStats), so
 * it's safe outside the panel gate; worked out at most every 10 minutes.
 */
final class PublicStatsController extends Controller
{
    public function attacks(Request $request): Response
    {
        $r = Response::json((new AttackStats($this->db()))->cached());
        return new Response($r->body, 200, $r->headers + [
            'Cache-Control' => 'public, max-age=' . AttackStats::CACHE_SECONDS,
            'Access-Control-Allow-Origin' => '*',
            'X-Robots-Tag' => 'noindex',
        ]);
    }

    /** /public/attack-map: ThreatMap::publicSummary (countries and rounded counts only), worked out at most every 5 minutes. */
    public function map(Request $request): Response
    {
        $r = Response::json((new \ManageHost\Security\ThreatMap($this->db()))->publicCached());
        return new Response($r->body, 200, $r->headers + [
            'Cache-Control' => 'public, max-age=' . \ManageHost\Security\ThreatMap::PUBLIC_CACHE_SECONDS,
            'Access-Control-Allow-Origin' => '*',
            'X-Robots-Tag' => 'noindex',
        ]);
    }
}
