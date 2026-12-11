<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Security\Canaries;

/**
 * /c/<token>/…: the "storage endpoint" and "admin URL" in the decoy files
 * planted beside each site (Canaries). Nothing legitimate links here, so a
 * request is someone using credentials read from a site's files.
 */
final class CanaryController extends Controller
{
    public function hit(Request $request): Response
    {
        $token = (string) ($request->params['token'] ?? '');
        if (preg_match('/^[a-f0-9]{24}$/', $token)) {
            (new Canaries($this->db()))->trip('http', $token, $request->ip(), mb_substr("{$request->method} {$request->path}", 0, 120));
        }
        // Looks like any other missing page.
        throw new HttpException(404);
    }
}
