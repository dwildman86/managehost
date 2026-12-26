<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\View;
use ManageHost\Reports\Hud;

/** The heads-up display: the whole platform on one screen (admins). */
final class HudController extends Controller
{
    public function show(Request $request): Response
    {
        return Response::html(View::render('hud', [
            'title' => 'Heads-up display',
            'snapshot' => (new Hud($this->db()))->snapshot(),
        ], 'layouts/hud'));
    }

    public function data(Request $request): Response
    {
        return new Response(
            json_encode((new Hud($this->db()))->snapshot(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            200,
            ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
        );
    }
}
