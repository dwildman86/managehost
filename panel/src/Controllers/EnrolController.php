<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Cloud\Enrolment;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;

/** Endpoints a new cloud server calls to set itself up (authenticated by its single-use token). */
final class EnrolController extends Controller
{
    private function enrolment(): Enrolment
    {
        return new Enrolment($this->db());
    }

    public function package(Request $request): Response
    {
        $body = $this->enrolment()->package((int) $request->param('server'), (string) $request->param('token'), $request->ip());
        return new Response($body, 200, ['Content-Type' => 'application/gzip', 'Cache-Control' => 'no-store']);
    }

    public function bundle(Request $request): Response
    {
        $body = $this->enrolment()->bundle((int) $request->param('server'), (string) $request->param('token'), $request->ip());
        return new Response($body, 200, ['Content-Type' => 'text/plain', 'Cache-Control' => 'no-store']);
    }

    public function key(Request $request): Response
    {
        $id = (int) $request->param('server');
        $this->enrolment()->register($id, (string) $request->param('token'), $request->ip(), (string) ($request->post['key'] ?? ''));
        Auth::audit('server.enrolled', "server #{$id}", $request->ip());
        return new Response("approved\n", 200, ['Content-Type' => 'text/plain']);
    }
}
