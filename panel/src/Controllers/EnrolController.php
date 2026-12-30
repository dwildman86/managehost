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

    public function agentScript(Request $request): Response
    {
        $body = $this->enrolment()->agentScript((int) $request->param('server'), (string) $request->param('token'), $request->ip());
        return new Response($body, 200, ['Content-Type' => 'text/plain', 'Cache-Control' => 'no-store']);
    }

    public function bundle(Request $request): Response
    {
        $body = $this->enrolment()->bundle((int) $request->param('server'), (string) $request->param('token'), $request->ip());
        return new Response($body, 200, ['Content-Type' => 'text/plain', 'Cache-Control' => 'no-store']);
    }

    public function refreshed(Request $request): Response
    {
        $id = (int) $request->param('server');
        $this->enrolment()->refreshed($id, (string) $request->param('token'), $request->ip(), ($request->post['reboot'] ?? '0') === '1');
        Auth::audit('server.refreshed', "server #{$id}", $request->ip());
        return new Response("ok\n", 200, ['Content-Type' => 'text/plain']);
    }

    public function updated(Request $request): Response
    {
        $id = (int) $request->param('server');
        $this->enrolment()->updated($id, (string) $request->param('token'), $request->ip());
        Auth::audit('server.agent_updated', "server #{$id}", $request->ip());
        return new Response("ok\n", 200, ['Content-Type' => 'text/plain']);
    }

    public function key(Request $request): Response
    {
        $id = (int) $request->param('server');
        $this->enrolment()->register($id, (string) $request->param('token'), $request->ip(), (string) ($request->post['key'] ?? ''));
        Auth::audit('server.enrolled', "server #{$id}", $request->ip());
        return new Response("approved\n", 200, ['Content-Type' => 'text/plain']);
    }
}
