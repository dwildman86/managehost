<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\View;
use ManageHost\Core\Auth;
use ManageHost\Reports\Hud;
use ManageHost\Reports\Noc;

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

    /** The NOC screen: incidents to take, the service matrix, the edges, email and a timeline. */
    public function noc(Request $request): Response
    {
        return Response::html(View::render('noc', [
            'title' => 'NOC',
            'hudScripts' => ['noc'],
            'snapshot' => (new Noc($this->db()))->snapshot(),
        ], 'layouts/hud'));
    }

    public function nocData(Request $request): Response
    {
        return new Response(
            json_encode((new Noc($this->db()))->snapshot(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            200,
            ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
        );
    }

    /** Take an open alert: it shows as being handled, and its repeat reminders stop. */
    public function take(Request $request): Response
    {
        $id = (int) $request->param('id');
        $alert = $this->db()->first("SELECT id, subject, acked_by FROM alerts WHERE id = ? AND status = 'open'", [$id]);
        if ($alert === null) {
            return Response::json(['error' => 'That alert is no longer open.'], 404);
        }
        $note = mb_substr(trim((string) ($request->post['note'] ?? '')), 0, 255);
        $this->db()->update('alerts', ['acked_by' => (int) $this->user()['id'], 'acked_at' => gmdate('Y-m-d H:i:s'), 'ack_note' => $note !== '' ? $note : null], 'id = ?', [$id]);
        Auth::audit('alert.take', "alert #{$id}: " . mb_substr((string) $alert['subject'], 0, 200) . ($note !== '' ? " ({$note})" : ''));
        return Response::json(['ok' => true]);
    }

    /** Hand an alert back: reminders start again. */
    public function release(Request $request): Response
    {
        $id = (int) $request->param('id');
        $alert = $this->db()->first("SELECT id, subject FROM alerts WHERE id = ? AND status = 'open'", [$id]);
        if ($alert === null) {
            return Response::json(['error' => 'That alert is no longer open.'], 404);
        }
        $this->db()->update('alerts', ['acked_by' => null, 'acked_at' => null, 'ack_note' => null], 'id = ?', [$id]);
        Auth::audit('alert.release', "alert #{$id}: " . mb_substr((string) $alert['subject'], 0, 200));
        return Response::json(['ok' => true]);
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
