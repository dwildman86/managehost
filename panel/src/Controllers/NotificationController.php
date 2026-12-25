<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Alerts\WebPush;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;

/**
 * Administrators turn alert notifications on for each of their devices (the
 * installed app on a phone, or a browser) and choose how much each gets.
 */
final class NotificationController extends Controller
{
    private const LEVELS = ['critical', 'warning', 'info'];

    private function admin(): array
    {
        $user = $this->user();
        if (($user['role'] ?? '') !== 'admin') {
            throw new HttpException(403);
        }
        return $user;
    }

    /** @return array<string, mixed> */
    private function body(Request $request): array
    {
        $data = json_decode((string) ($request->server['MH_RAW_BODY'] ?? file_get_contents('php://input')), true);
        return is_array($data) ? $data : [];
    }

    /** The browser has a subscription: keep it for this administrator. */
    public function subscribe(Request $request): Response
    {
        $user = $this->admin();
        $data = $this->body($request);
        $endpoint = (string) ($data['endpoint'] ?? '');
        $known = $this->db()->first('SELECT user_id, min_severity FROM push_subscriptions WHERE endpoint_hash = ?', [hash('sha256', $endpoint)]);
        // A quiet re-sync (the browser renewed its subscription) keeps the level chosen before.
        $level = in_array($data['level'] ?? '', self::LEVELS, true) ? (string) $data['level'] : (string) ($known['min_severity'] ?? 'warning');
        $sync = !empty($data['sync']);
        if ($sync && $known !== null && (int) $known['user_id'] !== (int) $user['id']) {
            return Response::json(['ok' => true, 'skipped' => true]); // another administrator's device: only an explicit "turn on" moves it
        }
        try {
            $id = (new WebPush($this->db()))->subscribe(
                (int) $user['id'],
                $endpoint,
                (string) ($data['keys']['p256dh'] ?? ''),
                (string) ($data['keys']['auth'] ?? ''),
                WebPush::label((string) ($request->server['HTTP_USER_AGENT'] ?? '')),
                $level,
            );
        } catch (\InvalidArgumentException $e) {
            return Response::json(['error' => $e->getMessage()], 422);
        }
        if (!$sync || $known === null) {
            Auth::audit('account.notifications_on', WebPush::label((string) ($request->server['HTTP_USER_AGENT'] ?? '')));
        }
        if (!$sync) {
            $this->jobs()->dispatch('alerts.webpush_test', ['subscription_id' => $id], Auth::id());
        }
        return Response::json(['ok' => true, 'id' => $id]);
    }

    /** The browser turned them off (or the person did, on this device). */
    public function unsubscribe(Request $request): Response
    {
        $user = $this->admin();
        $endpoint = (string) ($this->body($request)['endpoint'] ?? '');
        $this->db()->query('DELETE FROM push_subscriptions WHERE endpoint_hash = ? AND user_id = ?', [hash('sha256', $endpoint), $user['id']]);
        Auth::audit('account.notifications_off');
        return Response::json(['ok' => true]);
    }

    public function level(Request $request): Response
    {
        $user = $this->admin();
        $level = $request->string('level');
        if (!in_array($level, self::LEVELS, true)) {
            throw new ValidationException(['level' => 'Choose critical, warnings or everything.']);
        }
        $this->db()->update('push_subscriptions', ['min_severity' => $level], 'id = ? AND user_id = ?', [(int) $request->param('id'), $user['id']]);
        return $this->redirect('/account#notifications', 'Saved. That device gets ' . ['critical' => 'critical alerts only', 'warning' => 'critical alerts and warnings', 'info' => 'every alert'][$level] . '.');
    }

    public function test(Request $request): Response
    {
        $user = $this->admin();
        $id = (int) $request->param('id');
        if (!$this->db()->scalar('SELECT 1 FROM push_subscriptions WHERE id = ? AND user_id = ?', [$id, $user['id']])) {
            throw new HttpException(404);
        }
        $this->jobs()->dispatch('alerts.webpush_test', ['subscription_id' => $id], Auth::id());
        return $this->redirect('/account#notifications', 'Sending a test notification. It should arrive within a few seconds.');
    }

    public function delete(Request $request): Response
    {
        $user = $this->admin();
        $this->db()->query('DELETE FROM push_subscriptions WHERE id = ? AND user_id = ?', [(int) $request->param('id'), $user['id']]);
        Auth::audit('account.notifications_removed');
        return $this->redirect('/account#notifications', 'That device will no longer get notifications.');
    }
}
