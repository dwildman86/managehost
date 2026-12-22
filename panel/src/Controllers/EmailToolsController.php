<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;

/**
 * The rest of a customer's GhostParse account, managed here: Phone (their own SIP trunks and numbers, the monthly
 * call-minute limit, the cap on large meetings, the call log), suppressed addresses, and the receiving webhook's
 * test and signing secret. Same customer context and GhostParse calls as EmailController.
 */
final class EmailToolsController extends EmailController
{
    // ------------------------------------------------------------ phone

    public function phone(Request $request): Response
    {
        $ctx = $this->required($request);
        $phone = $this->guard(fn () => $this->call($ctx, 'GET', 'phone'));
        return $this->view('email/phone', $ctx + ['title' => 'Phone · Email', 'phone' => $phone]);
    }

    public function minutes(Request $request): Response
    {
        $ctx = $this->required($request);
        $raw = trim($request->string('cap'));
        if ($raw !== '' && !ctype_digit($raw)) {
            throw new ValidationException(['cap' => 'A whole number of minutes, or leave it empty for the standard limit.']);
        }
        $cap = $raw === '' ? null : (int) $raw;
        $this->guard(fn () => $this->call($ctx, 'PUT', 'phone/minutes', ['cap' => $cap]), 'cap');
        Auth::audit('email.phone_minutes', ($cap === null ? 'standard' : (string) $cap) . " ({$ctx['label']})");
        return $this->redirect('/email/phone', $cap === null ? 'Back to the standard monthly limit.' : 'Monthly limit set to ' . number_format($cap) . ' minutes.');
    }

    public function meetingCap(Request $request): Response
    {
        $ctx = $this->required($request);
        $raw = trim($request->string('cap_pounds'));
        if ($raw !== '' && (!is_numeric($raw) || (float) $raw < 0 || (float) $raw > 100000)) {
            throw new ValidationException(['cap_pounds' => 'An amount in pounds, like 50, or leave it empty for the standard cap.']);
        }
        $pence = $raw === '' ? null : (int) round((float) $raw * 100);
        $this->guard(fn () => $this->call($ctx, 'PATCH', 'billing/meeting-cap', ['meeting_cap_pence' => $pence]), 'cap_pounds');
        Auth::audit('email.meeting_cap', ($pence === null ? 'standard' : (string) $pence) . " ({$ctx['label']})");
        return $this->redirect('/email/phone', $pence === null ? 'Back to the standard cap on large meetings.' : 'Large meetings capped at £' . number_format($pence / 100, 2) . ' a month.');
    }

    public function addTrunk(Request $request): Response
    {
        $ctx = $this->required($request);
        $made = $this->guard(fn () => $this->call($ctx, 'POST', 'phone/trunks', $this->trunk($request, true)), 'trunk');
        Auth::audit('email.trunk_add', ((string) ($made['trunk']['label'] ?? '')) . " ({$ctx['label']})");
        return $this->redirect('/email/phone', 'Trunk added. It registers with your provider within a minute: check its status below.');
    }

    public function updateTrunk(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $this->guard(fn () => $this->call($ctx, 'PUT', "phone/trunks/{$id}", $this->trunk($request, false)), "trunk_{$id}");
        Auth::audit('email.trunk_update', "{$id} ({$ctx['label']})");
        return $this->redirect('/email/phone', 'Saved.');
    }

    public function trunkEnabled(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $on = $request->bool('enabled');
        $this->guard(fn () => $this->call($ctx, 'POST', "phone/trunks/{$id}/enabled", ['enabled' => $on]), "trunk_{$id}");
        Auth::audit($on ? 'email.trunk_on' : 'email.trunk_off', "{$id} ({$ctx['label']})");
        return $this->redirect('/email/phone', $on ? 'Trunk on.' : 'Trunk off: no calls in or out on it.');
    }

    public function checkTrunk(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $t = $this->guard(fn () => $this->call($ctx, 'POST', "phone/trunks/{$id}/check"), "trunk_{$id}")['trunk'] ?? [];
        $status = (string) ($t['status'] ?? 'pending');
        return $this->redirect('/email/phone', "Checked: {$status}.", $status === 'registered' ? 'success' : 'warning');
    }

    public function outbound(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $body = ['outbound' => $request->bool('outbound'), 'international' => $request->bool('international')];
        if ($request->bool('accept')) {
            $body['accept'] = true;
        }
        $this->guard(fn () => $this->call($ctx, 'POST', "phone/trunks/{$id}/outbound", $body), "trunk_{$id}");
        Auth::audit('email.trunk_outbound', "{$id}: " . ($body['outbound'] ? 'on' : 'off') . " ({$ctx['label']})");
        return $this->redirect('/email/phone', $body['outbound'] ? 'Calls out are on.' : 'Calls out are off. Calls in carry on.');
    }

    public function removeTrunk(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $this->guard(fn () => $this->call($ctx, 'DELETE', "phone/trunks/{$id}"), "trunk_{$id}");
        Auth::audit('email.trunk_remove', "{$id} ({$ctx['label']})");
        return $this->redirect('/email/phone', 'Trunk removed, with its numbers.');
    }

    public function addNumber(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $number = trim($request->string('number'));
        $label = trim($request->string('label'));
        $this->guard(fn () => $this->call($ctx, 'POST', "phone/trunks/{$id}/numbers", ['number' => $number, 'label' => $label === '' ? null : $label]), "trunk_{$id}");
        Auth::audit('email.number_add', "{$id}: {$number} ({$ctx['label']})");
        return $this->redirect('/email/phone', "{$number} added: calls to it ring in Desk.");
    }

    public function removeNumber(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $number = trim($request->string('number'));
        if (!preg_match('/^\+?[0-9 ]{3,30}$/', $number)) {
            throw new ValidationException(["trunk_{$id}" => 'That isn\'t one of its numbers.']);
        }
        $this->guard(fn () => $this->call($ctx, 'DELETE', "phone/trunks/{$id}/numbers/" . rawurlencode($number)), "trunk_{$id}");
        Auth::audit('email.number_remove', "{$id}: {$number} ({$ctx['label']})");
        return $this->redirect('/email/phone', "{$number} removed.");
    }

    /** @return array<string, mixed> a trunk's settings from the form (the password only when given) */
    private function trunk(Request $request, bool $new): array
    {
        $port = trim($request->string('port'));
        $t = [
            'label' => trim($request->string('label')),
            'host' => trim($request->string('host')),
            'transport' => in_array($request->string('transport'), ['udp', 'tcp', 'tls'], true) ? $request->string('transport') : 'udp',
            'proxy' => trim($request->string('proxy')) ?: null,
            'username' => trim($request->string('username')),
            'auth_username' => trim($request->string('auth_username')) ?: null,
            'dial_format' => in_array($request->string('dial_format'), ['plus', 'digits', 'national'], true) ? $request->string('dial_format') : 'plus',
        ];
        if ($port !== '') {
            $t['port'] = (int) $port;
        }
        $password = $request->string('password');
        if ($password !== '') {
            $t['password'] = $password;
        }
        $field = $new ? 'trunk' : 'trunk_' . $this->id($request);
        if ($t['host'] === '' || $t['username'] === '' || ($new && $password === '')) {
            throw new ValidationException([$field => 'Give the provider\'s SIP server, your SIP username' . ($new ? ' and password' : '') . '.']);
        }
        return $t;
    }

    // ------------------------------------------------------------ suppressed addresses

    public function suppressions(Request $request): Response
    {
        $ctx = $this->required($request);
        $list = $this->guard(fn () => $this->call($ctx, 'GET', 'suppressions'))['suppressions'] ?? [];
        return $this->view('email/suppressions', $ctx + ['title' => 'Suppressed · Email', 'suppressions' => $list]);
    }

    public function unsuppress(Request $request): Response
    {
        $ctx = $this->required($request);
        $address = strtolower(trim($request->string('address')));
        if (!preg_match('/^[^@\s]+@[^@\s]+$/', $address) || strlen($address) > 320) {
            throw new ValidationException(['email' => 'That isn\'t an email address.']);
        }
        $this->guard(fn () => $this->call($ctx, 'DELETE', 'suppressions/' . rawurlencode($address)));
        Auth::audit('email.unsuppress', "{$address} ({$ctx['label']})");
        return $this->redirect('/email/suppressions', "{$address} can be sent to again.");
    }

    // ------------------------------------------------------------ the receiving webhook

    public function testWebhook(Request $request): Response
    {
        $ctx = $this->required($request);
        $target = $request->string('target') === 'backup' ? 'backup' : 'main';
        $r = $this->guard(fn () => $this->call($ctx, 'POST', 'settings/webhook-test', ['target' => $target]), 'webhook_url');
        return !empty($r['delivered'])
            ? $this->redirect('/email/receiving', 'Test delivered to the ' . ($target === 'backup' ? 'backup ' : '') . 'webhook.')
            : $this->redirect('/email/receiving', 'The test didn\'t get through: ' . (string) ($r['error'] ?? 'no answer'), 'error');
    }

    public function rotateSecret(Request $request): Response
    {
        $ctx = $this->required($request);
        $r = $this->guard(fn () => $this->call($ctx, 'POST', 'settings/webhook-secret/rotate', ['immediate' => $request->bool('immediate')]), 'webhook_url');
        Auth::audit('email.webhook_secret_rotate', ($request->bool('immediate') ? 'immediate' : 'with overlap') . " ({$ctx['label']})");
        $settings = $this->guard(fn () => $this->call($ctx, 'GET', 'settings'));
        // Shown once, on this page (never kept in the session): the old one carries on working until the time shown.
        return $this->view('email/inbound', $ctx + ['title' => 'Receiving · Email', 'settings' => $settings,
            'newSecret' => (string) ($r['webhook_secret'] ?? ''), 'oldValidUntil' => $r['previous_secret_valid_until'] ?? null]);
    }
}
