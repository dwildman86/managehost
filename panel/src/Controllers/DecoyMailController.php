<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Config;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Security\Decoys;

/**
 * POST /hooks/decoy-mail/<secret>: the inbound mail service for data_watch.decoy_domain forwards each message
 * here (JSON or form fields, as Mailgun, SendGrid, Postmark, GhostParse or a Cloudflare Email Worker send
 * them). Only the recipients, sender and subject are used; nothing is stored beyond them.
 */
final class DecoyMailController extends Controller
{
    private const MAX_BYTES = 2 * 1048576;

    public function receive(Request $request): Response
    {
        $secret = (string) Config::get('data_watch.decoy_webhook_secret', '');
        if (strlen($secret) < 24 || !hash_equals($secret, (string) $request->param('secret'))) {
            return Response::json(['error' => 'not found'], 404);
        }
        $input = (string) file_get_contents('php://input', false, null, 0, self::MAX_BYTES);
        $fields = $_POST;
        $json = json_decode($input, true);
        if (is_array($json)) {
            $fields += $json;
        }
        $pick = static function (array $f, array $names): string {
            foreach ($names as $n) {
                $v = $f[$n] ?? null;
                if (is_array($v)) {
                    $v = $v['email'] ?? $v['address'] ?? $v[0] ?? null;
                    $v = is_array($v) ? ($v['email'] ?? $v['address'] ?? null) : $v;
                }
                if (is_scalar($v) && trim((string) $v) !== '') {
                    return trim((string) $v);
                }
            }
            return '';
        };
        $from = $pick($fields, ['from', 'From', 'sender', 'Sender', 'mail_from', 'envelope_from']);
        $subject = $pick($fields, ['subject', 'Subject']);
        $haystack = $input . "\n" . json_encode($_POST, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $hits = (new Decoys($this->db()))->mail($haystack, $from, $subject);
        return Response::json(['ok' => true, 'decoys' => $hits]);
    }
}
