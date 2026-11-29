<?php
declare(strict_types=1);

use ManageHost\Alerts\Alerts;
use ManageHost\Mail\GhostParse;
use ManageHost\Mail\MailException;

/** Records what would be sent to GhostParse. */
final class FakeGhostParse
{
    /** @var list<array{url: string, headers: list<string>, body: array<string, mixed>}> */
    public array $sent = [];
    public ?array $fail = null; // [status, json]

    public function transport(): callable
    {
        return function (string $method, string $url, array $headers, string $body): array {
            if ($this->fail !== null) {
                return $this->fail;
            }
            $this->sent[] = ['url' => $url, 'headers' => $headers, 'body' => json_decode($body, true)];
            return [200, json_encode(['id' => 'out_' . count($this->sent), 'message_id' => '<x@ghostparse.com>', 'accepted' => [], 'rejected' => []])];
        };
    }
}

test('alerts: GhostParse gets the documented request, and its errors are reported with their code', function () {
    $fake = new FakeGhostParse();
    $mail = new GhostParse('ek_live_test', 'https://ghostparse.com', $fake->transport());
    $id = $mail->send('alerts@wildye.test', 'ManageHost alerts', ['ops@wildye.test', 'not an address', 'ops@wildye.test'], 'Subject', "text", '<p>html</p>', 'alerts-abc');
    assert_same('out_1', $id);
    $req = $fake->sent[0];
    assert_same('https://ghostparse.com/v1/emails', $req['url']);
    assert_true(in_array('Authorization: Bearer ek_live_test', $req['headers'], true) && in_array('Idempotency-Key: alerts-abc', $req['headers'], true));
    assert_same(['address' => 'alerts@wildye.test', 'name' => 'ManageHost alerts'], $req['body']['from']);
    assert_same(['ops@wildye.test'], $req['body']['to'], 'invalid and duplicate recipients dropped');
    assert_same(['Subject', 'text', '<p>html</p>'], [$req['body']['subject'], $req['body']['text'], $req['body']['html']]);

    $fake->fail = [403, json_encode(['error' => 'domain_not_verified', 'message' => 'Verify wildye.test first'])];
    $e = assert_throws(MailException::class, fn () => $mail->send('alerts@wildye.test', '', ['ops@wildye.test'], 's', 't', 'h'));
    assert_same([403, 'domain_not_verified'], [$e->status, $e->errorCode]);
    assert_true(str_contains($e->getMessage(), 'Verify wildye.test first'));
    assert_throws(MailException::class, fn () => $mail->send('a@b.test', '', ['nope'], 's', 't', 'h'), 'no valid recipients');
});

test('alerts: one digest groups new, still open and resolved alerts, worst first, with panel links', function () {
    $saved = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(['app' => ['panel_domain' => 'panel.wildye.test']]);
    try {
        $a = static fn (string $sev, string $subject, ?string $url = null, ?string $detail = null) => ['id' => 1, 'severity' => $sev, 'subject' => $subject, 'detail' => $detail, 'url' => $url, 'opened_at' => '2026-11-29 10:00:00', 'resolved_at' => '2026-11-29 11:00:00'];
        [$subject, $text, $html] = Alerts::digest([$a('critical', 'web-2 is offline', '/servers/2', 'Last heartbeat 10:01 UTC.'), $a('warning', 'Failed: Deploy site (shop.test)', '/jobs/9', '<script>x</script>')], [$a('warning', 'pool-7 disk is 92% full')], [$a('critical', 'MySQL on db-1 is not healthy')]);
        assert_same('[ManageHost] CRITICAL: 3 alerts: web-2 is offline, +2 more', $subject);
        assert_true(str_contains($text, "NEW\n- [CRITICAL] web-2 is offline\n  Last heartbeat 10:01 UTC.\n  https://panel.wildye.test/servers/2"), $text);
        assert_true(str_contains($text, "STILL OPEN\n- [WARNING] pool-7 disk is 92% full (since 2026-11-29 10:00 UTC)"));
        assert_true(str_contains($text, "RESOLVED\n- [RESOLVED] MySQL on db-1 is not healthy (resolved 2026-11-29 11:00 UTC)"));
        assert_true(str_contains($html, '&lt;script&gt;') && !str_contains($html, '<script>'), 'detail is escaped');
        [$subject] = Alerts::digest([], [], [$a('warning', 'pool-7 disk is 92% full')]);
        assert_same('[ManageHost] Resolved: pool-7 disk is 92% full', $subject);
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
});
