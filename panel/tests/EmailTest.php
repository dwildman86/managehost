<?php
declare(strict_types=1);

use ManageHost\Email\EmailAccounts;
use ManageHost\Email\GhostParseClient;
use ManageHost\Email\GhostParseException;

const GP_SECRET = 'a-shared-secret-of-more-than-thirty-two-characters';

test('email: requests to GhostParse are signed the way GhostParse checks them', function () {
    // The same vector, worked out by GhostParse's own signManageHost().
    $body = json_encode(['local_part' => 'hello', 'can_send' => true, 'can_receive' => false]);
    assert_same('9fdac0b97d48fbfaf7468ed9a7483473f43aeaaf3c1c0fbf37b0883327efe094',
        GhostParseClient::sign(GP_SECRET, 1700000000, 'nonce0123456789ab', 'POST', '/portal/api/domains/dom_1/addresses', (string) $body));

    $seen = [];
    $client = new GhostParseClient('https://gp.example/', GP_SECRET, "Dan (WILDYE admin)\r\nX-Evil: 1", function (string $method, string $url, array $headers, string $raw) use (&$seen) {
        $seen[] = [$method, $url, $headers, $raw];
        return [200, '{"ok":true}'];
    });
    assert_same(['ok' => true], $client->account('acct_1', 'POST', 'domains/dom_1/addresses', ['local_part' => 'hello']));
    $client->ops('POST', 'errors/resolve-all');
    $client->ops('GET', 'overview');

    [$method, $url, $headers, $raw] = $seen[0];
    $h = [];
    foreach ($headers as $line) {
        [$k, $v] = explode(': ', $line, 2);
        $h[$k] = $v;
    }
    assert_same(['POST', 'https://gp.example/portal/api/domains/dom_1/addresses', '{"local_part":"hello"}'], [$method, $url, $raw]);
    assert_same('acct_1', $h['X-ManageHost-Account']);
    assert_same('application/json', $h['Content-Type']);
    assert_true((bool) preg_match('/^[a-f0-9]{24}$/', $h['X-ManageHost-Nonce']), 'nonce GhostParse accepts');
    assert_true(abs(time() - (int) $h['X-ManageHost-Timestamp']) < 5);
    assert_same(GhostParseClient::sign(GP_SECRET, (int) $h['X-ManageHost-Timestamp'], $h['X-ManageHost-Nonce'], 'POST', '/portal/api/domains/dom_1/addresses', $raw), $h['X-ManageHost-Signature']);
    assert_same('Dan (WILDYE admin) X-Evil: 1', $h['X-ManageHost-Actor'], 'no header injection through the actor');
    assert_same(8, count($headers), 'no extra header lines');

    assert_same(['POST', 'https://gp.example/ops/api/errors/resolve-all', '{}'], [$seen[1][0], $seen[1][1], $seen[1][3]], 'writes send an object');
    assert_true(!in_array('X-ManageHost-Account', array_map(fn ($l) => explode(':', $l)[0], $seen[1][2]), true), 'ops calls act as nobody');
    assert_same('', $seen[2][3], 'GETs have no body');
    assert_true(!in_array('Content-Type: application/json', $seen[2][2], true));

    // An empty query isn't sent (a proxy may drop the bare "?", and the signature would no longer match).
    $client->ops('GET', 'accounts?');
    $sig = array_values(array_filter($seen[3][2], fn ($l) => str_starts_with($l, 'X-ManageHost-')));
    $hh = [];
    foreach ($sig as $line) { [$k, $v] = explode(': ', $line, 2); $hh[$k] = $v; }
    assert_same('https://gp.example/ops/api/accounts', $seen[3][1]);
    assert_same(GhostParseClient::sign(GP_SECRET, (int) $hh['X-ManageHost-Timestamp'], $hh['X-ManageHost-Nonce'], 'GET', '/ops/api/accounts', ''), $hh['X-ManageHost-Signature']);
});

test('email: GhostParse refusals come back with its reason and status', function () {
    $answers = [[422, '{"error":"validation_error","message":"Use 60 characters or fewer"}'], [502, '<html>bad gateway</html>'], [200, 'not json']];
    $client = new GhostParseClient('https://gp.example', GP_SECRET, 'x', function () use (&$answers) {
        return array_shift($answers);
    });
    $e = assert_throws(GhostParseException::class, fn () => $client->ops('POST', 'signups', ['open' => true]));
    assert_same(['Use 60 characters or fewer', 422], [$e->getMessage(), $e->status()]);
    $e = assert_throws(GhostParseException::class, fn () => $client->ops('GET', 'overview'));
    assert_same(['GhostParse answered HTTP 502', 502], [$e->getMessage(), $e->status()]);
    $e = assert_throws(GhostParseException::class, fn () => $client->ops('GET', 'overview'));
    assert_same(200, $e->status(), 'an answer that isn\'t JSON is a failure');
});

test('email: only on when the URL and a long enough secret are set', function () {
    $saved = \ManageHost\Core\Config::all();
    try {
        $with = fn (array $gp) => \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['mail' => ['ghostparse' => $gp]]));
        $with(['api_url' => '', 'panel_secret' => GP_SECRET]);
        assert_true(!GhostParseClient::configured());
        $with(['api_url' => 'https://api.ghostparse.com', 'panel_secret' => 'short']);
        assert_true(!GhostParseClient::configured(), 'a short secret is refused');
        $with(['api_url' => 'https://api.ghostparse.com', 'panel_secret' => GP_SECRET]);
        assert_true(GhostParseClient::configured());
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
});

test('email: one GhostParse account per customer and one customer per account', function () {
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, name TEXT, company TEXT, ghostparse_account_id TEXT UNIQUE)');
    $db = new \ManageHost\Core\Database($pdo);
    $db->insert('users', ['id' => 2, 'role' => 'customer', 'name' => 'Ann', 'company' => 'Scouts']);
    $db->insert('users', ['id' => 3, 'role' => 'customer', 'name' => 'Bea', 'company' => '']);
    $linked = fn (int $id) => $db->scalar('SELECT ghostparse_account_id FROM users WHERE id = ?', [$id]);

    EmailAccounts::link($db, 2, 'acct_scouts');
    EmailAccounts::link($db, 2, 'acct_scouts');
    assert_same('acct_scouts', $linked(2), 'linking again is fine');
    $e = assert_throws(InvalidArgumentException::class, fn () => EmailAccounts::link($db, 3, 'acct_scouts'));
    assert_true(str_contains($e->getMessage(), 'Scouts'));
    $e = assert_throws(InvalidArgumentException::class, fn () => EmailAccounts::link($db, 2, 'acct_other'));
    assert_true(str_contains($e->getMessage(), 'Unlink it first'));
    assert_same('acct_scouts', $linked(2), 'nothing changed');
    EmailAccounts::link($db, 2, null);
    EmailAccounts::link($db, 3, 'acct_scouts');
    assert_same([null, 'acct_scouts'], [$linked(2), $linked(3)]);
});

test('email: ops pages are for admins, and writes that destroy need a fresh sign-in', function () {
    $routes = [];
    foreach (\ManageHost\Core\App::routes()->all() as [$m, $p, , , $opts]) {
        $routes["{$m} {$p}"] = $opts;
    }
    $ops = array_filter($routes, fn ($k) => str_contains($k, ' /admin/email'), ARRAY_FILTER_USE_KEY);
    assert_true(count($ops) >= 19, 'ops routes registered');
    foreach ($ops as $k => $opts) {
        assert_true(!empty($opts['admin']), "{$k} is admin only");
    }
    foreach (['POST /admin/email/accounts/{id}/delete', 'POST /admin/email/cleanup', 'POST /admin/email/accounts/{id}/billing', 'POST /admin/email/accounts/{id}/parent', 'POST /admin/email/accounts/{id}/reseller', 'POST /admin/email/accounts/{id}/users/{user}/{action}', 'POST /admin/email/accounts/{id}/trunks/{trunk}', 'POST /email/domains/{id}/delete', 'POST /email/phone/trunks/{id}/delete', 'POST /email/receiving/secret'] as $k) {
        assert_true(!empty($routes[$k]['confirm']), "{$k} asks the person to confirm it's them");
    }
    foreach (['GET /email', 'POST /email/domains', 'POST /email/keys', 'GET /email/deliveries', 'GET /email/phone', 'POST /email/phone/trunks', 'POST /email/phone/minutes', 'GET /email/suppressions', 'POST /email/receiving/test'] as $k) {
        assert_true(isset($routes[$k]) && empty($routes[$k]['admin']), "{$k} is for customers too");
    }
});

test('email: the Receiving tab only shows for accounts that already use an account-wide webhook', function () {
    assert_true(!\ManageHost\Controllers\EmailController::receivingInUse([]), 'Desk-only accounts: no account-wide webhook');
    assert_true(!\ManageHost\Controllers\EmailController::receivingInUse(['webhook_url' => '  ', 'backup_webhook_url' => null]));
    assert_true(\ManageHost\Controllers\EmailController::receivingInUse(['webhook_url' => 'https://app.example/inbound']));
    assert_true(\ManageHost\Controllers\EmailController::receivingInUse(['backup_webhook_url' => 'https://app.example/backup']));

    \ManageHost\Core\Session::put('email_receiving:acct_desk', ['on' => false, 'at' => time()]);
    \ManageHost\Core\Session::put('email_receiving:acct_hook', ['on' => true, 'at' => time()]);
    $nav = fn (string $account, string $here = '/email') => \ManageHost\Core\View::capture('email/_nav', ['here' => $here,
        'ctx' => ['admin' => false, 'account' => $account, 'customer' => null, 'customers' => [], 'label' => '']]);
    assert_true(!str_contains($nav('acct_desk'), '/email/receiving'), 'hidden when not used');
    assert_true(!str_contains($nav('acct_unknown'), '/email/receiving'), 'hidden until known');
    assert_true(str_contains($nav('acct_hook'), '/email/receiving'), 'shown when used');
    assert_true(str_contains($nav('acct_desk', '/email/receiving'), '/email/receiving'), 'shown on its own page');
    assert_true(str_contains($nav('acct_desk'), '/email/dmarc') && str_contains($nav('acct_desk'), '/email/keys'));
    \ManageHost\Core\Session::forget('email_receiving:acct_desk');
    \ManageHost\Core\Session::forget('email_receiving:acct_hook');
});

test('email: only administrators can give a reseller account\'s key the sub-accounts permission', function () {
    assert_same(['send', 'domains'], \ManageHost\Controllers\EmailController::keyScopes(false), 'customers never');
    assert_same(['send', 'domains', 'accounts'], \ManageHost\Controllers\EmailController::keyScopes(true));
    $page = fn (bool $admin, bool $reseller) => \ManageHost\Core\View::capture('email/keys', ['keys' => [['id' => 'k1', 'name' => 'Desk cloud', 'prefix' => 'ek_live_ab',
        'scopes' => ['send', 'accounts'], 'created_at' => '2026-12-23 10:00:00']], 'newKey' => null, 'customer' => null, 'admin' => $admin, 'label' => 'WILDYE #1',
        'customers' => [], 'account' => 'acct_w', 'old' => [], 'errors' => [], 'reseller' => $reseller]);
    assert_true(str_contains($page(true, true), 'value="accounts"'), 'admin, reseller account: offered');
    assert_true(!str_contains($page(true, false), 'value="accounts"'), 'not a reseller: not offered');
    assert_true(!str_contains($page(false, true), 'value="accounts"'), 'customer: not offered');
    assert_true(str_contains($page(true, true), 'Send email, Sub-accounts'), 'scopes shown by name');
});
