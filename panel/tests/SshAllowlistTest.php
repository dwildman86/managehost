<?php
declare(strict_types=1);

use ManageHost\Cloud\KatapultClient;
use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Security\SshAllowlist;

/** A Katapult address list in memory, behind the real client. */
function ssh_fake_katapult(array &$entries, array &$calls): KatapultClient
{
    return new KatapultClient('token', 'https://api.test/core/v1', static function (string $method, string $url, array $headers, ?string $body) use (&$entries, &$calls): array {
        $calls[] = $method;
        $in = $body !== null ? json_decode($body, true) : [];
        if ($method === 'GET') {
            return [200, json_encode(['address_list_entries' => array_values($entries), 'pagination' => ['total_pages' => 1, 'current_page' => 1]])];
        }
        if ($method === 'POST') {
            $id = 'ale_' . (count($entries) + 100);
            $entries[$id] = ['id' => $id, 'address' => $in['properties']['address'], 'name' => $in['properties']['name']];
            return [201, json_encode(['address_list_entry' => $entries[$id]])];
        }
        if ($method === 'DELETE') {
            unset($entries[$in['address_list_entry']['id']]);
            return [200, '{}'];
        }
        return [404, '{}'];
    });
}

function ssh_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE ssh_allowed_addresses (id INTEGER PRIMARY KEY, user_id INT, address TEXT, label TEXT, status TEXT, entry_id TEXT, error TEXT, expires_at TEXT, created_by INT, created_at TEXT, synced_at TEXT, UNIQUE (user_id, address))');
    return new \ManageHost\Core\Database($pdo);
}

function ssh_with_config(callable $fn): void
{
    $old = Config::all();
    Config::set(Config::merge($old, ['katapult' => ['ssh_address_list' => 'adlst_test', 'api_token' => 'token']]));
    try {
        $fn();
    } finally {
        Config::set($old);
    }
}

test('ssh allowlist: addresses are checked and stored in one form', function () {
    assert_same('203.0.113.9', SshAllowlist::normalize(' 203.0.113.9 '));
    assert_same('203.0.113.0/24', SshAllowlist::normalize('203.0.113.77/24'));
    assert_same('203.0.113.9', SshAllowlist::normalize('203.0.113.9/32'));
    assert_same('2a00:1450:4009::/48', SshAllowlist::normalize('2A00:1450:4009:0::5/48'));
    foreach (['10.0.0.5', '192.168.1.1', '127.0.0.1', 'not-an-ip', '203.0.113.0/16', '0.0.0.0/0', '2a00:1450::/32'] as $bad) {
        $threw = false;
        try {
            SshAllowlist::normalize($bad);
        } catch (ValidationException) {
            $threw = true;
        }
        assert_true($threw, "{$bad} should be refused");
    }
});

test('ssh allowlist: added addresses go on the Katapult list, and only our entries ever come off it', function () {
    ssh_with_config(function () {
        $db = ssh_db();
        $entries = ['ale_team' => ['id' => 'ale_team', 'address' => '198.51.100.7', 'name' => 'Office (team)']];
        $calls = [];
        $list = new SshAllowlist($db, static function () use (&$entries, &$calls): KatapultClient { return ssh_fake_katapult($entries, $calls); });
        $now = strtotime('2026-12-24 10:00:00 UTC');

        $a = $list->add(5, '203.0.113.9', 'home', 0, 5, $now);
        $b = $list->add(5, '198.51.100.7', 'office', 1, 5, $now); // already on the list, put there by the team
        $c = $list->add(6, '203.0.113.9', 'shared wifi', 0, 6, $now); // another account, same address
        $threw = false;
        try {
            $list->add(5, '203.0.113.9', 'again', 0, 5, $now);
        } catch (ValidationException) {
            $threw = true;
        }
        assert_true($threw, 'no duplicates in one account');

        $list->sync(false, $now);
        assert_same(['ale_team', 'ale_101'], array_keys($entries));
        assert_same('ManageHost SSH #1 (account 5)', $entries['ale_101']['name']);
        assert_same(['active', 'active', 'active'], array_column($db->all('SELECT status FROM ssh_allowed_addresses ORDER BY id'), 'status'));
        assert_same(null, $db->scalar('SELECT entry_id FROM ssh_allowed_addresses WHERE id = ?', [$b]), 'not ours to remove');

        // Nothing waiting: no calls at all.
        $calls = [];
        $list->sync(false, $now + 60);
        assert_same([], $calls);

        // Account 5 removes its address; account 6 still uses it, so it stays at Katapult.
        assert_true(!$list->remove($a, 6), 'another account can\'t remove it');
        assert_true($list->remove($a, 5));
        $list->sync(false, $now + 120);
        assert_true(isset($entries['ale_101']));
        $list->remove($c, 6);
        $list->sync(false, $now + 180);
        assert_true(!isset($entries['ale_101']), 'gone once nobody needs it');

        // The 24-hour office entry expires; the team's own entry with that address is left alone.
        $list->sync(false, $now + 86400 + 1);
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM ssh_allowed_addresses'));
        assert_same(['ale_team'], array_keys($entries));

        // Hourly check: an entry of ours nothing asks for is removed; others are not.
        $entries['ale_old'] = ['id' => 'ale_old', 'address' => '192.0.2.200', 'name' => 'ManageHost SSH #99 (account 9)'];
        $entries['ale_x'] = ['id' => 'ale_x', 'address' => '192.0.2.201', 'name' => 'Someone else'];
        $list->sync(true, $now + 90000);
        assert_same(['ale_team', 'ale_x'], array_keys($entries));
    });
});

test('ssh allowlist: a refusal is kept and shown, and not retried every minute', function () {
    ssh_with_config(function () {
        $db = ssh_db();
        $fail = true;
        $entries = [];
        $calls = [];
        $client = static function () use (&$fail, &$entries, &$calls): KatapultClient {
            return $fail ? new KatapultClient('t', 'https://api.test/core/v1', static fn (string $m) => $m === 'GET' ? [200, json_encode(['address_list_entries' => [], 'pagination' => ['total_pages' => 1, 'current_page' => 1]])] : [422, json_encode(['error' => ['code' => 'validation_error', 'description' => 'Address is invalid']])]) : ssh_fake_katapult($entries, $calls);
        };
        $list = new SshAllowlist($db, $client);
        $list->add(5, '203.0.113.9', '', 0, 5);
        $list->sync();
        $row = $db->first('SELECT status, error FROM ssh_allowed_addresses');
        assert_same('failed', $row['status']);
        assert_true($row['error'] !== '');
        $fail = false;
        $list->sync();
        assert_same('failed', $db->scalar('SELECT status FROM ssh_allowed_addresses'), 'not every minute');
        $list->sync(true);
        assert_same('active', $db->scalar('SELECT status FROM ssh_allowed_addresses'));
    });
});

test('ssh allowlist: on without the token (the web process cannot read secrets.php); the worker says what is missing', function () {
    $old = Config::all();
    $katapult = $old['katapult'] ?? [];
    unset($katapult['api_token']);
    $cfg = $old;
    $cfg['katapult'] = array_merge($katapult, ['ssh_address_list' => 'adlst_test']);
    Config::set($cfg);
    try {
        assert_true(SshAllowlist::enabled(), 'a configured list turns it on, token or not');
        $db = ssh_db();
        $list = new SshAllowlist($db);
        $id = $list->add(7, '203.0.113.9', 'office', 0, 7);
        assert_same([], $list->sync());
        $row = $db->first('SELECT status, error FROM ssh_allowed_addresses WHERE id = ?', [$id]);
        assert_same('failed', $row['status']);
        assert_true(str_contains((string) $row['error'], 'API token'), 'the address says the token is missing');
        $cfg['katapult']['ssh_address_list'] = '';
        Config::set($cfg);
        assert_true(!SshAllowlist::enabled(), 'no list, no allowlist');
    } finally {
        Config::set($old);
    }
});

test('ssh allowlist: when the Katapult list cannot be read, waiting addresses say why and are tried again after 10 minutes', function () {
    ssh_with_config(function () {
        $db = ssh_db();
        $down = true;
        $entries = [];
        $calls = [];
        $client = static function () use (&$down, &$entries, &$calls): KatapultClient {
            return $down
                ? new KatapultClient('t', 'https://api.test/core/v1', static fn () => [404, json_encode(['error' => ['code' => 'address_list_not_found', 'description' => 'No address list was found matching any of the criteria provided in the arguments']])])
                : ssh_fake_katapult($entries, $calls);
        };
        $list = new SshAllowlist($db, $client);
        $now = strtotime('2026-12-24 10:00:00 UTC');
        $list->add(5, '203.0.113.9', '', 0, 5, $now);

        $out = $list->sync(false, $now);
        $row = $db->first('SELECT status, error FROM ssh_allowed_addresses');
        assert_same('failed', $row['status'], 'not left on "Adding…"');
        assert_true(str_starts_with((string) $row['error'], 'Katapult: '), 'the reason is on the address: ' . $row['error']);
        assert_true(str_contains($out[0] ?? '', 'could not read the Katapult list'), 'and in the worker log');

        $down = false;
        assert_true(!$list->pending($now + 300), 'not tried again within 10 minutes');
        $list->sync(false, $now + 300);
        assert_same('failed', $db->scalar('SELECT status FROM ssh_allowed_addresses'));
        assert_true($list->pending($now + 601), 'due after 10 minutes');
        $list->sync(false, $now + 601);
        $row = $db->first('SELECT status, error FROM ssh_allowed_addresses');
        assert_same('active', $row['status']);
        assert_same(null, $row['error']);
        assert_same(1, count($entries));
    });
});
