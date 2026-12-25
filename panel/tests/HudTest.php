<?php
declare(strict_types=1);

use ManageHost\Reports\Hud;

test('hud: one headline for the whole platform, worst first', function () {
    $ok = ['alerts' => ['critical' => 0, 'warning' => 0], 'attack' => [], 'servers' => [['state' => 'ok'], ['state' => 'provisioning']]];
    assert_same(['level' => 'ok', 'headline' => 'All systems normal'], Hud::status($ok));
    assert_same(['level' => 'warning', 'headline' => '2 warnings open'], Hud::status(['alerts' => ['critical' => 0, 'warning' => 2]] + $ok));
    assert_same(['level' => 'critical', 'headline' => 'shop.test is under attack'], Hud::status(['attack' => [['zone' => 'shop.test']]] + $ok));
    assert_same(['level' => 'critical', 'headline' => '2 sites under attack'], Hud::status(['attack' => [['zone' => 'a.test'], ['zone' => 'b.test']]] + $ok));
    assert_same(
        ['level' => 'critical', 'headline' => '1 critical alert · 2 servers down · 1 under attack'],
        Hud::status(['alerts' => ['critical' => 1, 'warning' => 3], 'attack' => [['zone' => 'a.test']], 'servers' => [['state' => 'offline'], ['state' => 'isolated'], ['state' => 'ok']]]),
    );
    // A part that couldn't be read is left out, not counted as trouble.
    assert_same('ok', Hud::status(['alerts' => null, 'attack' => null, 'servers' => null])['level']);
});

test('hud: a part that fails to load leaves the rest of the screen working', function () {
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec("CREATE TABLE zones (id INTEGER PRIMARY KEY, name TEXT, attack_mode_since TEXT, attack_mode_reason TEXT)");
    $pdo->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, is_active INT, billing_status TEXT)");
    $db = new \ManageHost\Core\Database($pdo);
    $now = 1_800_000_000;
    $db->insert('zones', ['name' => 'shop.test', 'attack_mode_since' => gmdate('Y-m-d H:i:s', $now - 420), 'attack_mode_reason' => 'Requests 14x normal']);
    $db->insert('zones', ['name' => 'calm.test']);
    $db->insert('users', ['role' => 'customer', 'is_active' => 1, 'billing_status' => 'past_due']);
    $db->insert('users', ['role' => 'customer', 'is_active' => 1, 'billing_status' => 'active']);
    $db->insert('users', ['role' => 'admin', 'is_active' => 1, 'billing_status' => null]);
    $old = ini_set('error_log', '/dev/null');
    try {
        $s = (new Hud($db))->snapshot($now);
    } finally {
        ini_set('error_log', (string) $old);
    }
    assert_same(null, $s['servers'], 'no servers table: that part is empty');
    assert_same([['zone' => 'shop.test', 'id' => 1, 'for' => 420, 'reason' => 'Requests 14x normal']], $s['attack']);
    assert_same(['customers' => 2, 'past_due' => 1], $s['business']);
    assert_same(['level' => 'critical', 'headline' => 'shop.test is under attack'], $s['status']);
    assert_same($now, $s['now']);
});

test('hud: admins only, its own screen, and nothing the panel\'s CSP would block', function () {
    $app = (string) file_get_contents(MH_ROOT . '/src/Core/App.php');
    assert_true((bool) preg_match("~get\('/hud', \[Controllers\\\\HudController::class, 'show'\], \\\$admin\)~", $app), '/hud is admin only');
    assert_true((bool) preg_match("~get\('/hud/data', \[Controllers\\\\HudController::class, 'data'\], \\\$admin\)~", $app), '/hud/data is admin only');
    $hrefs = fn (array $groups) => array_merge(...array_map(fn ($g) => array_column($g[1], 0), $groups));
    $flags = ['email' => true, 'desk' => true, 'email_ops' => true, 'billing' => true];
    assert_true(in_array('/hud', $hrefs(\ManageHost\Core\Navigation::groups(['role' => 'admin'], $flags)), true), 'in the admin menu');
    assert_true(!in_array('/hud', $hrefs(\ManageHost\Core\Navigation::groups(['role' => 'customer'], $flags)), true), 'not in a customer\'s');

    $view = (string) file_get_contents(MH_ROOT . '/views/hud.php') . file_get_contents(MH_ROOT . '/views/layouts/hud.php');
    preg_match_all('~<script\b([^>]*)>~i', $view, $m);
    foreach ($m[1] as $attrs) {
        assert_true(str_contains($attrs, 'src=') || str_contains($attrs, 'type="application/json"'), 'only script files and JSON data: ' . $attrs);
    }
    assert_true(!preg_match('~\son[a-z]+\s*=~i', $view), 'no inline event handlers');
    assert_true(str_contains($view, 'JSON_HEX_TAG'), 'the first snapshot can\'t close its script element');
    $js = (string) file_get_contents(MH_ROOT . '/public/assets/hud.js');
    assert_true(!preg_match('~innerHTML|insertAdjacentHTML|document\.write|eval\(~', $js), 'built with textContent only');
    assert_true(str_contains($js, "wakeLock") && str_contains($js, 'visibilitychange'), 'keeps the screen awake, and pauses while hidden');
});
