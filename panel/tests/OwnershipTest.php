<?php
declare(strict_types=1);

use ManageHost\Services\OwnershipService;

function ownership_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, name TEXT, company TEXT, email TEXT, is_active INTEGER DEFAULT 1, view_only INTEGER DEFAULT 0)');
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT)');
    $pdo->exec('CREATE TABLE sites (id INTEGER PRIMARY KEY, user_id INTEGER, zone_id INTEGER, domain TEXT, parent_site_id INTEGER)');
    $pdo->exec('CREATE TABLE `databases` (id INTEGER PRIMARY KEY, user_id INTEGER, site_id INTEGER, name TEXT)');
    $pdo->exec('CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT, user_id INTEGER)');
    $pdo->exec('CREATE TABLE site_placements (id INTEGER PRIMARY KEY, site_id INTEGER, server_id INTEGER)');
    $db = new \ManageHost\Core\Database($pdo);
    $db->insert('users', ['id' => 1, 'role' => 'admin', 'name' => 'Ops', 'email' => 'ops@example.test']);
    $db->insert('users', ['id' => 2, 'role' => 'customer', 'name' => 'Leader', 'company' => 'Scouts', 'email' => 'scouts@example.test', 'view_only' => 1]);
    $db->insert('users', ['id' => 3, 'role' => 'customer', 'name' => 'Other', 'email' => 'other@example.test', 'is_active' => 0]);
    $db->insert('zones', ['id' => 10, 'user_id' => 1, 'name' => 'scouts.test']);
    $db->insert('zones', ['id' => 11, 'user_id' => 1, 'name' => 'shared.test']);
    $db->insert('sites', ['id' => 20, 'user_id' => 1, 'zone_id' => 10, 'domain' => 'scouts.test']);
    $db->insert('sites', ['id' => 21, 'user_id' => 1, 'zone_id' => 10, 'domain' => 'staging.scouts.test', 'parent_site_id' => 20]);
    $db->insert('sites', ['id' => 22, 'user_id' => 1, 'zone_id' => 11, 'domain' => 'a.shared.test']);
    $db->insert('sites', ['id' => 23, 'user_id' => 1, 'zone_id' => 11, 'domain' => 'b.shared.test']);
    $db->insert('sites', ['id' => 24, 'user_id' => 1, 'zone_id' => null, 'domain' => 'unrelated.test']);
    $db->insert('databases', ['id' => 30, 'user_id' => 1, 'site_id' => 20, 'name' => 'scouts']);
    $db->insert('databases', ['id' => 31, 'user_id' => 1, 'site_id' => 21, 'name' => 'scouts_staging']);
    $db->insert('databases', ['id' => 32, 'user_id' => 1, 'site_id' => 24, 'name' => 'unrelated']);
    return $db;
}

test('ownership: a site moves with its staging copy, databases and zone; nothing else does', function () {
    $db = ownership_db();
    $svc = new OwnershipService($db);
    $r = $svc->transfer($db->first('SELECT * FROM sites WHERE id = 20'), $db->first('SELECT * FROM users WHERE id = 2'));
    assert_same(['scouts.test', 'staging.scouts.test'], $r['sites']);
    assert_same(2, $r['databases']);
    assert_same(['scouts.test'], $r['zones']);
    assert_same(1, $r['from']);
    assert_same([2, 2, 1, 1, 1], array_map('intval', array_column($db->all('SELECT user_id FROM sites ORDER BY id'), 'user_id')));
    assert_same([2, 2, 1], array_map('intval', array_column($db->all('SELECT user_id FROM `databases` ORDER BY id'), 'user_id')));
    assert_same(2, (int) $db->scalar('SELECT user_id FROM zones WHERE id = 10'));

    // And back to internal.
    $svc->transfer($db->first('SELECT * FROM sites WHERE id = 20'), $db->first('SELECT * FROM users WHERE id = 1'));
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM sites WHERE user_id = 2'));
    assert_same(1, (int) $db->scalar('SELECT user_id FROM zones WHERE id = 10'));
});

test('ownership: a shared zone stays put, dedicated servers are flagged, bad moves are refused', function () {
    $db = ownership_db();
    $db->insert('servers', ['id' => 40, 'name' => 'web-dedicated', 'user_id' => 1]);
    $db->insert('site_placements', ['site_id' => 22, 'server_id' => 40]);
    $svc = new OwnershipService($db);
    $r = $svc->transfer($db->first('SELECT * FROM sites WHERE id = 22'), $db->first('SELECT * FROM users WHERE id = 2'));
    assert_same([], $r['zones']);
    assert_same(['shared.test'], $r['kept_zones']);
    assert_same(1, (int) $db->scalar('SELECT user_id FROM zones WHERE id = 11'), 'b.shared.test still uses it');
    assert_true(str_contains(implode(' ', $r['notes']), 'web-dedicated'), implode(' ', $r['notes']));

    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $svc->transfer($db->first('SELECT * FROM sites WHERE id = 21'), $db->first('SELECT * FROM users WHERE id = 2')), 'a staging copy moves with its parent');
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $svc->transfer($db->first('SELECT * FROM sites WHERE id = 24'), $db->first('SELECT * FROM users WHERE id = 3')), 'inactive owner');
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $svc->transfer($db->first('SELECT * FROM sites WHERE id = 22'), $db->first('SELECT * FROM users WHERE id = 2')), 'already theirs');
});

test('view only: customers flagged view-only are read-only; admins never are', function () {
    $prop = new ReflectionProperty(\ManageHost\Core\Auth::class, 'user');
    try {
        $prop->setValue(null, ['id' => 2, 'role' => 'customer', 'view_only' => 1]);
        assert_true(\ManageHost\Core\Auth::viewOnly());
        $prop->setValue(null, ['id' => 2, 'role' => 'customer', 'view_only' => 0]);
        assert_true(!\ManageHost\Core\Auth::viewOnly());
        $prop->setValue(null, ['id' => 1, 'role' => 'admin', 'view_only' => 1]);
        assert_true(!\ManageHost\Core\Auth::viewOnly(), 'an admin always has full access');
    } finally {
        $prop->setValue(null, null);
    }
    foreach (['/logout', '/account/password', '/account/passkeys', '/account/2fa/enable', '/billing/portal'] as $p) {
        assert_true(\ManageHost\Core\App::viewOnlyAllows($p), $p);
    }
    foreach (['/sites/1/delete', '/sites/1/env', '/backups/3/restore', '/dns/1/records', '/databases', '/billing/addon', '/billing/checkout', '/accounts', '/sites'] as $p) {
        assert_true(!\ManageHost\Core\App::viewOnlyAllows($p), $p);
    }
});
