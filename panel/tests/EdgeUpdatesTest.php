<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Edge\EdgeApi;
use ManageHost\Edge\EdgeConfig;
use ManageHost\Edge\EdgeFailover;
use ManageHost\Edge\EdgeReports;
use ManageHost\Edge\EdgeUpdates;
use ManageHost\Edge\Signature;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/** A wildye-firewall build on the control server, and somewhere to keep packages and the key. */
function edge_update_setup(): string
{
    $dir = sys_get_temp_dir() . '/mh-edge-update-' . bin2hex(random_bytes(4));
    mkdir("{$dir}/build/dist", 0755, true);
    mkdir("{$dir}/build/deploy", 0755, true);
    file_put_contents("{$dir}/build/dist/wfw-linux-amd64", "#!/bin/sh\necho newbuild1234\n");
    file_put_contents("{$dir}/build/deploy/install.sh", "echo installed\n");
    file_put_contents("{$dir}/build/.source", "newbuild1234\n");
    Config::set(array_replace_recursive(Config::all(), [
        'paths' => ['enrol' => "{$dir}/enrol", 'edge_update_key' => "{$dir}/key"],
        'edge_firewall' => ['katapult' => ['build_dir' => "{$dir}/build"], 'updates' => ['drain_seconds' => 240]],
    ]));
    return $dir;
}

function edge_update_report($db, int $id, int $at, string $version, array $extra = []): void
{
    $node = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$id]);
    (new EdgeReports($db))->receive($node, array_replace(['version' => $version, 'features' => ['cert_pem', 'system', 'origin_ca_pem', 'self_update'], 'system' => ['uptime_seconds' => 86400]], $extra), $at);
}

test('edge updates: one edge at a time leaves DNS, takes a signed build, and comes back once sites answer through it', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $old = Config::all();
    $dir = edge_update_setup();
    $answers = ['203.0.113.1' => 200, '203.0.113.2' => 200];
    EdgeFailover::$probe = static function (array $checks) use (&$answers): array {
        $out = [];
        foreach ($checks as $c) {
            $out[$c['key']] = $answers[$c['ip']];
        }
        return $out;
    };
    try {
        $now = gmdate('Y-m-d H:i:s');
        $a = $db->insert('edge_nodes', ['name' => 'edge-a', 'ipv4' => '203.0.113.1', 'node_key' => str_repeat('a', 64), 'status' => 'active', 'last_seen_at' => $now, 'created_at' => $now]);
        $b = $db->insert('edge_nodes', ['name' => 'edge-b', 'ipv4' => '203.0.113.2', 'node_key' => str_repeat('b', 64), 'status' => 'active', 'last_seen_at' => $now, 'created_at' => $now]);
        $legacy = $db->insert('edge_nodes', ['name' => 'edge-old', 'ipv4' => '203.0.113.3', 'node_key' => str_repeat('c', 64), 'status' => 'active', 'last_seen_at' => $now, 'created_at' => $now]);
        wfw_site($db, 'shop.example');
        $t = time();
        foreach ([$a, $b] as $id) {
            edge_update_report($db, $id, $t, 'oldbuild0000');
        }
        (new EdgeReports($db))->receive($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$legacy]), ['version' => 'oldbuild0000', 'features' => ['cert_pem', 'system']], $t);
        $db->update('edge_nodes', ['status' => 'paused'], 'id = ?', [$legacy]);

        $jobs = new JobQueue($db);
        $sys = new System(static fn () => null);
        $u = new EdgeUpdates($db, $jobs, $sys);
        $f = new EdgeFailover($db, $jobs, $sys);

        // A build too old to update itself has to be replaced once.
        $db->update('edge_nodes', ['status' => 'active'], 'id = ?', [$legacy]);
        assert_true(str_contains((string) EdgeUpdates::cannot($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$legacy])), 'replace it with a fresh build once'));
        assert_throws(ValidationException::class, fn () => $u->request($legacy, false));
        $db->update('edge_nodes', ['status' => 'paused'], 'id = ?', [$legacy]);

        $u->request($a, false, $t);
        assert_throws(ValidationException::class, fn () => $u->request($a, false, $t), 'not twice');
        $syncs = (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.dns_sync'");
        $log = $u->tick($t);
        assert_true(str_contains(implode("\n", $log), 'edge-a left DNS to be updated to newbuild1234'));
        assert_same(['edge-b'], array_column(EdgeFailover::serving($db), 'name'), 'out of DNS while it happens');
        assert_true((int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.dns_sync'") > $syncs, 'DNS follows');
        $node = fn (int $id) => $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$id]);
        assert_true(!isset((new EdgeConfig($db))->build($node($a), $t)['update']), 'nothing is sent until resolvers have let go');

        // The package is signed with the platform's key; only root can read the secret half.
        assert_same('0600', substr(sprintf('%o', fileperms("{$dir}/key/sign.key")), -4));
        $u->tick($t + 120);
        assert_same('draining', $node($a)['update_state']);
        $u->tick($t + 240);
        assert_same('updating', $node($a)['update_state']);
        $req = (new EdgeConfig($db))->build($node($a), $t + 250)['update'];
        assert_same('newbuild1234', $req['version']);
        $sig = base64_decode($req['signature'], true);
        assert_true(sodium_crypto_sign_verify_detached($sig, EdgeUpdates::message($req['version'], $req['sha256'], $req['signed_at']), base64_decode((string) EdgeUpdates::publicKey())), 'the edge checks this signature');
        assert_true(!isset((new EdgeConfig($db))->build($node($b), $t + 250)['update']), 'the other edge is left alone');

        // The edge downloads the package, signed like everything else it fetches.
        $get = static function (array $n, int $at) use ($db) {
            return (new EdgeApi($db))->handle('GET', '/edge/v1/build', [
                'x-wfw-node' => $n['name'], 'x-wfw-time' => (string) $at, 'x-wfw-signature' => Signature::sign((string) $n['node_key'], 'GET', '/edge/v1/build', $at, ''),
            ], '', $at);
        };
        $resp = $get($node($a), $t + 255);
        assert_same(200, $resp->status);
        assert_same($req['sha256'], hash('sha256', $resp->body));
        assert_same(404, $get($node($b), $t + 255)->status, 'only to the edge being updated');

        // It reports the new build: checking, then back into DNS once the fallback check reaches sites through it.
        edge_update_report($db, $a, $t + 300, 'newbuild1234', ['update' => ['id' => $req['id'], 'version' => 'newbuild1234', 'ok' => true]]);
        $u->tick($t + 300);
        assert_same('checking', $node($a)['update_state']);
        assert_same(['edge-b'], array_column(EdgeFailover::serving($db), 'name'), 'still out until it answers');
        $f->tick($t + 360);
        $log = $u->tick($t + 360);
        assert_true(str_contains(implode("\n", $log), 'edge-a is back in DNS'));
        assert_same(null, $node($a)['update_state']);
        assert_same('Updated to newbuild1234', $node($a)['update_message']);
        assert_same(['edge-a', 'edge-b'], array_column(EdgeFailover::serving($db), 'name'));
        assert_same(false, EdgeUpdates::outdated($node($a)));

        // A restart waits while the only other edge is down.
        $u->request($b, true, $t + 400);
        $db->update('edge_nodes', ['down_since' => gmdate('Y-m-d H:i:s', $t)], 'id = ?', [$a]);
        $u->tick($t + 400);
        assert_same('queued', $node($b)['update_state']);
        assert_true(str_contains((string) $node($b)['update_message'], 'no other edge server is serving'));
        $db->update('edge_nodes', ['down_since' => null], 'id = ?', [$a]);

        // An edge that undoes the update goes back into DNS on its old build, with an alert.
        $u->tick($t + 460);
        $u->tick($t + 460 + 240);
        $req = (new EdgeConfig($db))->build($node($b), $t + 710)['update'];
        assert_same(true, $req['reboot'], 'build and restart in one');
        edge_update_report($db, $b, $t + 720, 'oldbuild0000', ['update' => ['id' => $req['id'], 'version' => 'newbuild1234', 'ok' => false, 'error' => 'the new build stopped after starting; the previous one is back']]);
        $log = $u->tick($t + 720);
        assert_same('failed', $node($b)['update_state']);
        assert_true(str_contains((string) $node($b)['update_message'], 'previous one is back'));
        assert_same(['edge-a', 'edge-b'], array_column(EdgeFailover::serving($db), 'name'), 'back in DNS: it still runs its old build');
        $alerts = (new \ManageHost\Alerts\Alerts($db, static fn () => true))->conditions($t + 720);
        assert_true(in_array('edge.update_failed.edge-b', array_column($alerts, 'key'), true));
        $u->request($b, true, $t + 730);
        assert_same('queued', $node($b)['update_state'], 'it can be tried again straight away');
        $u->cancel($b);
        assert_same(null, $node($b)['update_state']);

        // A restart on its own: done once the edge reports a boot after the request.
        $u->request($b, true, $t + 800);
        $db->update('edge_nodes', ['version' => 'newbuild1234'], 'id = ?', [$b]);
        $u->tick($t + 800);
        $u->tick($t + 1040);
        assert_same('updating', $node($b)['update_state']);
        edge_update_report($db, $b, $t + 1060, 'newbuild1234');
        $u->tick($t + 1060);
        assert_same('updating', $node($b)['update_state'], 'it has been up all day: not restarted yet');
        (new EdgeReports($db))->receive($node($b), ['version' => 'newbuild1234', 'features' => ['self_update'], 'system' => ['uptime_seconds' => 30]], $t + 1100);
        $u->tick($t + 1100);
        assert_same('checking', $node($b)['update_state']);
        $f->tick($t + 1160);
        $u->tick($t + 1160);
        assert_same('Restarted', $node($b)['update_message']);
    } finally {
        EdgeFailover::$probe = null;
        Config::set($old);
        exec('rm -rf ' . escapeshellarg($dir));
    }
});

test('edge updates: automatic updates queue every edge that is behind, and one that never finishes goes back into DNS', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $old = Config::all();
    $dir = edge_update_setup();
    Config::set(array_replace_recursive(Config::all(), ['edge_firewall' => ['updates' => ['auto' => true, 'timeout_minutes' => 15]]]));
    try {
        $now = gmdate('Y-m-d H:i:s');
        $a = $db->insert('edge_nodes', ['name' => 'edge-a', 'ipv4' => '203.0.113.1', 'node_key' => str_repeat('a', 64), 'status' => 'active', 'last_seen_at' => $now, 'created_at' => $now]);
        $b = $db->insert('edge_nodes', ['name' => 'edge-b', 'ipv4' => '203.0.113.2', 'node_key' => str_repeat('b', 64), 'status' => 'active', 'last_seen_at' => $now, 'created_at' => $now]);
        $t = time();
        edge_update_report($db, $a, $t, 'oldbuild0000');
        edge_update_report($db, $b, $t, 'newbuild1234');
        $u = new EdgeUpdates($db, new JobQueue($db), new System(static fn () => null));
        $u->tick($t);
        $state = fn (int $id) => $db->scalar('SELECT update_state FROM edge_nodes WHERE id = ?', [$id]);
        assert_same('draining', $state($a));
        assert_same(null, $state($b), 'up to date and no restart needed');
        $u->tick($t + 240);
        assert_same('updating', $state($a));
        $u->tick($t + 240 + 16 * 60);
        assert_same('failed', $state($a));
        assert_true(str_contains((string) $db->scalar('SELECT update_message FROM edge_nodes WHERE id = ?', [$a]), "didn't finish within 15 minutes"));
        assert_same(['edge-a', 'edge-b'], array_column(EdgeFailover::serving($db), 'name'));
        $u->tick($t + 2000);
        assert_same('failed', $state($a), 'a failure isn\'t retried by itself');

        // A restart by itself at most once a day, however often the server says it needs one.
        $db->update('edge_nodes', ['update_state' => null, 'update_done_at' => gmdate('Y-m-d H:i:s', $t + 1900)], 'id = ?', [$b]);
        $db->update('edge_nodes', ['update_state' => null], 'id = ?', [$a]);
        $db->query("UPDATE edge_nodes SET status = 'retired' WHERE id = ?", [$a]);
        edge_update_report($db, $b, $t + 2000, 'newbuild1234', ['system' => ['uptime_seconds' => 60, 'reboot_required' => true]]);
        $u->tick($t + 2100);
        assert_same(null, $state($b), 'restarted an hour ago: not again');
        $u->tick($t + 1900 + 86400);
        assert_same('queued', $state($b), 'a day later it may');
    } finally {
        Config::set($old);
        exec('rm -rf ' . escapeshellarg($dir));
    }
});

test('edge updates: new edges get the update key even where the panel\'s pages can\'t read its directory', function () {
    $old = Config::all();
    $dir = edge_update_setup();
    try {
        mkdir("{$dir}/enrol", 0755, true);
        $pub = EdgeUpdates::ensureKey();
        assert_same($pub, trim((string) file_get_contents(EdgeUpdates::publicCopy())), 'a copy where the pages can read it');
        unlink("{$dir}/key/sign.pub"); // as the pages see it under open_basedir
        assert_same($pub, EdgeUpdates::publicKey());
        assert_true(!str_contains((string) file_get_contents(EdgeUpdates::publicCopy()), 'PRIVATE'), 'only the public half');
    } finally {
        Config::set($old);
        exec('rm -rf ' . escapeshellarg($dir));
    }
});
