<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Edge\EdgeReports;
use ManageHost\Edge\EdgeRollout;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/** The edge switch job, as if it had run to the end. */
function ero_switched(\ManageHost\Core\Database $db, int $siteId): void
{
    $to = $db->scalar('SELECT edge_target FROM sites WHERE id = ?', [$siteId]);
    $db->update('sites', ['edge' => $to, 'edge_target' => null], 'id = ?', [$siteId]);
}

test('edge roll-out: one site at a time, monitor mode first, rolled back on failures, promoted after review', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $saved = Config::all();
    $answers = [];
    EdgeRollout::$probe = static function (string $domain, string $ip) use (&$answers): array {
        return $answers["{$domain}@{$ip}"] ?? $answers[$domain] ?? [200, ''];
    };
    try {
        Config::set(array_replace_recursive($saved, ['katapult' => ['api_token' => 'test', 'organization' => 'org'], 'edge_firewall' => ['rollout_monitor_hours' => 2, 'rollout_check_minutes' => 5, 'rollout_fail_after' => 3, 'rollout_auto_promote' => false]]));
        $a = wfw_site($db, 'a.example', 'cloudflare');
        $b = wfw_site($db, 'b.example', 'cloudflare');
        $c = wfw_site($db, 'c.example', 'cloudflare');
        $katapult = wfw_site($db, 'k.example', 'direct');
        $jobs = new JobQueue($db);
        $r = new EdgeRollout($db, $jobs, new System(static fn () => null));

        // Who can join.
        assert_true(str_contains((string) $r->ineligible($db->first('SELECT * FROM sites WHERE id = ?', [$katapult['site']])), 'already on'));
        $db->update('zones', ['dns_provider' => 'katapult'], 'id = ?', [$c['zone']]);
        assert_true(str_contains((string) $r->ineligible($db->first('SELECT * FROM sites WHERE id = ?', [$c['site']])), 'DNS'));
        $db->update('zones', ['dns_provider' => 'cloudflare'], 'id = ?', [$c['zone']]);
        assert_throws(ValidationException::class, fn () => $r->queue([$katapult['site']], null));
        assert_same(3, $r->queue([$a['site'], $b['site'], $c['site'], $katapult['site']], 1));
        assert_true(str_contains((string) $r->ineligible($db->first('SELECT * FROM sites WHERE id = ?', [$a['site']])), 'roll-out already'));

        // No edge server in service: nothing starts.
        $t = time();
        assert_same([], $r->tick($t));
        [$node] = (new EdgeNodes($db))->add('edge-1', '203.0.113.10');
        [$node2] = (new EdgeNodes($db))->add('edge-2', '203.0.113.11');
        $db->update('edge_nodes', ['status' => 'active'], '1 = 1');

        // Paused: nothing starts either.
        $r->pause(true);
        assert_same([], $r->tick($t));
        $r->pause(false);

        // A is checked through Cloudflare, then switches in monitor mode. B waits.
        $log = $r->tick($t);
        assert_true(str_contains(implode("\n", $log), 'a.example: switching'), implode("\n", $log));
        $siteA = $db->first('SELECT * FROM sites WHERE id = ?', [$a['site']]);
        assert_same('wildye', $siteA['edge_target']);
        assert_same('monitor', $siteA['edge_mode']);
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.edge_switch' AND site_id = ?", [$a['site']]));
        assert_same('queued', $db->scalar('SELECT status FROM edge_rollouts WHERE site_id = ?', [$b['site']]));
        $r->tick($t + 60);
        assert_same('queued', $db->scalar('SELECT status FROM edge_rollouts WHERE site_id = ?', [$b['site']]), 'only one at a time');

        // The switch finishes: A is watched through both edges.
        ero_switched($db, $a['site']);
        $r->tick($t + 120);
        assert_same('monitoring', $db->scalar('SELECT status FROM edge_rollouts WHERE site_id = ?', [$a['site']]));
        $r->tick($t + 180);
        $ra = $db->first('SELECT * FROM edge_rollouts WHERE site_id = ?', [$a['site']]);
        assert_same(1, (int) $ra['checks_ok']);
        assert_same('Every edge server answered', $ra['last_check']);

        // What the edge would have stopped is kept apart from what it stopped.
        $nodeRow = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]);
        (new EdgeReports($db))->receive($nodeRow, ['events' => [
            ['verdict' => 'logged', 'site_id' => $a['site'], 'ip' => '192.0.2.9', 'rule' => 'WFW-SQLI', 'reason' => 'monitor: would have block', 'method' => 'GET', 'uri' => '/?id=1%27', 'at' => gmdate('Y-m-d\TH:i:s\Z', $t + 200)],
            ['verdict' => 'logged', 'site_id' => $a['site'], 'ip' => 'not-an-ip'],
        ]], $t + 200);
        assert_same(1, (int) $db->scalar('SELECT COUNT(*) FROM edge_monitor WHERE site_id = ?', [$a['site']]));
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM edge_pending WHERE site_id = ?', [$a['site']]));

        // The monitor period ends: ready, not promoted (auto-promote is off).
        $log = $r->tick($t + 2 * 3600 + 400);
        $ra = $db->first('SELECT * FROM edge_rollouts WHERE site_id = ?', [$a['site']]);
        assert_same('ready', $ra['status']);
        assert_true(str_contains((string) $ra['message'], '1 request(s) would have been stopped'), (string) $ra['message']);
        assert_same('monitor', $db->scalar('SELECT edge_mode FROM sites WHERE id = ?', [$a['site']]));

        // Ready isn't "moving": B starts in the same tick (its Cloudflare check passes).
        assert_true(str_contains(implode("\n", $log), 'b.example: switching'), implode("\n", $log));

        // A can't have its DNS moved while Cloudflare is its way back.
        assert_true(str_contains((string) \ManageHost\Dns\DnsMove::blockedIn($db, $db->first('SELECT * FROM zones WHERE id = ?', [$a['zone']]), 'katapult'), 'roll-out page'));
        $r->promote((int) $ra['id'], 1);
        assert_same('normal', $db->scalar('SELECT edge_mode FROM sites WHERE id = ?', [$a['site']]));
        assert_same('done', $db->scalar('SELECT status FROM edge_rollouts WHERE id = ?', [$ra['id']]));

        // B fails through one edge three checks in a row: back to Cloudflare.
        ero_switched($db, $b['site']);
        $t2 = $t + 3 * 3600;
        $r->tick($t2);
        $answers['b.example@203.0.113.11'] = [502, ''];
        $r->tick($t2 + 300);
        $r->tick($t2 + 600);
        assert_same('monitoring', $db->scalar('SELECT status FROM edge_rollouts WHERE site_id = ?', [$b['site']]), 'two failures: still watched');
        $answers['b.example@203.0.113.11'] = [0, 'Connection timed out'];
        $log = $r->tick($t2 + 900);
        assert_true(str_contains(implode("\n", $log), 'b.example: rolled back'), implode("\n", $log));
        $rb = $db->first('SELECT * FROM edge_rollouts WHERE site_id = ?', [$b['site']]);
        assert_same('rolled_back', $rb['status']);
        assert_true(str_contains((string) $rb['message'], 'edge-2: no answer') || str_contains((string) $rb['message'], 'edge-2: Connection timed out'), (string) $rb['message']);
        $siteB = $db->first('SELECT * FROM sites WHERE id = ?', [$b['site']]);
        assert_same('cloudflare', $siteB['edge_target']);
        assert_same('normal', $siteB['edge_mode']);
        $alerts = (new \ManageHost\Alerts\Alerts($db))->conditions($t2 + 900);
        assert_true(in_array("edge.rollout.{$rb['id']}", array_column($alerts, 'key'), true), 'admins are told');

        // C waits until B's switch back has finished, then is refused: failing through Cloudflare already.
        $r->tick($t2 + 960);
        assert_same('queued', $db->scalar('SELECT status FROM edge_rollouts WHERE site_id = ?', [$c['site']]));
        ero_switched($db, $b['site']);
        $answers['c.example'] = [503, ''];
        $r->tick($t2 + 1020);
        $rc = $db->first('SELECT * FROM edge_rollouts WHERE site_id = ?', [$c['site']]);
        assert_same('failed', $rc['status']);
        assert_true(str_contains((string) $rc['message'], 'HTTP 503'), (string) $rc['message']);
        assert_same('cloudflare', $db->scalar('SELECT edge FROM sites WHERE id = ?', [$c['site']]));
        assert_same(null, $db->scalar('SELECT edge_target FROM sites WHERE id = ?', [$c['site']]));

        // Added again once fixed; a clean period with auto-promote on finishes it.
        unset($answers['c.example']);
        Config::set(array_replace_recursive($saved, ['edge_firewall' => ['rollout_monitor_hours' => 1, 'rollout_auto_promote' => true]]));
        $r->queue([$c['site']], 1);
        $t3 = $t2 + 2000;
        $r->tick($t3);
        ero_switched($db, $c['site']);
        $r->tick($t3 + 60);
        $r->tick($t3 + 400);
        $log = $r->tick($t3 + 3700);
        assert_true(str_contains(implode("\n", $log), 'c.example: promoted'), implode("\n", $log));
        assert_same('normal', $db->scalar('SELECT edge_mode FROM sites WHERE id = ?', [$c['site']]));

        // A switch that stops is reported, and the site keeps blocking as before.
        $d = wfw_site($db, 'd.example', 'cloudflare');
        $r->queue([$d['site']], 1);
        $r->tick($t3 + 4000);
        $db->update('sites', ['edge_target' => null, 'edge_message' => 'The certificate could not be issued'], 'id = ?', [$d['site']]);
        $r->tick($t3 + 4060);
        $rd = $db->first('SELECT * FROM edge_rollouts WHERE site_id = ?', [$d['site']]);
        assert_same('failed', $rd['status']);
        assert_true(str_contains((string) $rd['message'], 'certificate'), (string) $rd['message']);
        assert_same('normal', $db->scalar('SELECT edge_mode FROM sites WHERE id = ?', [$d['site']]));

        // Removing: queued entries go; one being watched must be rolled back or finished.
        $e = wfw_site($db, 'e.example', 'cloudflare');
        $r->queue([$e['site']], 1);
        $re = (int) $db->scalar('SELECT id FROM edge_rollouts WHERE site_id = ?', [$e['site']]);
        $r->remove($re);
        assert_same('cancelled', $db->scalar('SELECT status FROM edge_rollouts WHERE id = ?', [$re]));
        assert_throws(ValidationException::class, fn () => $r->promote($re, 1));
        assert_throws(ValidationException::class, fn () => $r->rollback($re, 'x', 1));

        // Monitor hits older than 30 days go.
        (new EdgeReports($db))->tick(null, $t + 31 * 86400);
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM edge_monitor'));
    } finally {
        EdgeRollout::$probe = null;
        Config::set($saved);
    }
});
