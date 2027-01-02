<?php
declare(strict_types=1);

use ManageHost\Reports\Noc;

test('noc: the response clock runs by severity, and stops once someone takes the alert', function () {
    assert_same(['clock' => 'ok', 'left' => 600], Noc::clock('critical', 300, false));
    assert_same('due', Noc::clock('critical', 450, false)['clock'], 'past half of 15 minutes');
    assert_same(['clock' => 'late', 'left' => -100], Noc::clock('critical', 1000, false));
    assert_same('ok', Noc::clock('warning', 3600, false)['clock'], 'a warning has 4 hours');
    assert_same('taken', Noc::clock('critical', 5000, true)['clock']);
});

test('noc: the headline puts untaken critical and late alerts first, then failing checks', function () {
    $i = static fn (string $sev, ?string $by, string $clock) => ['severity' => $sev, 'acked_by' => $by, 'clock' => $clock];
    $ok = ['cells' => ['reach' => ['state' => 'ok', 'note' => '']]];
    $bad = ['cells' => ['reach' => ['state' => 'fail', 'note' => 'offline']]];
    assert_same('critical', Noc::status(['incidents' => ['list' => [$i('critical', null, 'ok')]], 'matrix' => [$ok]])['level']);
    assert_same('1 failing check in the service matrix', Noc::status(['incidents' => ['list' => []], 'matrix' => [$bad]])['headline']);
    assert_same('1 alert waiting to be taken', Noc::status(['incidents' => ['list' => [$i('warning', null, 'ok')]], 'matrix' => [$ok]])['headline']);
    assert_same('Every open alert is being handled', Noc::status(['incidents' => ['list' => [$i('critical', 'Dee', 'taken')]], 'matrix' => [$ok]])['headline']);
    assert_same(['level' => 'ok', 'headline' => 'Nothing to handle'], Noc::status(['incidents' => ['list' => []], 'matrix' => []]));
});

test('noc: each kind of server gets its matrix row from what it reports', function () {
    $now = strtotime('2027-01-02 12:00:00 UTC');
    $seen = gmdate('Y-m-d H:i:s', $now - 30);
    $web = Noc::row(['id' => 1, 'name' => 'control', 'kind' => 'web', 'role' => 'control', 'status' => 'active', 'last_seen_at' => $seen,
        'host_checks' => json_encode(['firewall' => 'yes', 'firewall_default' => 'yes', 'fail2ban' => 'yes', 'ids' => 'no', 'time_sync' => 'yes']),
        'resources' => json_encode(['failed' => ['php8.3-fpm.service']]), 'security_updates' => 3, 'reboot_required' => 1], $now);
    assert_same('control', $web['kind']);
    assert_same('ok', $web['cells']['reach']['state']);
    assert_same(['state' => 'fail', 'note' => 'php8.3-fpm.service'], $web['cells']['services']);
    assert_same('ok', $web['cells']['firewall']['state']);
    assert_same('warn', $web['cells']['ids']['state']);
    assert_same('3 waiting · reboot needed', $web['cells']['patches']['note']);

    $edge = Noc::row(['id' => 2, 'name' => 'edge-lon-5', 'kind' => 'edge', 'role' => 'node', 'status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now - 400),
        'edge_status' => json_encode(['services' => ['wildye-firewall' => 'active', 'nftables' => 'failed'], 'rules' => false]), 'resources' => null], $now);
    assert_same('fail', $edge['cells']['reach']['state'], 'silent for over five minutes');
    assert_same('nftables (failed)', $edge['cells']['services']['note']);
    assert_same('edge rules missing', $edge['cells']['firewall']['note']);
    assert_same('na', $edge['cells']['ids']['state'], 'edges don\'t run Suricata');

    $mail = Noc::row(['id' => 3, 'name' => 'mail1', 'kind' => 'email', 'role' => 'node', 'status' => 'active', 'last_seen_at' => $seen,
        'email_status' => json_encode(['health' => ['ok' => false], 'services' => ['emailparser' => 'active'], 'firewall' => ['active' => true]])], $now);
    assert_same('fail', $mail['cells']['services']['state']);
    assert_true(str_contains($mail['cells']['services']['note'], 'GhostParse health'));
    assert_same('ufw on', $mail['cells']['firewall']['note']);

    $isolated = Noc::row(['id' => 4, 'name' => 'node2', 'kind' => 'web', 'role' => 'node', 'status' => 'active', 'last_seen_at' => $seen, 'isolated_at' => $seen], $now);
    assert_same(['state' => 'fail', 'note' => 'isolated'], $isolated['cells']['reach']);
    assert_same('na', $isolated['cells']['services']['state'], 'nothing reported yet');
});

test('noc: taking an alert stops its reminders; the same condition again starts untaken', function () {
    $src = (string) file_get_contents(dirname(__DIR__) . '/src/Alerts/Alerts.php');
    assert_true(str_contains($src, "one_shot = 0 AND acked_at IS NULL AND last_notified_at IS NOT NULL"), 'reminders skip taken alerts');
    assert_true(str_contains($src, "'acked_by' => null, 'acked_at' => null, 'ack_note' => null,"), 'a reopened alert is untaken');
    $routes = (string) file_get_contents(dirname(__DIR__) . '/src/Core/App.php');
    assert_true(str_contains($routes, "\$r->post('/hud/noc/alerts/{id}/take', [Controllers\\HudController::class, 'take'], \$admin);"), 'admins only, POST (CSRF checked)');
});

test('noc: network counters add up the physical interfaces only, and rates survive a counter reset', function () {
    $dev = "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
        . "    lo: 999999 99 0 0 0 0 0 0 999999 99 0 0 0 0 0 0\n"
        . "  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
        . "  eth1: 500 5 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n"
        . "docker0: 777 7 0 0 0 0 0 0 777 7 0 0 0 0 0 0\n"
        . "vethab12: 777 7 0 0 0 0 0 0 777 7 0 0 0 0 0 0\n";
    $c = \ManageHost\Provisioning\Health::netCounters($dev);
    assert_same(['rx_bytes' => 1500, 'tx_bytes' => 2100, 'rx_packets' => 15, 'tx_packets' => 21], $c);
    assert_same(null, \ManageHost\Provisioning\Health::netCounters("Inter-|\n face |\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n"));
    $later = ['rx_bytes' => 1500 + 125_000_000 * 60, 'tx_bytes' => 2100 + 12_500_000 * 60, 'rx_packets' => 15 + 600, 'tx_packets' => 21 + 60];
    assert_same(['rx_bps' => 1_000_000_000, 'tx_bps' => 100_000_000, 'rx_pps' => 10, 'tx_pps' => 1], \ManageHost\Provisioning\Health::netRates($c, $later, 60.0));
    assert_same(null, \ManageHost\Provisioning\Health::netRates($later, $c, 60.0), 'after a reboot the counters start again');
});

test('noc: the traffic panel lines up minutes, sums the platform, and flags a server far above its usual', function () {
    $now = strtotime('2027-01-02 12:00:30 UTC');
    $end = strtotime('2027-01-02 12:00:00 UTC');
    $rows = [];
    for ($i = 0; $i < 60; $i++) {
        $t = $end - (59 - $i) * 60;
        $rows[] = ['server_id' => 1, 't' => $t, 'rx_bps' => 10_000_000, 'tx_bps' => 40_000_000, 'rx_pps' => 900, 'tx_pps' => 1100];
        if ($i % 2 === 0) {
            $rows[] = ['server_id' => 2, 't' => $t, 'rx_bps' => 1_000_000, 'tx_bps' => $i === 58 ? 90_000_000 : 2_000_000, 'rx_pps' => 10, 'tx_pps' => 20];
        }
    }
    $servers = [1 => ['name' => 'control', 'kind' => 'control'], 2 => ['name' => 'edge-lon-5', 'kind' => 'edge'], 3 => ['name' => 'mail1', 'kind' => 'email']];
    $n = \ManageHost\Reports\Noc::traffic($rows, [1 => ['rx' => 9e6, 'tx' => 38e6], 2 => ['rx' => 1e6, 'tx' => 2e6]], $servers, $now);
    assert_same(60, count($n['in']));
    assert_same(11_000_000, $n['in'][58], 'both servers that minute');
    assert_same(10_000_000, $n['in'][59], 'only control reported the current minute');
    assert_same(10_000_000, $n['now_in']);
    [$control, $edge, $mail] = $n['servers'];
    assert_same(40_000_000, $control['out']);
    assert_same(null, $control['unusual'], 'busy, but its usual');
    assert_same(90_000_000, $edge['out'], 'the edge\'s latest minute within the last three');
    assert_same('Out 45× usual', $edge['unusual']);
    assert_same(null, $edge['series_in'][59], 'a minute it didn\'t report stays a gap');
    assert_same(null, $mail['in'], 'not reporting yet');
    $status = \ManageHost\Reports\Noc::status(['incidents' => ['list' => []], 'matrix' => [], 'network' => $n]);
    assert_same(['level' => 'warning', 'headline' => 'Unusual traffic on edge-lon-5: Out 45× usual'], $status);
});
