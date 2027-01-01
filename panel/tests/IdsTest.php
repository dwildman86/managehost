<?php
declare(strict_types=1);

/**
 * ManageHost's Suricata signatures against recorded conversations. Runs where
 * Suricata is installed (every server; skipped elsewhere).
 */
function ids_run(string $kind, array $args): array
{
    static $dir = null;
    $templates = dirname(__DIR__, 2) . '/installer/templates/security';
    if ($dir === null) {
        $dir = sys_get_temp_dir() . '/mh-ids-test-' . bin2hex(random_bytes(3));
        mkdir("{$dir}/rules", 0700, true);
        copy("{$templates}/suricata-managehost.rules", "{$dir}/rules/managehost.rules");
        $yaml = strtr((string) file_get_contents("{$templates}/suricata-managehost.yaml"), ['{{HOME_NET}}' => '10.0.0.0/8', '{{INTERFACE}}' => 'lo', '/etc/managehost/ids' => "{$dir}/rules"]);
        file_put_contents("{$dir}/test.yaml", $yaml);
    }
    $pcap = "{$dir}/t.pcap";
    $cmd = array_merge(['python3', '-I', __DIR__ . '/fixtures/pcap.py', $pcap, $kind], array_map('strval', $args));
    exec(implode(' ', array_map('escapeshellarg', $cmd)) . ' 2>&1', $out, $code);
    if ($code !== 0) {
        throw new TestFailure('pcap: ' . implode("\n", $out));
    }
    @unlink("{$dir}/managehost-alerts.json");
    exec('suricata -c ' . escapeshellarg("{$dir}/test.yaml") . ' -r ' . escapeshellarg($pcap) . ' -l ' . escapeshellarg($dir) . ' -k none 2>&1', $out2, $code);
    if ($code !== 0) {
        throw new TestFailure('suricata: ' . implode("\n", array_slice($out2, -5)));
    }
    $sids = [];
    $GLOBALS['ids_last_eve'] = file("{$dir}/managehost-alerts.json", FILE_IGNORE_NEW_LINES) ?: [];
    foreach ($GLOBALS['ids_last_eve'] as $line) {
        $e = json_decode($line, true);
        if (($e['event_type'] ?? '') === 'alert') {
            $sids[] = (int) $e['alert']['signature_id'];
        }
    }
    sort($sids);
    return array_values(array_unique($sids));
}

function ids_http(string $ua, string $uri = '/'): string
{
    return bin2hex("GET {$uri} HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {$ua}\r\nAccept: */*\r\n\r\n");
}

test('ids: ManageHost\'s signatures fire on the attack tool\'s traffic and stay quiet on ordinary traffic', function () {
    exec('command -v suricata', $o, $code);
    if ($code !== 0) {
        echo "    (skipped: Suricata isn't installed here)\n";
        return;
    }
    $ok = bin2hex("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    $out = ['10.0.0.5', 40000, '93.184.216.34', 80];
    assert_same([9100001], ids_run('tcp', [...$out, ids_http('artex-enrich/1.0'), $ok]));
    assert_same([9100002], ids_run('tcp', [...$out, ids_http('norma/0.4'), $ok]));
    assert_same([9100003], ids_run('tcp', [...$out, ids_http('artex-selfupdate'), $ok]));
    assert_same([], ids_run('tcp', [...$out, ids_http('Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0'), $ok]), 'a browser');
    assert_same([], ids_run('tcp', ['93.184.216.34', 40000, '10.0.0.5', 80, ids_http('artex-enrich/1.0'), $ok]), 'visitors are the edge\'s job, not this');
    assert_same([9100015], ids_run('tcp', [...$out, ids_http('curl/8.5.0', '/x/install.sh'), $ok]));
    assert_same([], ids_run('tcp', [...$out, ids_http('curl/8.5.0', '/install.sh.html'), $ok]));

    $marker = "\u{3010}ARTEX \u{5e73}\u{53f0}\u{7ba1}\u{63a7}\u{00b7}\u{975e}\u{76ee}\u{6807}\u{9632}\u{5fa1}\u{3011}";
    $body = "<html><title>{$marker}</title></html>";
    assert_same([9100005], ids_run('tcp', ['93.184.216.34', 40000, '10.0.0.5', 80, ids_http('Mozilla/5.0'), bin2hex("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " . strlen($body) . "\r\n\r\n{$body}")]));

    // The redirector kit: its agent and helper scripts, the reverse tunnel's poll, its server name and routing header.
    assert_same([9100016], ids_run('tcp', [...$out, ids_http('artex-redirector-agent/1.0'), $ok]));
    assert_same([9100017], ids_run('tcp', [...$out, ids_http('artex-arsenal-kit/1.0'), $ok]));
    assert_same([9100018], ids_run('tcp', [...$out, ids_http('Python-urllib/3.12', '/agent/poll?name=redirector-1&timeout=25'), $ok]));
    assert_same([], ids_run('tcp', [...$out, ids_http('Python-urllib/3.12', '/api/agent/poll'), $ok]), 'an ordinary path with the same words');
    assert_same([9100019], ids_run('tcp', ['203.0.113.9', 50000, '10.0.0.5', 80, ids_http('curl/8.5.0', '/health'), bin2hex("HTTP/1.1 200 OK\r\nServer: artex-redirector/1.0 Python/3.12.3\r\nContent-Length: 2\r\n\r\nok")]));
    assert_same([9100020], ids_run('tcp', ['203.0.113.9', 50000, '10.0.0.5', 80, bin2hex("POST /mcp HTTP/1.1\r\nHost: x\r\nX-Redirector-Target: redirector-1\r\nContent-Length: 2\r\n\r\n{}"), $ok]));

    $web = bin2hex("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    assert_same([9100004], ids_run('tcp', ['203.0.113.9', 50000, '10.0.0.5', 8787, bin2hex("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), $web]));
    assert_same([9100021], ids_run('tcp', ['203.0.113.9', 50000, '10.0.0.5', 8791, bin2hex("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), $web]));

    $q = '';
    foreach (['mitm', 'it'] as $label) {
        $q .= chr(strlen($label)) . $label;
    }
    assert_same([9100007], ids_run('udp', ['10.0.0.5', 53000, '1.1.1.1', 53, bin2hex(pack('nnnnnn', 0x1234, 0x0100, 1, 0, 0, 0) . $q . "\0" . pack('nn', 1, 1))]));

    assert_same([9100010], ids_run('tcp', ['10.0.0.5', 40002, '198.51.100.9', 3333, bin2hex('{"id":1,"method":"mining.subscribe","params":["cpuminer/2.5"]}' . "\n")]));
    assert_same([9100012, 9100014], ids_run('tcp', ['10.0.0.5', 40003, '198.51.100.9', 4444, bin2hex("uid=33(www-data) gid=33(www-data) groups=33(www-data)\n")]));
    assert_same([], ids_run('tcp', ['10.0.0.5', 40004, '198.51.100.9', 443, bin2hex("\x16\x03\x01\x00\x05hello")]), 'ordinary outbound TLS');
});

test('ids: an alert becomes a network security event naming the far address, once an hour per pair', function () {
    exec('command -v suricata', $o, $code);
    if ($code !== 0) {
        echo "    (skipped: Suricata isn't installed here)\n";
        return;
    }
    ids_run('tcp', ['10.0.0.5', 40000, '93.184.216.34', 80, ids_http('artex-enrich/1.0', '/about'), bin2hex("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")]);
    $eve = json_decode((string) $GLOBALS['ids_last_eve'][0], true);
    [$kind, $severity, $summary, $detail, $key, $ip] = \ManageHost\Security\Ids::classify($eve);
    assert_same(['network', 'critical', '93.184.216.34'], [$kind, $severity, $ip]);
    assert_true(str_starts_with($summary, 'attack tool fetching pages from this server'), $summary);
    assert_true(str_contains($detail, '10.0.0.5:40000 → 93.184.216.34:80') && str_contains($detail, 'example.com/about') && str_contains($detail, 'artex-enrich/1.0'), $detail);
    assert_true(str_starts_with($key, 'ids:9100001:'), $key);
    $later = ['timestamp' => date('c', strtotime($eve['timestamp']) + 7200)] + $eve;
    assert_true(\ManageHost\Security\Ids::classify($later)[4] !== $key, 'a new event after an hour');
    assert_same($key, \ManageHost\Security\Ids::classify(['flow_id' => 1] + $eve)[4], 'the same hour: one event');
});

test('ids: only ManageHost\'s signatures and alerts are reported', function () {
    assert_same(null, \ManageHost\Security\Ids::classify(['event_type' => 'alert', 'alert' => ['signature_id' => 2100498, 'signature' => 'GPL ATTACK_RESPONSE id check returned root']]));
    assert_same(null, \ManageHost\Security\Ids::classify(['event_type' => 'http', 'http' => []]));
    $warn = \ManageHost\Security\Ids::classify(['event_type' => 'alert', 'src_ip' => '10.1.2.3', 'dest_ip' => '198.51.100.9', 'src_port' => 5, 'dest_port' => 6667, 'proto' => 'TCP', 'timestamp' => '2026-12-11T10:00:00.000000+0000',
        'alert' => ['signature_id' => 9100013, 'signature' => 'ManageHost: IRC from this server (botnet control)', 'metadata' => ['mh_severity' => ['warning']]]]);
    assert_same(['network', 'warning', 'IRC from this server (botnet control)', '198.51.100.9'], [$warn[0], $warn[1], $warn[2], $warn[5]]);
});

test('ids: the vulnerability scan connecting to our own servers\' odd ports is not an alert', function () {
    $eve = static fn (string $dst, int $sid, int $port) => ['event_type' => 'alert', 'src_ip' => '185.199.221.46', 'dest_ip' => $dst, 'src_port' => 44272, 'dest_port' => $port, 'proto' => 'TCP',
        'timestamp' => '2026-12-31T14:11:30.732671+0000', 'alert' => ['signature_id' => $sid, 'signature' => 'ManageHost: connection out to a port reverse shells use', 'severity' => 1, 'metadata' => ['mh_severity' => ['warning']]]];
    $own = ['185.44.254.34' => true, '77.72.7.86' => true];
    assert_same(null, \ManageHost\Security\Ids::classify($eve('185.44.254.34', 9100012, 31337), $own), 'our own edge: the scan');
    assert_same(null, \ManageHost\Security\Ids::classify($eve('77.72.7.86', 9100013, 6667), $own), 'our own email server: the scan');
    assert_true(\ManageHost\Security\Ids::classify($eve('203.0.113.9', 9100012, 31337), $own) !== null, 'anywhere else still alerts');
    assert_true(\ManageHost\Security\Ids::classify($eve('203.0.113.9', 9100013, 6667)) !== null, 'with no list, everything alerts');
    // Only the outbound-port rules: an attack tool's traffic to our own servers still counts.
    $other = $eve('185.44.254.34', 9100001, 443);
    assert_true(\ManageHost\Security\Ids::classify($other, $own) !== null);
});
