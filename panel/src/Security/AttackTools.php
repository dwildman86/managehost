<?php
declare(strict_types=1);

namespace ManageHost\Security;

/**
 * Signs that an AI attack agent's tooling runs on this server (daily host
 * scan): its intercepting proxy listening (ports 8787/8788 by default), a
 * mitmproxy certificate authority on disk, or processes sent through a proxy
 * with that authority trusted. Whether an intruder or a customer brought it,
 * attacks launched from our servers are ours to stop.
 */
final class AttackTools
{
    public const PORTS = [8787, 8788];

    /**
     * @param string $listeners output of `ss -Hltnp`
     * @param list<string> $caFiles mitmproxy CA files found
     * @param array<int, string> $environs pid => /proc/<pid>/environ (NUL-separated)
     * @return list<string> findings, in words
     */
    public static function findings(string $listeners, array $caFiles, array $environs): array
    {
        $out = [];
        foreach (explode("\n", $listeners) as $line) {
            $cols = preg_split('/\s+/', trim($line)) ?: [];
            $local = $cols[3] ?? '';
            if (preg_match('/:(\d+)$/', $local, $m) && in_array((int) $m[1], self::PORTS, true)) {
                $proc = preg_match('/users:\(\("([^"]+)",pid=(\d+)/', $line, $p) ? " by {$p[1]} (pid {$p[2]})" : '';
                $out[] = "something listens on port {$m[1]}{$proc}, the default port of an attack agent's proxy";
            }
        }
        foreach ($caFiles as $f) {
            $out[] = "a mitmproxy certificate authority is on disk: {$f}";
        }
        foreach ($environs as $pid => $env) {
            $vars = [];
            foreach (explode("\0", $env) as $kv) {
                if (str_contains($kv, '=')) {
                    [$k, $v] = explode('=', $kv, 2);
                    $vars[strtoupper($k)] = $v;
                }
            }
            $proxy = $vars['HTTPS_PROXY'] ?? $vars['HTTP_PROXY'] ?? $vars['ALL_PROXY'] ?? null;
            $ca = '';
            foreach (['SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS', 'CURL_CA_BUNDLE'] as $k) {
                $ca .= ' ' . ($vars[$k] ?? '');
            }
            if ($proxy !== null && stripos($ca, 'mitmproxy') !== false) {
                $out[] = "process {$pid} sends its traffic through {$proxy} and trusts a mitmproxy certificate";
            } elseif ($proxy !== null && preg_match('/:(8787|8788)\b/', $proxy)) {
                $out[] = "process {$pid} sends its traffic through {$proxy}, an attack agent's default proxy port";
            }
        }
        return $out;
    }

    /** @return list<string> */
    public static function scan(\ManageHost\Provisioning\System $system): array
    {
        [$code, $listeners] = $system->run(['ss', '-Hltnp'], false);
        $listeners = $code === 0 ? $listeners : '';
        $ca = [];
        foreach (array_merge(['/root'], glob('/home/*') ?: [], glob(\ManageHost\Provisioning\Paths::sitesRoot() . '/*') ?: [], glob('/tmp/*') ?: []) as $home) {
            foreach (glob("{$home}/.mitmproxy/mitmproxy-ca*.pem") ?: [] as $f) {
                $ca[] = $f;
            }
        }
        $environs = [];
        foreach (glob('/proc/[0-9]*/environ') ?: [] as $f) {
            $env = @file_get_contents($f);
            if ($env !== false && stripos($env, 'PROXY=') !== false) {
                $environs[(int) basename(dirname($f))] = $env;
            }
        }
        return self::findings($listeners, $ca, $environs);
    }
}
