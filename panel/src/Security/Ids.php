<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;

/**
 * The network IDS on every server: Suricata with ManageHost's own
 * signatures (installer/templates/security/suricata-managehost.rules),
 * writing only its alerts. The sentinel turns each alert into a security
 * event; the same signature between the same two addresses is reported
 * once an hour.
 */
final class Ids
{
    public const EVE = '/var/log/suricata/managehost-alerts.json';
    public const SID_MIN = 9100001;
    public const SID_MAX = 9100999;

    public static function enabled(): bool
    {
        return (bool) Config::get('security.ids', true);
    }

    /**
     * One line of Suricata's eve log in, a security event out (pure; unit-tested).
     * @param array<string, mixed> $eve
     * @return array{string, string, string, string, string, ?string}|null kind, severity, summary, detail, key, outside address
     */
    public static function classify(array $eve): ?array
    {
        if (($eve['event_type'] ?? '') !== 'alert' || !is_array($eve['alert'] ?? null)) {
            return null;
        }
        $a = $eve['alert'];
        $sid = (int) ($a['signature_id'] ?? 0);
        if ($sid < self::SID_MIN || $sid > self::SID_MAX) {
            return null; // only ManageHost's own signatures are loaded; anything else isn't ours to judge
        }
        $severity = in_array('critical', (array) ($a['metadata']['mh_severity'] ?? []), true) ? 'critical' : 'warning';
        $src = (string) ($eve['src_ip'] ?? '');
        $dst = (string) ($eve['dest_ip'] ?? '');
        $summary = preg_replace('/^ManageHost: /', '', (string) ($a['signature'] ?? "signature {$sid}"));
        $proto = strtolower((string) ($eve['app_proto'] ?? $eve['proto'] ?? ''));
        $detail = sprintf('%s:%s → %s:%s%s', $src, $eve['src_port'] ?? '?', $dst, $eve['dest_port'] ?? '?', $proto !== '' && $proto !== 'failed' ? " ({$proto})" : '');
        if (isset($eve['http']['hostname']) || isset($eve['http']['url'])) {
            $detail .= ': ' . mb_substr((string) ($eve['http']['http_method'] ?? '') . ' ' . ($eve['http']['hostname'] ?? '') . ($eve['http']['url'] ?? ''), 0, 300);
            if (isset($eve['http']['http_user_agent'])) {
                $detail .= ' (' . mb_substr((string) $eve['http']['http_user_agent'], 0, 120) . ')';
            }
        } elseif (isset($eve['dns']['rrname'])) {
            $detail .= ': ' . mb_substr((string) $eve['dns']['rrname'], 0, 200);
        }
        $at = strtotime((string) ($eve['timestamp'] ?? '')) ?: time();
        // The address that isn't ours, for the event (the edge bans it if a person decides to).
        $outside = self::isPrivate($src) ? $dst : $src;
        $key = 'ids:' . $sid . ':' . hash('crc32b', "{$src}>{$dst}") . ':' . intdiv($at, 3600);
        return ['network', $severity, mb_substr((string) $summary, 0, 255), $detail, $key, filter_var($outside, FILTER_VALIDATE_IP) ? $outside : null];
    }

    private static function isPrivate(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }
}
