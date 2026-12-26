<?php
declare(strict_types=1);

namespace ManageHost\Security;

/**
 * The Tor network's exit addresses, from the Tor Project's own list, for the
 * WILDYE firewall's "Tor: challenge or block" (Cloudflare marks them itself).
 * Fetched every six hours into the geo directory.
 */
final class TorExits
{
    public const SOURCE = 'https://check.torproject.org/torbulkexitlist';
    /** @var (\Closure(string): ?string)|null fetches a URL (tests) */
    public static ?\Closure $fetch = null;

    public static function file(): ?string
    {
        $f = GeoIp::dir() . '/tor.txt';
        return is_file($f) ? $f : null;
    }

    /** @return int|null the number of exits now in use, or null when nothing changed */
    public static function updateIfDue(?int $now = null): ?int
    {
        $now ??= time();
        $f = GeoIp::dir() . '/tor.txt';
        $tried = GeoIp::dir() . '/tor.tried';
        if (is_file($f) && $now - (int) filemtime($f) < 6 * 3600 || $now - (int) @file_get_contents($tried) < 3600) {
            return null;
        }
        if (!is_dir(GeoIp::dir()) && !@mkdir(GeoIp::dir(), 0755, true)) {
            return null;
        }
        @file_put_contents($tried, (string) $now);
        $body = (self::$fetch ?? self::download(...))(self::SOURCE);
        $ips = [];
        foreach (preg_split('/\R/', (string) $body) as $line) {
            $line = trim($line);
            if ($line !== '' && filter_var($line, FILTER_VALIDATE_IP)) {
                $ips[$line] = true;
            }
        }
        if (count($ips) < 100) {
            throw new \RuntimeException('Tor exit list: ' . ($body === null ? 'could not be fetched' : 'too few addresses (' . count($ips) . ')'));
        }
        $ips = array_keys($ips);
        sort($ips);
        $tmp = $f . '.' . getmypid();
        file_put_contents($tmp, implode("\n", $ips) . "\n");
        rename($tmp, $f);
        touch($f, $now);
        return count($ips);
    }

    private static function download(string $url): ?string
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60, CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_HTTPHEADER => ['User-Agent: ManageHost'], CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        ]);
        $out = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $out === false || $code !== 200 ? null : (string) $out;
    }
}
