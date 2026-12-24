<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;

/**
 * Which country an address is in, from DB-IP's free country database
 * ("IP Geolocation by DB-IP", CC BY 4.0, https://db-ip.com). Used by the
 * threat map for what our own servers blocked; Cloudflare already gives the
 * country of what its edge blocked.
 *
 * A copy ships in resources/geoip; the control server fetches the new one
 * each month (DB-IP publishes at the start of the month). The file is our
 * own compact form of their CSV (build()):
 *   "MHGEO2", uint32 IPv4 count, uint32 IPv6 count,
 *   IPv4 ranges: uint32 first address + 2-letter country,
 *   IPv6 ranges: uint64 first /64 + 2-letter country,
 * contiguous and sorted, so a lookup is a binary search with ~20 reads.
 */
final class GeoIp
{
    public const SOURCE = 'https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz';
    public const ATTRIBUTION = 'IP Geolocation by DB-IP';
    public const ATTRIBUTION_URL = 'https://db-ip.com';
    private const MAGIC = 'MHGEO2';
    private const HEADER = 14;

    /** @var array{0: resource, 1: int, 2: int}|null */
    private static ?array $open = null;
    private static string $openPath = '';
    /** @var array<string, ?string> */
    private static array $memo = [];

    /** The country (ISO 3166 two letters) of an address, or null for private, reserved and unknown ones. */
    public static function country(string $ip): ?string
    {
        if (array_key_exists($ip, self::$memo)) {
            return self::$memo[$ip];
        }
        if (count(self::$memo) > 50000) {
            self::$memo = [];
        }
        return self::$memo[$ip] = self::lookup($ip);
    }

    private static function lookup(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return null;
        }
        $bin = @inet_pton($ip);
        $db = self::handle();
        if ($bin === false || $db === null) {
            return null;
        }
        [$fh, $n4, $n6] = $db;
        if (strlen($bin) === 4) {
            $key = unpack('N', $bin)[1];
            return self::search($fh, self::HEADER, $n4, 4, $key);
        }
        if (str_starts_with($bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff")) {      // ::ffff:1.2.3.4
            return self::search($fh, self::HEADER, $n4, 4, unpack('N', substr($bin, 12))[1]);
        }
        return self::search($fh, self::HEADER + $n4 * 6, $n6, 8, substr($bin, 0, 8));
    }

    /** @param resource $fh @param int|string $key */
    private static function search($fh, int $base, int $count, int $width, int|string $key): ?string
    {
        $lo = 0;
        $hi = $count - 1;
        $found = -1;
        $size = $width + 2;
        while ($lo <= $hi) {
            $mid = ($lo + $hi) >> 1;
            fseek($fh, $base + $mid * $size);
            $start = (string) fread($fh, $width);
            $cmp = $width === 4 ? (unpack('N', $start)[1] <=> $key) : strcmp($start, (string) $key);
            if ($cmp <= 0) {
                $found = $mid;
                $lo = $mid + 1;
            } else {
                $hi = $mid - 1;
            }
        }
        if ($found < 0) {
            return null;
        }
        fseek($fh, $base + $found * $size + $width);
        $cc = (string) fread($fh, 2);
        return preg_match('/^[A-Z]{2}$/', $cc) && $cc !== 'ZZ' ? $cc : null;
    }

    /** @return array{0: resource, 1: int, 2: int}|null */
    private static function handle(): ?array
    {
        $path = self::file();
        if ($path === null) {
            return null;
        }
        if (self::$open !== null && self::$openPath === $path) {
            return self::$open;
        }
        $fh = @fopen($path, 'rb');
        $head = $fh ? (string) fread($fh, self::HEADER) : '';
        if (!$fh || !str_starts_with($head, self::MAGIC)) {
            return null;
        }
        ['a' => $n4, 'b' => $n6] = unpack('Na/Nb', substr($head, 6));
        self::$openPath = $path;
        return self::$open = [$fh, (int) $n4, (int) $n6];
    }

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.geoip', '/var/lib/managehost-state/geoip'), '/');
    }

    public static function bundled(): string
    {
        return dirname(__DIR__, 2) . '/resources/geoip/country.bin.gz';
    }

    /** The database in use: the monthly one, or the bundled copy unpacked. */
    public static function file(): ?string
    {
        $live = self::dir() . '/country.bin';
        if (is_file($live)) {
            return $live;
        }
        $copy = self::dir() . '/country-bundled.bin';
        if (!is_file($copy) || filemtime($copy) < filemtime(self::bundled())) {
            if (!is_file(self::bundled()) || (!is_dir(self::dir()) && !@mkdir(self::dir(), 0755, true))) {
                return null;
            }
            $data = @gzdecode((string) file_get_contents(self::bundled()));
            if (!is_string($data) || !str_starts_with($data, self::MAGIC)) {
                return null;
            }
            $tmp = $copy . '.' . getmypid();
            if (@file_put_contents($tmp, $data) === false || !@rename($tmp, $copy)) {
                @unlink($tmp);
                return null;
            }
        }
        return $copy;
    }

    /** What's in use, for the page: the month and where it came from. @return array{month: ?string, source: string} */
    public static function status(): array
    {
        $meta = json_decode((string) @file_get_contents(self::dir() . '/country.json'), true);
        if (is_file(self::dir() . '/country.bin') && is_array($meta)) {
            return ['month' => (string) ($meta['month'] ?? ''), 'source' => 'monthly'];
        }
        return ['month' => trim((string) @file_get_contents(dirname(__DIR__, 2) . '/resources/geoip/MONTH')) ?: null, 'source' => 'bundled'];
    }

    /**
     * Fetches this month's database (or last month's, early in a month) when the one in use is older.
     * Tries at most once a day. Returns the month now in use, or null when nothing changed.
     */
    public static function updateIfDue(?int $now = null): ?string
    {
        $now ??= time();
        $metaFile = self::dir() . '/country.json';
        $meta = json_decode((string) @file_get_contents($metaFile), true);
        $meta = is_array($meta) ? $meta : [];
        $have = (string) ($meta['month'] ?? self::status()['month'] ?? '');
        if ($have === gmdate('Y-m', $now) || $now - (int) ($meta['tried'] ?? 0) < 86400) {
            return null;
        }
        if (!is_dir(self::dir()) && !@mkdir(self::dir(), 0755, true)) {
            return null;
        }
        if (($limit = (string) ini_get('memory_limit')) !== '-1' && (int) $limit > 0 && (int) $limit < 256 && preg_match('/^\d+M$/i', $limit)) {
            @ini_set('memory_limit', '256M');   // build() holds the CSV (about 30 MB) and its ranges
        }
        $meta['tried'] = $now;
        @file_put_contents($metaFile, json_encode($meta));
        foreach ([gmdate('Y-m', $now), gmdate('Y-m', strtotime(gmdate('Y-m-01', $now) . ' -1 month'))] as $month) {
            if ($have !== '' && strcmp($month, $have) <= 0) {
                break;
            }
            $gz = self::download(sprintf(self::SOURCE, $month));
            if ($gz === null) {
                continue;
            }
            $tmp = self::dir() . '/country.bin.' . getmypid();
            try {
                $counts = self::build($gz, $tmp);
                if ($counts[0] < 100000 || $counts[1] < 50000) {
                    throw new \RuntimeException('the file looks incomplete');
                }
                rename($tmp, self::dir() . '/country.bin');
            } catch (\Throwable $e) {
                @unlink($tmp);
                throw new \RuntimeException("country database {$month}: " . $e->getMessage());
            }
            self::$open = null;
            self::$memo = [];
            file_put_contents($metaFile, json_encode(['month' => $month, 'tried' => $now, 'v4' => $counts[0], 'v6' => $counts[1]]));
            return $month;
        }
        return null;
    }

    private static function download(string $url): ?string
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 120, CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_HTTPHEADER => ['User-Agent: ManageHost'],
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_FOLLOWLOCATION => false,
        ]);
        $out = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $out === false || $code !== 200 || strlen((string) $out) < 1000000 ? null : (string) $out;
    }

    /**
     * DB-IP's country CSV (gzipped: "first,last,CC" per line) to our file. Adjacent ranges of the
     * same country are joined, gaps are "ZZ", and IPv6 is kept per /64 (the first country wins).
     * @return array{0: int, 1: int} the IPv4 and IPv6 range counts
     */
    public static function build(string $gzCsv, string $out): array
    {
        $csv = @gzdecode($gzCsv);
        if (!is_string($csv)) {
            throw new \RuntimeException('not a gzip file');
        }
        $v4 = [];
        $v6 = [];
        $last4 = -1;
        $last6 = '';
        $pos = 0;
        $len = strlen($csv);
        while ($pos < $len) {
            $nl = strpos($csv, "\n", $pos);
            $line = rtrim(substr($csv, $pos, ($nl === false ? $len : $nl) - $pos), "\r");
            $pos = $nl === false ? $len : $nl + 1;
            $f = explode(',', $line);
            if (count($f) < 3) {
                continue;
            }
            $a = @inet_pton($f[0]);
            $b = @inet_pton($f[1]);
            $cc = strtoupper(trim($f[2], "\" "));
            $cc = preg_match('/^[A-Z]{2}$/', $cc) ? $cc : 'ZZ';
            if ($a === false || $b === false || strlen($a) !== strlen($b)) {
                continue;
            }
            if (strlen($a) === 4) {
                $s = unpack('N', $a)[1];
                $e = unpack('N', $b)[1];
                if ($s <= $last4) {
                    continue;
                }
                if ($last4 >= 0 && $s > $last4 + 1) {
                    self::push($v4, pack('N', $last4 + 1), 'ZZ');
                }
                self::push($v4, pack('N', $s), $cc);
                $last4 = $e;
                continue;
            }
            $s = substr($a, 0, 8);
            $e = substr($b, 0, 8);
            if ($last6 !== '' && strcmp($s, $last6) <= 0) {
                if (strcmp($e, $last6) <= 0) {
                    continue;
                }
                $s = self::inc64($last6);
            }
            if ($last6 !== '' && strcmp($s, self::inc64($last6)) > 0) {
                self::push($v6, self::inc64($last6), 'ZZ');
            }
            self::push($v6, $s, $cc);
            $last6 = $e;
        }
        if ($v4 === []) {
            throw new \RuntimeException('no ranges in the file');
        }
        $fh = fopen($out, 'wb');
        fwrite($fh, self::MAGIC . pack('NN', count($v4), count($v6)));
        fwrite($fh, implode('', $v4));
        fwrite($fh, implode('', $v6));
        fclose($fh);
        return [count($v4), count($v6)];
    }

    /** Adds a range start, or extends the previous range when it's the same country. @param list<string> $list */
    private static function push(array &$list, string $start, string $cc): void
    {
        if ($list !== [] && substr($list[count($list) - 1], -2) === $cc) {
            return;
        }
        $list[] = $start . $cc;
    }

    private static function inc64(string $v): string
    {
        for ($i = 7; $i >= 0; $i--) {
            $c = ord($v[$i]);
            if ($c < 255) {
                return substr($v, 0, $i) . chr($c + 1) . str_repeat("\0", 7 - $i);
            }
        }
        return $v;
    }
}
