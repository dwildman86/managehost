<?php
declare(strict_types=1);

namespace ManageHost\Security;

/**
 * Which network (AS number) an address is in, from DB-IP's free ASN database
 * ("IP Geolocation by DB-IP", CC BY 4.0, https://db-ip.com). The WILDYE
 * firewall's edges use it for network rules (VPN and hosting networks, the
 * networks a site blocks or challenges), and the edge suggestions use it to
 * name where attacks come from.
 *
 * Like GeoIp, a copy ships in resources/geoip and the control server fetches
 * the new one each month. The file (build()):
 *   "MHASN1", uint32 IPv4 count, uint32 IPv6 count,
 *   IPv4 ranges: uint32 first address + uint32 AS number (0: none),
 *   IPv6 ranges: uint64 first /64 + uint32 AS number,
 * sorted, so a lookup is a binary search. The networks' names are kept beside
 * it (asn-names.json.gz).
 */
final class AsnDb
{
    public const SOURCE = 'https://download.db-ip.com/free/dbip-asn-lite-%s.csv.gz';
    private const MAGIC = 'MHASN1';
    private const HEADER = 14;

    /** @var array{0: resource, 1: int, 2: int}|null */
    private static ?array $open = null;
    private static string $openPath = '';
    /** @var array<int, string>|null */
    private static ?array $names = null;

    /** The AS number of an address, or null for private, reserved and unknown ones. */
    public static function asn(string $ip): ?int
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
            return self::search($fh, self::HEADER, $n4, 4, unpack('N', $bin)[1]);
        }
        if (str_starts_with($bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff")) {
            return self::search($fh, self::HEADER, $n4, 4, unpack('N', substr($bin, 12))[1]);
        }
        return self::search($fh, self::HEADER + $n4 * 8, $n6, 8, substr($bin, 0, 8));
    }

    /** A network's name, when the database has one. */
    public static function name(int $asn): ?string
    {
        if (isset(SecurityManager::VPN_ASNS[$asn])) {
            return SecurityManager::VPN_ASNS[$asn];
        }
        if (self::$names === null) {
            $path = is_file(GeoIp::dir() . '/asn-names.json.gz') ? GeoIp::dir() . '/asn-names.json.gz' : dirname(__DIR__, 2) . '/resources/geoip/asn-names.json.gz';
            $names = json_decode((string) @gzdecode((string) @file_get_contents($path)), true);
            self::$names = is_array($names) ? $names : [];
        }
        $n = self::$names[(string) $asn] ?? null;
        return is_string($n) && $n !== '' ? $n : null;
    }

    /** @param resource $fh */
    private static function search($fh, int $base, int $count, int $width, int|string $key): ?int
    {
        $lo = 0;
        $hi = $count - 1;
        $found = -1;
        $size = $width + 4;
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
        $asn = unpack('N', (string) fread($fh, 4))[1];
        return $asn > 0 ? (int) $asn : null;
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

    public static function bundled(): string
    {
        return dirname(__DIR__, 2) . '/resources/geoip/asn.bin.gz';
    }

    /** The database in use: the monthly one, or the bundled copy unpacked. */
    public static function file(): ?string
    {
        $dir = GeoIp::dir();
        if (is_file($dir . '/asn.bin')) {
            return $dir . '/asn.bin';
        }
        $copy = $dir . '/asn-bundled.bin';
        if (!is_file($copy) || filemtime($copy) < filemtime(self::bundled())) {
            if (!is_file(self::bundled()) || (!is_dir($dir) && !@mkdir($dir, 0755, true))) {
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

    /**
     * Fetches this month's database (or last month's, early in a month) when the one in use is older.
     * Tries at most once a day. Returns the month now in use, or null when nothing changed.
     */
    public static function updateIfDue(?int $now = null): ?string
    {
        $now ??= time();
        $dir = GeoIp::dir();
        $metaFile = $dir . '/asn.json';
        $meta = json_decode((string) @file_get_contents($metaFile), true);
        $meta = is_array($meta) ? $meta : [];
        $have = (string) ($meta['month'] ?? trim((string) @file_get_contents(dirname(__DIR__, 2) . '/resources/geoip/MONTH')));
        if ($have === gmdate('Y-m', $now) || $now - (int) ($meta['tried'] ?? 0) < 86400) {
            return null;
        }
        if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
            return null;
        }
        if (($limit = (string) ini_get('memory_limit')) !== '-1' && (int) $limit > 0 && (int) $limit < 512 && preg_match('/^\d+M$/i', $limit)) {
            @ini_set('memory_limit', '512M');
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
            $tmp = $dir . '/asn.bin.' . getmypid();
            try {
                [$n4, $n6, $names] = self::build($gz, $tmp);
                if ($n4 < 100000) {
                    throw new \RuntimeException('the file looks incomplete');
                }
                file_put_contents($dir . '/asn-names.json.gz', gzencode(json_encode($names, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 9));
                rename($tmp, $dir . '/asn.bin');
            } catch (\Throwable $e) {
                @unlink($tmp);
                throw new \RuntimeException("network database {$month}: " . $e->getMessage());
            }
            self::$open = null;
            self::$names = null;
            file_put_contents($metaFile, json_encode(['month' => $month, 'tried' => $now, 'v4' => $n4, 'v6' => $n6]));
            return $month;
        }
        return null;
    }

    private static function download(string $url): ?string
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 180, CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_HTTPHEADER => ['User-Agent: ManageHost'],
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_FOLLOWLOCATION => false,
        ]);
        $out = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $out === false || $code !== 200 || strlen((string) $out) < 1000000 ? null : (string) $out;
    }

    /**
     * DB-IP's ASN CSV (gzipped: "first,last,asn,name" per line) to our file. Adjacent ranges of the
     * same network are joined, gaps are 0, and IPv6 is kept per /64 (the first network wins).
     * @return array{0: int, 1: int, 2: array<string, string>} the IPv4 and IPv6 range counts, and the names
     */
    public static function build(string $gzCsv, string $out): array
    {
        $csv = @gzdecode($gzCsv);
        if (!is_string($csv)) {
            throw new \RuntimeException('not a gzip file');
        }
        $v4 = [];
        $v6 = [];
        $names = [];
        $last4 = -1;
        $last6 = '';
        $pos = 0;
        $len = strlen($csv);
        while ($pos < $len) {
            $nl = strpos($csv, "\n", $pos);
            $line = rtrim(substr($csv, $pos, ($nl === false ? $len : $nl) - $pos), "\r");
            $pos = $nl === false ? $len : $nl + 1;
            $f = explode(',', $line, 4);
            if (count($f) < 3) {
                continue;
            }
            $a = @inet_pton($f[0]);
            $b = @inet_pton($f[1]);
            $asn = (int) trim($f[2], '" ');
            if ($a === false || $b === false || strlen($a) !== strlen($b) || $asn < 0 || $asn > 4294967295) {
                continue;
            }
            if ($asn > 0 && isset($f[3]) && !isset($names[(string) $asn])) {
                $names[(string) $asn] = mb_substr(trim(str_replace('""', '"', trim($f[3])), '"'), 0, 80);
            }
            if (strlen($a) === 4) {
                $s = unpack('N', $a)[1];
                $e = unpack('N', $b)[1];
                if ($s <= $last4) {
                    continue;
                }
                if ($last4 >= 0 && $s > $last4 + 1) {
                    self::push($v4, pack('N', $last4 + 1), 0);
                }
                self::push($v4, pack('N', $s), $asn);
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
                self::push($v6, self::inc64($last6), 0);
            }
            self::push($v6, $s, $asn);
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
        return [count($v4), count($v6), $names];
    }

    /** @param list<string> $list */
    private static function push(array &$list, string $start, int $asn): void
    {
        $value = pack('N', $asn);
        if ($list !== [] && substr($list[count($list) - 1], -4) === $value) {
            return;
        }
        $list[] = $start . $value;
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
