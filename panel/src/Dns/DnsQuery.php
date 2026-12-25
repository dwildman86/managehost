<?php
declare(strict_types=1);

namespace ManageHost\Dns;

/**
 * Asks one nameserver directly (UDP, no recursion), to check what it
 * answers before a registrar is pointed at it. A, AAAA, CNAME, MX, TXT, NS.
 */
final class DnsQuery
{
    private const TYPES = ['A' => 1, 'NS' => 2, 'CNAME' => 5, 'MX' => 15, 'TXT' => 16, 'AAAA' => 28];

    /** @var (\Closure(string, string, string): list<string>)|null tests: answers instead of the network */
    public static ?\Closure $fake = null;

    /**
     * The answers in Cloudflare's content form (MX without its priority).
     * @return list<string>
     * @throws \RuntimeException when the server doesn't answer
     */
    public static function ask(string $server, string $name, string $type, float $timeout = 3.0): array
    {
        if (self::$fake !== null) {
            return (self::$fake)($server, $name, $type);
        }
        $type = strtoupper($type);
        $code = self::TYPES[$type] ?? throw new \InvalidArgumentException("can't ask for {$type}");
        $ip = filter_var($server, FILTER_VALIDATE_IP) ? $server : gethostbyname($server);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new \RuntimeException("{$server} doesn't resolve");
        }
        $id = random_int(0, 0xffff);
        $q = pack('nnnnnn', $id, 0x0100, 1, 0, 0, 0) . self::encodeName($name) . pack('nn', $code, 1);
        $sock = @stream_socket_client('udp://' . (str_contains($ip, ':') ? "[{$ip}]" : $ip) . ':53', $errno, $errstr, $timeout);
        if ($sock === false) {
            throw new \RuntimeException("{$server}: {$errstr}");
        }
        stream_set_timeout($sock, (int) $timeout, (int) (($timeout - floor($timeout)) * 1e6));
        fwrite($sock, $q);
        $res = (string) fread($sock, 4096);
        $meta = stream_get_meta_data($sock);
        fclose($sock);
        if ($res === '' || $meta['timed_out']) {
            throw new \RuntimeException("{$server} didn't answer");
        }
        return self::parse($res, $id, $code);
    }

    /** @return list<string> */
    public static function parse(string $res, int $id, int $want): array
    {
        if (strlen($res) < 12) {
            throw new \RuntimeException('short DNS answer');
        }
        $h = unpack('nid/nflags/nqd/nan/nns/nar', substr($res, 0, 12));
        if ($h['id'] !== $id) {
            throw new \RuntimeException('DNS answer for another question');
        }
        $rcode = $h['flags'] & 0x0f;
        if ($rcode === 5) {
            throw new \RuntimeException('the nameserver refused (it doesn\'t serve this zone)');
        }
        if ($rcode !== 0 && $rcode !== 3) {
            throw new \RuntimeException("DNS error {$rcode}");
        }
        $pos = 12;
        for ($i = 0; $i < $h['qd']; $i++) {
            self::readName($res, $pos);
            $pos += 4;
        }
        $out = [];
        for ($i = 0; $i < $h['an']; $i++) {
            self::readName($res, $pos);
            $rr = unpack('ntype/nclass/Nttl/nlen', substr($res, $pos, 10));
            $pos += 10;
            $data = substr($res, $pos, $rr['len']);
            $start = $pos;
            $pos += $rr['len'];
            if ($rr['type'] !== $want) {
                continue;
            }
            $out[] = match ($rr['type']) {
                1 => (string) inet_ntop($data),
                28 => (string) inet_ntop($data),
                2, 5 => self::readName($res, $start),
                15 => (function () use ($res, $start) {
                    $p = $start + 2;
                    return self::readName($res, $p);
                })(),
                16 => self::txt($data),
                default => '',
            };
        }
        return $out;
    }

    private static function encodeName(string $name): string
    {
        $out = '';
        foreach (explode('.', rtrim($name, '.')) as $label) {
            $out .= chr(strlen($label)) . $label;
        }
        return $out . "\0";
    }

    private static function readName(string $res, int &$pos): string
    {
        $labels = [];
        $jumped = false;
        $p = $pos;
        for ($guard = 0; $guard < 128; $guard++) {
            $len = ord($res[$p] ?? "\0");
            if ($len === 0) {
                $p++;
                break;
            }
            if (($len & 0xc0) === 0xc0) {
                $ptr = (($len & 0x3f) << 8) | ord($res[$p + 1]);
                if (!$jumped) {
                    $pos = $p + 2;
                }
                $jumped = true;
                $p = $ptr;
                continue;
            }
            $labels[] = substr($res, $p + 1, $len);
            $p += $len + 1;
        }
        if (!$jumped) {
            $pos = $p;
        }
        return strtolower(implode('.', $labels));
    }

    private static function txt(string $data): string
    {
        $out = '';
        for ($i = 0; $i < strlen($data);) {
            $len = ord($data[$i]);
            $out .= substr($data, $i + 1, $len);
            $i += $len + 1;
        }
        return $out;
    }
}
