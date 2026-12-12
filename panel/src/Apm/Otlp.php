<?php
declare(strict_types=1);

namespace ManageHost\Apm;

/**
 * Reads OpenTelemetry trace exports (OTLP over HTTP): an ExportTraceServiceRequest
 * as protobuf (http/protobuf, the SDKs' default) or as JSON (http/json).
 *
 * The protobuf reader knows just the messages a trace export uses, so there is
 * nothing to install: it walks the wire format and skips any field it doesn't
 * know, as protobuf readers must. Both encodings come out the same:
 *
 *   ['trace_id' => hex, 'span_id' => hex, 'parent_id' => hex or '', 'name', 'kind' (0-5),
 *    'start' => unix ns, 'end' => unix ns, 'attrs' => [key => scalar|list], 'events' => [[name, time ns, attrs]],
 *    'status' => 0 unset, 1 ok, 2 error, 'status_message', 'links' => [[trace hex, span hex]],
 *    'service' => resource service.name, 'scope' => instrumentation scope name]
 */
final class Otlp
{
    public const MAX_SPANS = 5000;
    private const MAX_DEPTH = 4;
    private const MAX_STRING = 10000;

    /** @return list<array<string, mixed>> */
    public static function decode(string $body, bool $json): array
    {
        return $json ? self::fromJson($body) : self::fromProtobuf($body);
    }

    // ---- protobuf --------------------------------------------------------

    /** @return list<array<string, mixed>> */
    public static function fromProtobuf(string $body): array
    {
        $spans = [];
        foreach (self::fields($body) as [$no, , $v]) {
            if ($no === 1 && is_string($v)) { // ResourceSpans
                self::resourceSpans($v, $spans);
            }
        }
        return $spans;
    }

    /** @param list<array<string, mixed>> $spans */
    private static function resourceSpans(string $buf, array &$spans): void
    {
        $service = '';
        $scopes = [];
        foreach (self::fields($buf) as [$no, , $v]) {
            if ($no === 1 && is_string($v)) { // Resource
                foreach (self::fields($v) as [$rn, , $rv]) {
                    if ($rn === 1 && is_string($rv)) {
                        [$k, $val] = self::keyValue($rv, 0);
                        if ($k === 'service.name' && is_string($val)) {
                            $service = $val;
                        }
                    }
                }
            } elseif ($no === 2 && is_string($v)) { // ScopeSpans: read once the resource is known
                $scopes[] = $v;
            }
        }
        foreach ($scopes as $scopeBuf) {
            $scope = '';
            $raw = [];
            foreach (self::fields($scopeBuf) as [$no, , $v]) {
                if ($no === 1 && is_string($v)) {
                    foreach (self::fields($v) as [$sn, , $sv]) {
                        if ($sn === 1 && is_string($sv)) {
                            $scope = $sv;
                        }
                    }
                } elseif ($no === 2 && is_string($v)) {
                    $raw[] = $v;
                }
            }
            foreach ($raw as $s) {
                if (count($spans) >= self::MAX_SPANS) {
                    return;
                }
                $span = self::span($s);
                if ($span !== null) {
                    $spans[] = $span + ['service' => $service, 'scope' => $scope];
                }
            }
        }
    }

    /** @return ?array<string, mixed> */
    private static function span(string $buf): ?array
    {
        $s = ['trace_id' => '', 'span_id' => '', 'parent_id' => '', 'name' => '', 'kind' => 0, 'start' => 0, 'end' => 0,
            'attrs' => [], 'events' => [], 'status' => 0, 'status_message' => '', 'links' => []];
        foreach (self::fields($buf) as [$no, $type, $v]) {
            switch ($no) {
                case 1: $s['trace_id'] = is_string($v) ? bin2hex($v) : ''; break;
                case 2: $s['span_id'] = is_string($v) ? bin2hex($v) : ''; break;
                case 4: $s['parent_id'] = is_string($v) ? bin2hex($v) : ''; break;
                case 5: $s['name'] = is_string($v) ? self::text($v) : ''; break;
                case 6: $s['kind'] = is_int($v) ? $v : 0; break;
                case 7: $s['start'] = $type === 1 ? self::fixed64($v) : 0; break;
                case 8: $s['end'] = $type === 1 ? self::fixed64($v) : 0; break;
                case 9:
                    if (is_string($v)) {
                        [$k, $val] = self::keyValue($v, 0);
                        if ($k !== '') {
                            $s['attrs'][$k] = $val;
                        }
                    }
                    break;
                case 11:
                    if (is_string($v)) {
                        $e = ['', 0, []];
                        foreach (self::fields($v) as [$en, $et, $ev]) {
                            if ($en === 1 && $et === 1) {
                                $e[1] = self::fixed64($ev);
                            } elseif ($en === 2 && is_string($ev)) {
                                $e[0] = self::text($ev);
                            } elseif ($en === 3 && is_string($ev)) {
                                [$k, $val] = self::keyValue($ev, 0);
                                if ($k !== '') {
                                    $e[2][$k] = $val;
                                }
                            }
                        }
                        $s['events'][] = $e;
                    }
                    break;
                case 13:
                    if (is_string($v)) {
                        $l = ['', ''];
                        foreach (self::fields($v) as [$ln, , $lv]) {
                            if ($ln === 1 && is_string($lv)) {
                                $l[0] = bin2hex($lv);
                            } elseif ($ln === 2 && is_string($lv)) {
                                $l[1] = bin2hex($lv);
                            }
                        }
                        $s['links'][] = $l;
                    }
                    break;
                case 15:
                    if (is_string($v)) {
                        foreach (self::fields($v) as [$sn, , $sv]) {
                            if ($sn === 2 && is_string($sv)) {
                                $s['status_message'] = self::text($sv);
                            } elseif ($sn === 3 && is_int($sv)) {
                                $s['status'] = $sv;
                            }
                        }
                    }
                    break;
            }
        }
        return self::valid($s) ? $s : null;
    }

    /** KeyValue: 1 key, 2 AnyValue. @return array{0: string, 1: mixed} */
    private static function keyValue(string $buf, int $depth): array
    {
        $key = '';
        $value = null;
        foreach (self::fields($buf) as [$no, , $v]) {
            if ($no === 1 && is_string($v)) {
                $key = self::text($v);
            } elseif ($no === 2 && is_string($v)) {
                $value = self::anyValue($v, $depth);
            }
        }
        return [$key, $value];
    }

    /** AnyValue: 1 string, 2 bool, 3 int, 4 double, 5 array, 6 key-value list, 7 bytes. */
    private static function anyValue(string $buf, int $depth): mixed
    {
        foreach (self::fields($buf) as [$no, $type, $v]) {
            switch ($no) {
                case 1: return is_string($v) ? self::text($v) : null;
                case 2: return is_int($v) ? $v !== 0 : null;
                case 3: return is_int($v) ? $v : null;
                case 4: return $type === 1 ? unpack('e', $v)[1] : null;
                case 5:
                case 6:
                    if ($depth >= self::MAX_DEPTH || !is_string($v)) {
                        return null;
                    }
                    $out = [];
                    foreach (self::fields($v) as [$an, , $av]) {
                        if ($an === 1 && is_string($av)) {
                            if ($no === 5) {
                                $out[] = self::anyValue($av, $depth + 1);
                            } else {
                                [$k, $val] = self::keyValue($av, $depth + 1);
                                $out[$k] = $val;
                            }
                        }
                    }
                    return $out;
                case 7: return is_string($v) ? 'base64:' . base64_encode(substr($v, 0, 256)) : null;
            }
        }
        return null;
    }

    /**
     * The fields of one message: [number, wire type, value]. Varints come back as int,
     * length-delimited fields as string, fixed64 as an 8-byte string, fixed32 as 4.
     * A malformed buffer ends the list where it goes wrong.
     * @return \Generator<array{0: int, 1: int, 2: int|string}>
     */
    public static function fields(string $buf): \Generator
    {
        $pos = 0;
        $len = strlen($buf);
        while ($pos < $len) {
            $tag = self::varint($buf, $pos);
            if ($tag === null) {
                return;
            }
            $no = $tag >> 3;
            $type = $tag & 7;
            switch ($type) {
                case 0:
                    $v = self::varint($buf, $pos);
                    if ($v === null) {
                        return;
                    }
                    yield [$no, 0, $v];
                    break;
                case 1:
                    if ($pos + 8 > $len) {
                        return;
                    }
                    yield [$no, 1, substr($buf, $pos, 8)];
                    $pos += 8;
                    break;
                case 2:
                    $n = self::varint($buf, $pos);
                    if ($n === null || $n < 0 || $pos + $n > $len) {
                        return;
                    }
                    yield [$no, 2, substr($buf, $pos, $n)];
                    $pos += $n;
                    break;
                case 5:
                    if ($pos + 4 > $len) {
                        return;
                    }
                    yield [$no, 5, substr($buf, $pos, 4)];
                    $pos += 4;
                    break;
                default:
                    return; // groups (3, 4) are long gone from protobuf; anything else is garbage
            }
        }
    }

    private static function varint(string $buf, int &$pos): ?int
    {
        $result = 0;
        $shift = 0;
        $len = strlen($buf);
        while ($pos < $len && $shift < 64) {
            $b = ord($buf[$pos++]);
            $result |= ($b & 0x7f) << $shift;
            if ($b < 0x80) {
                return $result;
            }
            $shift += 7;
        }
        return null;
    }

    private static function fixed64(string|int $v): int
    {
        return is_string($v) && strlen($v) === 8 ? max(0, unpack('P', $v)[1]) : 0;
    }

    // ---- JSON ------------------------------------------------------------

    /** @return list<array<string, mixed>> */
    public static function fromJson(string $body): array
    {
        $doc = json_decode($body, true, 64);
        if (!is_array($doc) || !is_array($doc['resourceSpans'] ?? null)) {
            return [];
        }
        $spans = [];
        foreach ($doc['resourceSpans'] as $rs) {
            if (!is_array($rs)) {
                continue;
            }
            $service = '';
            foreach ((array) ($rs['resource']['attributes'] ?? []) as $kv) {
                if (is_array($kv) && ($kv['key'] ?? null) === 'service.name') {
                    $service = (string) self::jsonValue($kv['value'] ?? null, 0);
                }
            }
            foreach ((array) ($rs['scopeSpans'] ?? []) as $ss) {
                if (!is_array($ss)) {
                    continue;
                }
                $scope = is_string($ss['scope']['name'] ?? null) ? self::text($ss['scope']['name']) : '';
                foreach ((array) ($ss['spans'] ?? []) as $j) {
                    if (count($spans) >= self::MAX_SPANS) {
                        return $spans;
                    }
                    if (!is_array($j)) {
                        continue;
                    }
                    $s = [
                        'trace_id' => self::jsonId($j['traceId'] ?? ''),
                        'span_id' => self::jsonId($j['spanId'] ?? ''),
                        'parent_id' => self::jsonId($j['parentSpanId'] ?? ''),
                        'name' => self::text((string) ($j['name'] ?? '')),
                        'kind' => (int) ($j['kind'] ?? 0),
                        'start' => (int) ($j['startTimeUnixNano'] ?? 0),
                        'end' => (int) ($j['endTimeUnixNano'] ?? 0),
                        'attrs' => self::jsonAttrs($j['attributes'] ?? [], 0),
                        'events' => [],
                        'status' => (int) ($j['status']['code'] ?? 0),
                        'status_message' => self::text((string) ($j['status']['message'] ?? '')),
                        'links' => [],
                    ];
                    foreach ((array) ($j['events'] ?? []) as $e) {
                        if (is_array($e)) {
                            $s['events'][] = [self::text((string) ($e['name'] ?? '')), (int) ($e['timeUnixNano'] ?? 0), self::jsonAttrs($e['attributes'] ?? [], 0)];
                        }
                    }
                    foreach ((array) ($j['links'] ?? []) as $l) {
                        if (is_array($l)) {
                            $s['links'][] = [self::jsonId($l['traceId'] ?? ''), self::jsonId($l['spanId'] ?? '')];
                        }
                    }
                    if (self::valid($s)) {
                        $spans[] = $s + ['service' => $service, 'scope' => $scope];
                    }
                }
            }
        }
        return $spans;
    }

    /** Ids are hex in OTLP/JSON; some exporters send protobuf's base64 instead. */
    private static function jsonId(mixed $v): string
    {
        if (!is_string($v) || $v === '') {
            return '';
        }
        if (preg_match('/^[0-9a-f]+$/i', $v) && (strlen($v) === 32 || strlen($v) === 16)) {
            return strtolower($v);
        }
        $bin = base64_decode($v, true);
        return $bin !== false && (strlen($bin) === 16 || strlen($bin) === 8) ? bin2hex($bin) : '';
    }

    /** @return array<string, mixed> */
    private static function jsonAttrs(mixed $list, int $depth): array
    {
        $out = [];
        foreach (is_array($list) ? $list : [] as $kv) {
            if (is_array($kv) && is_string($kv['key'] ?? null) && $kv['key'] !== '') {
                $out[self::text($kv['key'])] = self::jsonValue($kv['value'] ?? null, $depth);
            }
        }
        return $out;
    }

    private static function jsonValue(mixed $v, int $depth): mixed
    {
        if (!is_array($v)) {
            return null;
        }
        return match (true) {
            array_key_exists('stringValue', $v) => self::text((string) $v['stringValue']),
            array_key_exists('boolValue', $v) => (bool) $v['boolValue'],
            array_key_exists('intValue', $v) => (int) $v['intValue'],
            array_key_exists('doubleValue', $v) => (float) $v['doubleValue'],
            array_key_exists('arrayValue', $v) => $depth >= self::MAX_DEPTH ? null
                : array_map(static fn ($x) => self::jsonValue($x, $depth + 1), array_values((array) ($v['arrayValue']['values'] ?? []))),
            array_key_exists('kvlistValue', $v) => $depth >= self::MAX_DEPTH ? null : self::jsonAttrs($v['kvlistValue']['values'] ?? [], $depth + 1),
            array_key_exists('bytesValue', $v) => 'base64:' . substr((string) $v['bytesValue'], 0, 344),
            default => null,
        };
    }

    // ---- shared ----------------------------------------------------------

    /** @param array<string, mixed> $s */
    private static function valid(array $s): bool
    {
        return preg_match('/^[0-9a-f]{32}$/', (string) $s['trace_id']) === 1 && $s['trace_id'] !== str_repeat('0', 32)
            && preg_match('/^[0-9a-f]{16}$/', (string) $s['span_id']) === 1
            && ($s['parent_id'] === '' || preg_match('/^[0-9a-f]{16}$/', (string) $s['parent_id']) === 1)
            && $s['start'] > 0 && $s['end'] >= $s['start'];
    }

    /** Valid UTF-8, at most MAX_STRING bytes. */
    private static function text(string $s): string
    {
        if (strlen($s) > self::MAX_STRING) {
            $s = substr($s, 0, self::MAX_STRING);
        }
        return mb_check_encoding($s, 'UTF-8') ? $s : mb_convert_encoding($s, 'UTF-8', 'UTF-8');
    }
}
