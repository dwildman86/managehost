<?php
declare(strict_types=1);

namespace ManageHost\Alerts;

/** A short HTTP POST for the alert channels; tests replace it. */
final class Http
{
    /** @var (\Closure(string, string, array<string, string>): array{0: int, 1: string})|null */
    public static ?\Closure $fake = null;

    /**
     * @param array<string, string> $headers
     * @return array{0: int, 1: string} status (0 when unreachable), body or error
     */
    public static function post(string $url, string $body, array $headers = [], int $timeout = 8): array
    {
        if (self::$fake !== null) {
            return (self::$fake)($url, $body, $headers);
        }
        if (!preg_match('#^https?://#i', $url)) {
            return [0, 'not an http(s) URL'];
        }
        $lines = ['User-Agent: ManageHost'];
        foreach ($headers as $k => $v) {
            $lines[] = $k . ': ' . str_replace(["\r", "\n"], ' ', $v);
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $lines,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP, CURLOPT_FOLLOWLOCATION => false,
        ]);
        $out = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($out === false) {
            return [0, $err !== '' ? $err : 'no answer'];
        }
        return [$code, mb_substr((string) $out, 0, 500)];
    }
}
