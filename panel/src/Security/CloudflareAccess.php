<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;

/**
 * Cloudflare Access in front of the panel (panel.access). Cloudflare signs
 * in each person (your identity provider, and a client certificate if the
 * Access policy asks for one) and sends a signed token with every request
 * (Cf-Access-Jwt-Assertion). The panel checks it against the team's public
 * keys; without a valid one, gated routes answer a bare 404 as for an
 * address outside panel.allowed_ips. So nobody who skips Access, by
 * reaching the server directly or forging headers, gets the sign-in page.
 */
final class CloudflareAccess
{
    public const HEADER = 'HTTP_CF_ACCESS_JWT_ASSERTION';
    private const CERTS_TTL = 3600;

    public static function enabled(): bool
    {
        return self::team() !== '' && self::audiences() !== [];
    }

    public static function team(): string
    {
        $team = strtolower(trim((string) Config::get('panel.access.team_domain', '')));
        return preg_match('/^[a-z0-9-]+\.cloudflareaccess\.com$/', $team) ? $team : '';
    }

    /** @return list<string> */
    public static function audiences(): array
    {
        return array_values(array_filter(array_map('strval', (array) Config::get('panel.access.aud', []))));
    }

    /** The signed-in identity (email) when the request carries a valid token, else null. @param array<string, mixed> $server */
    public static function identity(array $server, ?int $now = null): ?string
    {
        $jwt = (string) ($server[self::HEADER] ?? '');
        if ($jwt === '' || !self::enabled()) {
            return null;
        }
        $claims = self::verify($jwt, self::certs(), self::audiences(), 'https://' . self::team(), $now ?? time());
        return $claims === null ? null : (string) ($claims['email'] ?? $claims['sub'] ?? 'service token');
    }

    /**
     * Check a token (pure; unit-tested): RS256, signed by one of the keys,
     * for one of our audiences, from our team, and in date.
     * @param array<string, string> $certs kid => PEM certificate or public key
     * @param list<string> $audiences
     * @return array<string, mixed>|null its claims
     */
    public static function verify(string $jwt, array $certs, array $audiences, string $issuer, int $now): ?array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }
        [$h, $p, $s] = $parts;
        $header = json_decode(self::b64u($h), true);
        $claims = json_decode(self::b64u($p), true);
        if (!is_array($header) || !is_array($claims) || ($header['alg'] ?? '') !== 'RS256') {
            return null;
        }
        $pem = $certs[(string) ($header['kid'] ?? '')] ?? null;
        $key = $pem !== null ? openssl_pkey_get_public($pem) : false;
        if ($key === false || openssl_verify("{$h}.{$p}", self::b64u($s), $key, OPENSSL_ALGO_SHA256) !== 1) {
            return null;
        }
        $aud = (array) ($claims['aud'] ?? []);
        if (array_intersect($aud, $audiences) === [] || ($claims['iss'] ?? '') !== $issuer) {
            return null;
        }
        $skew = 60;
        if (!isset($claims['exp']) || (int) $claims['exp'] < $now - $skew || (isset($claims['nbf']) && (int) $claims['nbf'] > $now + $skew)) {
            return null;
        }
        return $claims;
    }

    /** The team's signing keys, cached for an hour. @return array<string, string> */
    public static function certs(): array
    {
        $cache = (string) Config::get('panel.access.cache', sys_get_temp_dir() . '/managehost-access-certs.json');
        $cached = @json_decode((string) @file_get_contents($cache), true);
        if (is_array($cached) && ($cached['team'] ?? '') === self::team() && time() - (int) ($cached['at'] ?? 0) < self::CERTS_TTL) {
            return (array) $cached['certs'];
        }
        $ctx = stream_context_create(['http' => ['timeout' => 5, 'ignore_errors' => true]]);
        $body = @file_get_contents('https://' . self::team() . '/cdn-cgi/access/certs', false, $ctx);
        $data = is_string($body) ? json_decode($body, true) : null;
        $certs = [];
        foreach ((array) ($data['public_certs'] ?? []) as $c) {
            if (isset($c['kid'], $c['cert'])) {
                $certs[(string) $c['kid']] = (string) $c['cert'];
            }
        }
        if ($certs === []) {
            return is_array($cached) ? (array) ($cached['certs'] ?? []) : []; // keep the last good keys through an outage
        }
        @file_put_contents($cache, json_encode(['team' => self::team(), 'at' => time(), 'certs' => $certs]), LOCK_EX);
        @chmod($cache, 0600);
        return $certs;
    }

    private static function b64u(string $s): string
    {
        return (string) base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
    }
}
