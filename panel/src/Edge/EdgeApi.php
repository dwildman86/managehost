<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Core\Response;

/**
 * /edge/v1/config, /edge/v1/data/{name} and /edge/v1/report: what the edge servers call. No session:
 * each request is signed with the edge server's own key (Signature), and
 * ManageHost signs the config it sends back the same way.
 */
final class EdgeApi
{
    public const MAX_BODY = 4 * 1024 * 1024;

    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, string> $headers lower-case names */
    public function handle(string $method, string $path, array $headers, string $body, ?int $now = null): Response
    {
        $now ??= time();
        $name = (string) ($headers['x-wfw-node'] ?? '');
        $node = $name !== '' ? $this->db->first("SELECT * FROM edge_nodes WHERE name = ? AND status <> 'retired'", [$name]) : null;
        $time = (int) ($headers['x-wfw-time'] ?? 0);
        if ($node === null || !Signature::verify((string) $node['node_key'], $method, $path, $time, $body, (string) ($headers['x-wfw-signature'] ?? ''), $now)) {
            // The same answer whatever was wrong, so names can't be guessed.
            return self::json(['error' => 'not signed'], 401);
        }
        $this->db->update('edge_nodes', ['last_seen_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$node['id']]);

        if ($method === 'GET' && str_ends_with($path, '/config')) {
            [$cfg, $etag] = EdgeConfig::encode((new EdgeConfig($this->db))->build($node, $now));
            $quoted = '"' . $etag . '"';
            if ($node['config_etag'] !== $etag) {
                $this->db->update('edge_nodes', ['config_etag' => $etag, 'config_at' => null], 'id = ?', [$node['id']]);
            }
            if (($headers['if-none-match'] ?? '') === $quoted) {
                // It already runs this config.
                $this->db->update('edge_nodes', ['config_at' => $node['config_at'] ?? gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$node['id']]);
                return new Response('', 304, ['ETag' => $quoted, 'Cache-Control' => 'no-store']);
            }
            return new Response($cfg, 200, [
                'Content-Type' => 'application/json',
                'Cache-Control' => 'no-store',
                'ETag' => $quoted,
                'X-WFW-Time' => (string) $now,
                'X-WFW-Signature' => Signature::sign((string) $node['node_key'], '200', '/config', $now, $cfg),
            ]);
        }
        if ($method === 'GET' && preg_match('~/data/([a-z]+)$~', $path, $m) && in_array($m[1], EdgeData::NAMES, true)) {
            // Country, network and Tor data (the config names each one's SHA-256).
            $payload = EdgeData::payload($m[1]);
            if ($payload === null) {
                return self::json(['error' => 'not available'], 404);
            }
            $bytes = (string) file_get_contents($payload[0]);
            return new Response($bytes, 200, [
                'Content-Type' => 'application/octet-stream',
                'Cache-Control' => 'no-store',
                'X-WFW-Time' => (string) $now,
                'X-WFW-Signature' => Signature::sign((string) $node['node_key'], '200', '/data/' . $m[1], $now, $bytes),
            ]);
        }
        if ($method === 'GET' && str_ends_with($path, '/build')) {
            // The build package of an update in place: only while this edge is asked to install it.
            $update = EdgeUpdates::configFor($node);
            if ($update === null || !isset($update['version'])) {
                return self::json(['error' => 'not available'], 404);
            }
            $bytes = (string) @file_get_contents(EdgeUpdates::packagePath());
            if ($bytes === '' || hash('sha256', $bytes) !== $update['sha256']) {
                return self::json(['error' => 'not available'], 404);
            }
            return new Response($bytes, 200, [
                'Content-Type' => 'application/gzip',
                'Cache-Control' => 'no-store',
                'X-WFW-Time' => (string) $now,
                'X-WFW-Signature' => Signature::sign((string) $node['node_key'], '200', '/build', $now, $bytes),
            ]);
        }
        if ($method === 'POST' && str_ends_with($path, '/report')) {
            $report = json_decode($body, true);
            if (!is_array($report)) {
                return self::json(['error' => 'bad report'], 400);
            }
            // A report lists the sites the edge has loaded: it runs the config it last fetched.
            if ($node['config_etag'] !== null && $node['config_at'] === null) {
                $this->db->update('edge_nodes', ['config_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$node['id']]);
            }
            return self::json(['ok' => true] + (new EdgeReports($this->db))->receive($node, $report, $now));
        }
        return self::json(['error' => 'not found'], 404);
    }

    private static function json(array $data, int $status = 200): Response
    {
        return new Response(json_encode($data, JSON_THROW_ON_ERROR), $status, ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
    }
}
