<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\Config;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Email\EmailServers;
use ManageHost\Security\LogArchive;

/** API email servers (GhostParse): releases, installs, restarts; and every server's logs (administrators). */
final class EmailServerController extends Controller
{
    /** How far back the logs page reads, and how many lines it shows at most. */
    public const RANGES = ['15m' => 900, '1h' => 3600, '6h' => 21600, '24h' => 86400];
    public const MAX_LINES = 3000;

    private function service(): EmailServers
    {
        return new EmailServers($this->db(), $this->jobs());
    }

    /** @return array<string, mixed> */
    private function server(Request $request): array
    {
        return $this->db()->first("SELECT * FROM servers WHERE id = ? AND kind = 'email'", [(int) $request->param('id')]) ?? throw new HttpException(404);
    }

    // ------------------------------------------------------- release upload

    public function releaseStart(Request $request): Response
    {
        try {
            $id = $this->service()->startRelease($request->string('name'), $request->int('size'), $request->string('sha256'), Auth::id());
        } catch (ValidationException $e) {
            return Response::json(['error' => implode(' ', $e->errors)], 422);
        }
        return Response::json(['id' => $id, 'chunk' => EmailServers::CHUNK]);
    }

    public function releaseChunk(Request $request): Response
    {
        $data = (string) file_get_contents('php://input', false, null, 0, EmailServers::CHUNK + 1);
        try {
            return Response::json(['received' => $this->service()->chunk((int) $request->param('id'), $request->int('offset', -1), $data)]);
        } catch (ValidationException $e) {
            return Response::json(['error' => implode(' ', $e->errors)], 422);
        }
    }

    public function releaseComplete(Request $request): Response
    {
        try {
            $r = $this->service()->completeRelease((int) $request->param('id'));
        } catch (ValidationException $e) {
            return Response::json(['error' => implode(' ', $e->errors)], 422);
        }
        Auth::audit('email.release_upload', "{$r['name']} sha256 {$r['sha256']}");
        return Response::json(['ok' => true, 'name' => $r['name']]);
    }

    // -------------------------------------------------------------- actions

    public function install(Request $request): Response
    {
        $server = $this->server($request);
        $release = $this->db()->first('SELECT name FROM email_releases WHERE id = ?', [$request->int('release_id')]);
        $this->service()->install((int) $server['id'], $request->int('release_id'), Auth::id());
        Auth::audit('email.release_install', "{$server['name']}: " . ($release['name'] ?? '?'));
        return $this->redirect("/servers/{$server['id']}#release", "Installing on {$server['name']}. This page follows it.");
    }

    public function restart(Request $request): Response
    {
        $server = $this->server($request);
        $service = $request->string('service');
        $this->service()->restart((int) $server['id'], $service, Auth::id());
        Auth::audit('email.restart', "{$server['name']}: {$service}");
        return $this->redirect("/servers/{$server['id']}#services", "Restarting {$service} on {$server['name']}.");
    }

    public function nginxReload(Request $request): Response
    {
        $server = $this->server($request);
        $this->service()->reloadNginx((int) $server['id'], Auth::id());
        Auth::audit('email.nginx_reload', $server['name']);
        return $this->redirect("/servers/{$server['id']}#services", "Reloading Nginx on {$server['name']} (only if its configuration passes nginx -t).");
    }

    public function check(Request $request): Response
    {
        $server = $this->server($request);
        $this->service()->recheck((int) $server['id'], Auth::id());
        return $this->redirect("/servers/{$server['id']}#services", 'Checking now: the result shows within a few seconds.');
    }

    // ----------------------------------------------------------------- logs

    /** Any server's logs, as it sent them (LogShipper): the last lines, by source, with a filter. */
    public function logs(Request $request): Response
    {
        $server = $this->db()->first('SELECT id, name, kind, role FROM servers WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        $range = array_key_exists($request->string('range'), self::RANGES) ? $request->string('range') : '1h';
        $source = $request->string('source');
        $q = mb_substr(trim($request->string('q')), 0, 200);
        $sources = array_column($this->db()->all('SELECT DISTINCT source FROM log_chunks WHERE server_id = ? AND first_at > ? ORDER BY source', [$server['id'], gmdate('Y-m-d H:i:s', time() - 7 * 86400)]), 'source');
        if ($source !== '' && !in_array($source, $sources, true)) {
            $source = '';
        }
        $now = time();
        $lines = [];
        $matched = 0;
        $error = null;
        try {
            $s3 = Config::get('backups.enabled', false) && Config::get('backups.s3.secret_key', '') !== '' ? \ManageHost\Backup\S3Client::fromConfig((array) Config::get('backups.s3', [])) : null;
            $archive = LogArchive::fromConfig($this->db(), $s3);
            $archive->fetch((int) $server['id'], $now - self::RANGES[$range], $now, $source !== '' ? $source : null, function (string $src, string $line) use (&$lines, &$matched, $q): void {
                if ($q !== '' && mb_stripos($line, $q) === false) {
                    return;
                }
                $matched++;
                $lines[] = [$src, $line];
                if (count($lines) > self::MAX_LINES) {
                    array_shift($lines);
                }
            });
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }
        return $this->view('servers/logs', [
            'title' => "Logs · {$server['name']}",
            'server' => $server,
            'range' => $range,
            'source' => $source,
            'sources' => $sources,
            'q' => $q,
            'lines' => $lines,
            'matched' => $matched,
            'error' => $error,
            'lastSeen' => LogArchive::lastSeen($this->db(), (int) $server['id']),
            'shipping' => \ManageHost\Security\LogShipper::enabled(),
        ]);
    }
}
