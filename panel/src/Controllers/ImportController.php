<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Services\ImportService;

/** Importing a SQL file into a database from the browser (administrators). */
final class ImportController extends Controller
{
    private function service(): ImportService
    {
        return new ImportService($this->db(), $this->jobs());
    }

    /** @return array<string, mixed> */
    private function import(Request $request): array
    {
        $import = $this->db()->first('SELECT * FROM db_imports WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        Access::database((int) $import['database_id']);
        return $import;
    }

    public function show(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        return $this->view('databases/import', [
            'title' => "Import into {$database['name']}",
            'database' => $database,
            'server' => $this->db()->scalar('SELECT name FROM servers WHERE id = ?', [$database['server_id']]),
            'imports' => $this->db()->all('SELECT i.*, u.name AS user_name FROM db_imports i LEFT JOIN users u ON u.id = i.user_id WHERE i.database_id = ? ORDER BY i.id DESC LIMIT 20', [$database['id']]),
            'maxBytes' => ImportService::maxBytes(),
            'chunk' => ImportService::CHUNK,
        ]);
    }

    public function start(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        try {
            $result = $this->service()->start($database, $request->string('filename'), $request->int('size'), $request->bool('drop_existing'), Auth::id());
        } catch (ValidationException $e) {
            return Response::json(['error' => implode(' ', $e->errors)], 422);
        }
        Auth::audit('database.import_start', "{$database['name']} {$request->string('filename')} ({$request->int('size')} bytes)" . ($request->bool('drop_existing') ? ' emptying first' : ''));
        return Response::json($result);
    }

    /** One piece of the file as the raw request body; ?offset= says where it goes. */
    public function chunk(Request $request): Response
    {
        $import = $this->import($request);
        $body = fopen('php://input', 'rb');
        $received = $this->service()->chunk($import, $request->int('offset', -1), $body);
        return Response::json(['received' => $received]);
    }

    public function status(Request $request): Response
    {
        $i = $this->import($request);
        return Response::json([
            'id' => (int) $i['id'], 'status' => $i['status'], 'size' => (int) $i['size_bytes'], 'received' => (int) $i['received_bytes'],
            'processed' => (int) $i['processed_bytes'], 'statements' => (int) $i['statements'], 'error' => $i['error'], 'job' => $i['job_id'] ? (int) $i['job_id'] : null,
        ]);
    }

    public function complete(Request $request): Response
    {
        $import = $this->import($request);
        $job = $this->service()->complete($import, Auth::id());
        Auth::audit('database.import', "{$import['filename']} into database #{$import['database_id']}");
        return Response::json(['job' => $job, 'status' => 'queued']);
    }

    public function cancel(Request $request): Response
    {
        $import = $this->import($request);
        $this->service()->cancel($import);
        Auth::audit('database.import_cancel', (string) $import['filename']);
        return $request->wantsJson() ? Response::json(['status' => 'cancelled']) : $this->redirect("/databases/{$import['database_id']}/import", 'Import cancelled.');
    }

    /** A node fetching the file: no session; its sealed token and its own address (supports resuming with Range). */
    public function download(Request $request): Response
    {
        $import = $this->service()->authorizeDownload((int) $request->param('id'), $request->string('token'), $request->ip());
        $path = ImportService::path((int) $import['id']);
        $size = @filesize($path);
        if ($size === false) {
            throw new HttpException(410, 'The file is gone');
        }
        $from = 0;
        if (preg_match('/^bytes=(\d+)-$/', (string) ($request->server['HTTP_RANGE'] ?? ''), $m)) {
            $from = min((int) $m[1], $size);
        }
        set_time_limit(0);
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        http_response_code($from > 0 ? 206 : 200);
        header('Content-Type: application/octet-stream');
        header('Cache-Control: no-store');
        header('X-Accel-Buffering: no');
        header('Content-Length: ' . ($size - $from));
        if ($from > 0) {
            header("Content-Range: bytes {$from}-" . ($size - 1) . "/{$size}");
        }
        $fh = fopen($path, 'rb');
        fseek($fh, $from);
        while (!feof($fh) && !connection_aborted()) {
            echo fread($fh, 1024 * 1024);
            flush();
        }
        fclose($fh);
        exit;
    }
}
