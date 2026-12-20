<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\ValidationException;
use ManageHost\Data\Browser;
use ManageHost\Data\BrowserException;
use ManageHost\Data\Exports;
use ManageHost\Data\Requests;

/**
 * The Data tab: a database's tables, rows, structure, queries and exports,
 * in the panel instead of phpMyAdmin.
 *
 * - View-only logins see tables and structure, never rows.
 * - Anything that changes data (editing a row, a write query) needs a recent
 *   "confirm it's you", is run as an account that can only reach this
 *   database, and goes in the audit log with what changed.
 * - Every request is kept (who, what, when) and shown under History.
 */
final class DataController extends Controller
{
    /** @return array<string, mixed> */
    private function database(Request $request): array
    {
        return Access::database((int) $request->param('id'));
    }

    private function requests(): Requests
    {
        return new Requests($this->db());
    }

    public function show(Request $request): Response
    {
        $database = $this->database($request);
        $site = $database['site_id'] ? $this->db()->first('SELECT id, domain FROM sites WHERE id = ?', [$database['site_id']]) : null;
        return $this->view('databases/data', [
            'title' => "{$database['name']} · Data",
            'database' => $database,
            'site' => $site,
            'server' => $database['server_id'] ? $this->db()->scalar('SELECT name FROM servers WHERE id = ?', [$database['server_id']]) : null,
            'viewOnly' => Auth::viewOnly(),
            'saved' => Auth::viewOnly() ? [] : $this->db()->all('SELECT q.id, q.name, q.query, u.name AS user_name FROM db_saved_queries q LEFT JOIN users u ON u.id = q.user_id WHERE q.database_id = ? ORDER BY q.name', [$database['id']]),
            'exports' => Auth::viewOnly() ? [] : $this->exportsOf((int) $database['id']),
            'maxRows' => Browser::maxRows(),
            'timeout' => Browser::timeout(),
            'scripts' => ['/assets/data.js'],
        ]);
    }

    public function tables(Request $request): Response
    {
        $database = $this->database($request);
        return $this->answer(fn () => $this->requests()->ask($database, 'tables', [], Auth::id() ?: null, false, 'Listed tables'));
    }

    public function structure(Request $request): Response
    {
        $database = $this->database($request);
        $table = $request->string('table');
        return $this->answer(fn () => $this->requests()->ask($database, 'structure', ['table' => $table], Auth::id() ?: null, false, "Structure of {$table}"));
    }

    public function rows(Request $request): Response
    {
        $database = $this->database($request);
        if (Auth::viewOnly()) {
            return Response::json(['error' => 'View-only logins can see the structure, not the rows.'], 403);
        }
        $filters = json_decode($request->string('filters', '[]'), true);
        $req = [
            'table' => $request->string('table'),
            'page' => max(1, $request->int('page', 1)),
            'per' => $request->int('per', 50),
            'sort' => $request->string('sort'),
            'dir' => $request->string('dir') === 'desc' ? 'desc' : 'asc',
            'filters' => is_array($filters) ? array_values($filters) : [],
            'search' => mb_substr($request->string('search'), 0, 200),
        ];
        $summary = "Browsed {$req['table']}, page {$req['page']}" . ($req['filters'] || $req['search'] !== '' ? ' (filtered)' : '');
        return $this->answer(fn () => $this->requests()->ask($database, 'rows', $req, Auth::id() ?: null, false, $summary));
    }

    public function query(Request $request): Response
    {
        $database = $this->database($request);
        $sql = (string) ($request->post['sql'] ?? '');
        try {
            $sql = Browser::single($sql);
        } catch (BrowserException $e) {
            return Response::json(['error' => $e->getMessage()], 422);
        }
        $write = !Browser::isRead($sql);
        if ($write && ($confirm = $this->needsConfirm($database)) !== null) {
            return $confirm;
        }
        $response = $this->answer(fn () => $this->requests()->ask($database, 'query', ['sql' => $sql], Auth::id() ?: null, $write, $sql));
        if ($write) {
            $data = json_decode((string) $response->body, true);
            Auth::audit('database.query', "{$database['name']}: " . mb_substr($sql, 0, 700) . (isset($data['error']) ? ' (failed: ' . mb_substr((string) $data['error'], 0, 150) . ')' : (isset($data['affected']) ? " ({$data['affected']} rows)" : '')));
        }
        return $response;
    }

    public function save(Request $request): Response
    {
        $database = $this->database($request);
        if (($confirm = $this->needsConfirm($database)) !== null) {
            return $confirm;
        }
        $table = $request->string('table');
        $key = json_decode((string) ($request->post['key'] ?? 'null'), true);
        $values = json_decode((string) ($request->post['values'] ?? '{}'), true);
        if (!is_array($values) || ($key !== null && !is_array($key))) {
            return Response::json(['error' => 'Bad request.'], 400);
        }
        $summary = $key === null
            ? "INSERT INTO {$table}: " . implode(', ', array_keys($values))
            : "UPDATE {$table} WHERE " . self::keyText($key) . ': ' . implode(', ', array_keys($values));
        $response = $this->answer(fn () => $this->requests()->ask($database, 'save', ['table' => $table, 'key' => $key, 'values' => $values], Auth::id() ?: null, true, $summary));
        $data = json_decode((string) $response->body, true);
        if (!isset($data['error'])) {
            Auth::audit($key === null ? 'database.row_insert' : 'database.row_update', "{$database['name']}.{$table}" . ($key !== null ? ' ' . self::keyText($key) : '') . ': ' . self::changes($data['before'] ?? null, $data['after'] ?? null));
        }
        return $response;
    }

    public function delete(Request $request): Response
    {
        $database = $this->database($request);
        if (($confirm = $this->needsConfirm($database)) !== null) {
            return $confirm;
        }
        $table = $request->string('table');
        $key = json_decode((string) ($request->post['key'] ?? 'null'), true);
        if (!is_array($key)) {
            return Response::json(['error' => 'Bad request.'], 400);
        }
        $response = $this->answer(fn () => $this->requests()->ask($database, 'delete', ['table' => $table, 'key' => $key], Auth::id() ?: null, true, "DELETE FROM {$table} WHERE " . self::keyText($key)));
        $data = json_decode((string) $response->body, true);
        if (!isset($data['error'])) {
            Auth::audit('database.row_delete', "{$database['name']}.{$table} " . self::keyText($key) . ': ' . self::changes($data['before'] ?? null, null));
        }
        return $response;
    }

    /** Who looked at or changed what, newest first. */
    public function history(Request $request): Response
    {
        $database = $this->database($request);
        if (Auth::viewOnly()) {
            return Response::json(['error' => 'View-only logins can see the structure, not the history.'], 403);
        }
        $rows = $this->db()->all(
            "SELECT r.id, r.kind, r.summary, r.writes, r.status, r.rows_returned, r.affected, r.duration_ms, r.error, r.created_at, u.name AS user_name
               FROM db_requests r LEFT JOIN users u ON u.id = r.user_id
              WHERE r.database_id = ? AND r.kind IN ('rows','query','save','delete') ORDER BY r.id DESC LIMIT 150",
            [$database['id']],
        );
        return Response::json(['history' => array_map(static fn ($r) => [
            'id' => (int) $r['id'], 'kind' => $r['kind'], 'summary' => $r['summary'], 'writes' => (bool) $r['writes'], 'status' => $r['status'],
            'rows' => $r['rows_returned'] === null ? null : (int) $r['rows_returned'], 'affected' => $r['affected'] === null ? null : (int) $r['affected'],
            'ms' => $r['duration_ms'] === null ? null : (int) $r['duration_ms'], 'error' => $r['error'], 'at' => substr((string) $r['created_at'], 0, 19), 'user' => $r['user_name'],
        ], $rows)]);
    }

    public function saveQuery(Request $request): Response
    {
        $database = $this->database($request);
        $name = trim(mb_substr($request->string('name'), 0, 120));
        $sql = trim((string) ($request->post['sql'] ?? ''));
        if ($name === '' || $sql === '' || strlen($sql) > 65000) {
            return Response::json(['error' => 'Give the query a name.'], 422);
        }
        $existing = $this->db()->scalar('SELECT id FROM db_saved_queries WHERE database_id = ? AND name = ?', [$database['id'], $name]);
        if ($existing) {
            $this->db()->update('db_saved_queries', ['query' => $sql, 'user_id' => Auth::id() ?: null], 'id = ?', [$existing]);
            $id = (int) $existing;
        } else {
            $id = $this->db()->insert('db_saved_queries', ['database_id' => $database['id'], 'user_id' => Auth::id() ?: null, 'name' => $name, 'query' => $sql, 'created_at' => gmdate('Y-m-d H:i:s')]);
        }
        return Response::json(['id' => $id, 'name' => $name, 'query' => $sql]);
    }

    public function deleteQuery(Request $request): Response
    {
        $database = $this->database($request);
        $this->db()->query('DELETE FROM db_saved_queries WHERE id = ? AND database_id = ?', [(int) $request->param('query'), $database['id']]);
        return Response::json(['ok' => true]);
    }

    // ------------------------------------------------------------ exports

    public function export(Request $request): Response
    {
        $database = $this->database($request);
        $scope = $request->string('scope');
        try {
            $id = (new Exports($this->db()))->request(
                $database,
                $scope,
                $request->string('table') ?: null,
                isset($request->post['sql']) ? (string) $request->post['sql'] : null,
                $request->string('format', 'sql'),
                Auth::id() ?: null,
                $this->jobs(),
            );
        } catch (ValidationException $e) {
            return Response::json(['error' => implode(' ', $e->errors)], 422);
        }
        $export = $this->db()->first('SELECT * FROM db_exports WHERE id = ?', [$id]);
        Auth::audit('database.export', "{$database['name']}: " . match ($export['scope']) {
            'database' => 'whole database',
            'table' => "table {$export['table_name']}",
            default => 'query ' . mb_substr((string) $export['query'], 0, 600),
        } . " as {$export['filename']}");
        \ManageHost\Security\AccountWatch::exported($database, $export, false);
        return Response::json(['export' => self::exportRow($export)]);
    }

    public function exports(Request $request): Response
    {
        $database = $this->database($request);
        return Response::json(['exports' => $this->exportsOf((int) $database['id'])]);
    }

    public function download(Request $request): Response
    {
        $row = $this->db()->first('SELECT * FROM db_exports WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        $database = Access::database((int) $row['database_id']);
        if (Auth::viewOnly()) {
            throw new HttpException(403, 'View-only logins can\'t download data.');
        }
        $export = (new Exports($this->db()))->available((int) $row['id']);
        if ($export === null) {
            return $this->redirect("/databases/{$database['id']}/data#exports", 'That export has expired: make it again.', 'error');
        }
        $this->db()->query('UPDATE db_exports SET downloads = downloads + 1 WHERE id = ?', [$export['id']]);
        Auth::audit('database.export_download', "{$database['name']}: {$export['filename']}");
        \ManageHost\Security\AccountWatch::exported($database, $export, true);
        $path = Exports::path((int) $export['id']);
        set_time_limit(0);
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        header('Content-Type: ' . ($export['format'] === 'csv' ? 'text/csv; charset=utf-8' : 'application/gzip'));
        header('Content-Disposition: attachment; filename="' . str_replace('"', '', (string) $export['filename']) . '"');
        header('Content-Length: ' . filesize($path));
        header('Cache-Control: no-store');
        header('X-Accel-Buffering: no');
        $fh = fopen($path, 'rb');
        while (!feof($fh) && !connection_aborted()) {
            echo fread($fh, 1048576);
            flush();
        }
        fclose($fh);
        exit;
    }

    /** The database's server sending a finished export (no session: its token and address). */
    public function receive(Request $request): Response
    {
        $body = fopen('php://input', 'rb');
        $received = (new Exports($this->db()))->receive((int) $request->param('id'), $request->string('token'), $request->ip(), $request->int('offset'), $body);
        return Response::json(['received' => $received]);
    }

    // ------------------------------------------------------------ helpers

    /** @return list<array<string, mixed>> */
    private function exportsOf(int $databaseId): array
    {
        return array_map([self::class, 'exportRow'], $this->db()->all(
            'SELECT e.*, u.name AS user_name FROM db_exports e LEFT JOIN users u ON u.id = e.user_id WHERE e.database_id = ? ORDER BY e.id DESC LIMIT 20',
            [$databaseId],
        ));
    }

    /** @param array<string, mixed> $e @return array<string, mixed> */
    private static function exportRow(array $e): array
    {
        $ready = $e['status'] === 'ready' && $e['expires_at'] !== null && strtotime($e['expires_at'] . ' UTC') > time();
        return [
            'id' => (int) $e['id'], 'scope' => $e['scope'], 'table' => $e['table_name'], 'format' => $e['format'], 'filename' => $e['filename'],
            'status' => $e['status'] === 'ready' && !$ready ? 'expired' : $e['status'],
            'size' => $e['size_bytes'] === null ? null : (int) $e['size_bytes'], 'rows' => $e['rows_written'] === null ? null : (int) $e['rows_written'],
            'error' => $e['error'], 'at' => $e['created_at'], 'expires' => $e['expires_at'], 'user' => $e['user_name'] ?? null, 'downloads' => (int) $e['downloads'],
            'url' => $ready ? "/exports/{$e['id']}/download" : null,
        ];
    }

    /** Changes need a recent "confirm it's you", like other sensitive actions. @param array<string, mixed> $database */
    private function needsConfirm(array $database): ?Response
    {
        if (Auth::confirmedRecently()) {
            return null;
        }
        Session::put('_confirm_back', "/databases/{$database['id']}/data");
        return Response::json(['error' => 'Confirm it\'s you first, then run it again.', 'confirm' => '/confirm'], 403);
    }

    /** @param \Closure(): array<string, mixed> $fn */
    private function answer(\Closure $fn): Response
    {
        try {
            return Response::json($fn());
        } catch (BrowserException $e) {
            return Response::json(['error' => $e->getMessage()], 422);
        }
    }

    /** @param array<string, mixed> $key */
    private static function keyText(array $key): string
    {
        $parts = [];
        foreach ($key as $k => $v) {
            $parts[] = $k . '=' . (is_scalar($v) ? mb_substr((string) $v, 0, 60) : '?');
        }
        return implode(', ', $parts);
    }

    /**
     * What changed, for the audit log: column: old → new, values shortened and
     * passwords, tokens and the like left out.
     * @param array<string, mixed>|null $before @param array<string, mixed>|null $after
     */
    public static function changes(?array $before, ?array $after): string
    {
        $show = static function (mixed $v, string $col): string {
            if (Browser::sensitive($col)) {
                return '(hidden)';
            }
            if ($v === null) {
                return 'NULL';
            }
            if (is_array($v)) {
                return isset($v['bin']) ? "({$v['bin']} bytes)" : '(long text)';
            }
            $v = (string) $v;
            return "'" . (mb_strlen($v) > 60 ? mb_substr($v, 0, 57) . '…' : $v) . "'";
        };
        $parts = [];
        if ($before !== null && $after !== null) {
            foreach ($after as $col => $v) {
                if (($before[$col] ?? null) !== $v) {
                    $parts[] = "{$col}: " . $show($before[$col] ?? null, (string) $col) . ' → ' . $show($v, (string) $col);
                }
            }
            return $parts === [] ? 'no change' : implode('; ', $parts);
        }
        foreach (($after ?? $before ?? []) as $col => $v) {
            $parts[] = "{$col}=" . $show($v, (string) $col);
        }
        return ($after !== null ? 'added ' : 'was ') . implode(', ', $parts);
    }
}
