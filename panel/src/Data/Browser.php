<?php
declare(strict_types=1);

namespace ManageHost\Data;

use ManageHost\Core\Config;
use mysqli;
use mysqli_result;
use PDO;

/**
 * Answers the panel's Data tab on the server that holds the database.
 *
 * Nothing here runs as MySQL root against the customer's data. Each database
 * gets two local accounts, made the first time they're needed and given a new
 * random password whenever the agent starts:
 *  - mh_ro_<id>: SELECT and SHOW VIEW on that database alone, in read-only
 *    transactions (browsing, structure, read queries);
 *  - mh_rw_<id>: rows and tables in that database alone (edits and write
 *    queries the panel has already had the person confirm). No views,
 *    triggers or routines: those would be owned by this account.
 * Neither can read files (no FILE privilege; LOCAL INFILE is off in the
 * client), reach another database, or see other sessions. The accounts are
 * made with the binary log off, so they stay on this server.
 *
 * Every statement has a time limit: SELECTs through max_execution_time,
 * anything else is run asynchronously and stopped with KILL QUERY.
 */
final class Browser
{
    /** Longest value sent back, in bytes (longer ones are cut and marked). */
    public const MAX_CELL = 20000;
    /** Most bytes of rows sent back for one request. */
    public const MAX_RESULT = 4 * 1048576;

    private const READ_GRANTS = 'SELECT, SHOW VIEW';
    private const WRITE_GRANTS = 'SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES, CREATE TEMPORARY TABLES, LOCK TABLES, SHOW VIEW';

    /** @var array<string, mysqli> */
    private static array $links = [];

    private readonly string $name;
    private readonly int $id;

    /** @param array<string, mixed> $database */
    public function __construct(private readonly PDO $root, array $database, private readonly ?string $socket = null)
    {
        $name = (string) $database['name'];
        if (!preg_match('/^[A-Za-z0-9_]{1,64}$/D', $name)) {
            throw new BrowserException('Invalid database name');
        }
        $this->name = $name;
        $this->id = (int) $database['id'];
    }

    public static function maxRows(): int
    {
        return max(10, min(10000, (int) Config::get('data_browser.max_rows', 1000)));
    }

    public static function timeout(): int
    {
        return max(2, min(300, (int) Config::get('data_browser.timeout', 30)));
    }

    /**
     * @param array<string, mixed> $req
     * @return array<string, mixed>
     */
    public function handle(string $kind, array $req): array
    {
        return match ($kind) {
            'tables' => $this->tables(),
            'structure' => $this->structure((string) ($req['table'] ?? '')),
            'rows' => $this->rows($req),
            'query' => $this->query((string) ($req['sql'] ?? ''), (bool) ($req['write'] ?? false)),
            'save' => $this->save((string) ($req['table'] ?? ''), isset($req['key']) && is_array($req['key']) ? $req['key'] : null, (array) ($req['values'] ?? [])),
            'delete' => $this->delete((string) ($req['table'] ?? ''), (array) ($req['key'] ?? [])),
            default => throw new BrowserException("Unknown request: {$kind}"),
        };
    }

    // ------------------------------------------------------------ what's there

    /** @return array<string, mixed> */
    public function tables(): array
    {
        $stmt = $this->root->prepare(
            'SELECT TABLE_NAME AS name, TABLE_TYPE AS type, ENGINE AS engine, TABLE_ROWS AS row_estimate, DATA_LENGTH AS data_bytes, INDEX_LENGTH AS index_bytes,
                    TABLE_COLLATION AS collation, TABLE_COMMENT AS comment, UPDATE_TIME AS updated
               FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME',
        );
        $stmt->execute([$this->name]);
        $tables = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $t) {
            $tables[] = [
                'name' => (string) $t['name'],
                'view' => $t['type'] === 'VIEW',
                'engine' => $t['engine'],
                'rows' => $t['row_estimate'] === null ? null : (int) $t['row_estimate'],
                'bytes' => (int) $t['data_bytes'] + (int) $t['index_bytes'],
                'collation' => $t['collation'],
                'comment' => $t['type'] === 'VIEW' ? '' : (string) $t['comment'],
            ];
        }
        $size = $this->root->prepare('SELECT COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?');
        $size->execute([$this->name]);
        return ['tables' => $tables, 'bytes' => (int) $size->fetchColumn()];
    }

    /** @return array<string, mixed> */
    public function structure(string $table): array
    {
        $info = $this->table($table);
        $columns = $this->columns($table);
        $stmt = $this->root->prepare(
            'SELECT INDEX_NAME AS name, NON_UNIQUE AS non_unique, SEQ_IN_INDEX AS seq, COLUMN_NAME AS col, SUB_PART AS sub_part, INDEX_TYPE AS type, CARDINALITY AS cardinality, EXPRESSION AS expr
               FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY INDEX_NAME = \'PRIMARY\' DESC, INDEX_NAME, SEQ_IN_INDEX',
        );
        $stmt->execute([$this->name, $table]);
        $indexes = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $n = (string) $r['name'];
            $indexes[$n] ??= ['name' => $n, 'unique' => (int) $r['non_unique'] === 0, 'type' => $r['type'], 'columns' => [], 'cardinality' => null];
            $indexes[$n]['columns'][] = $r['col'] !== null ? $r['col'] . ($r['sub_part'] ? "({$r['sub_part']})" : '') : '(' . $r['expr'] . ')';
            $indexes[$n]['cardinality'] = $r['cardinality'] === null ? null : (int) $r['cardinality'];
        }
        $fk = $this->root->prepare(
            'SELECT k.CONSTRAINT_NAME AS name, k.COLUMN_NAME AS col, k.REFERENCED_TABLE_NAME AS ref_table, k.REFERENCED_COLUMN_NAME AS ref_col, r.UPDATE_RULE AS on_update, r.DELETE_RULE AS on_delete
               FROM information_schema.KEY_COLUMN_USAGE k
               JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME
              WHERE k.TABLE_SCHEMA = ? AND k.TABLE_NAME = ? AND k.REFERENCED_TABLE_NAME IS NOT NULL ORDER BY k.CONSTRAINT_NAME, k.ORDINAL_POSITION',
        );
        $fk->execute([$this->name, $table]);
        $foreign = [];
        foreach ($fk->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $n = (string) $r['name'];
            $foreign[$n] ??= ['name' => $n, 'columns' => [], 'table' => $r['ref_table'], 'references' => [], 'on_update' => $r['on_update'], 'on_delete' => $r['on_delete']];
            $foreign[$n]['columns'][] = $r['col'];
            $foreign[$n]['references'][] = $r['ref_col'];
        }
        $by = $this->root->prepare(
            'SELECT DISTINCT TABLE_NAME AS t, COLUMN_NAME AS c, REFERENCED_COLUMN_NAME AS rc FROM information_schema.KEY_COLUMN_USAGE
              WHERE TABLE_SCHEMA = ? AND REFERENCED_TABLE_SCHEMA = ? AND REFERENCED_TABLE_NAME = ? ORDER BY TABLE_NAME',
        );
        $by->execute([$this->name, $this->name, $table]);
        $create = null;
        $res = $this->link(false)->query('SHOW CREATE TABLE ' . self::ident($table));
        if ($res instanceof mysqli_result) {
            $row = $res->fetch_row();
            $create = $row[1] ?? null;
            $res->free();
        }
        return [
            'table' => $info,
            'columns' => $columns,
            'indexes' => array_values($indexes),
            'foreign' => array_values($foreign),
            'referenced_by' => array_map(static fn ($r) => ['table' => $r['t'], 'column' => $r['c'], 'references' => $r['rc']], $by->fetchAll(PDO::FETCH_ASSOC)),
            'create' => $create,
        ];
    }

    // ------------------------------------------------------------ rows

    /**
     * One page of a table, sorted and filtered.
     * @param array<string, mixed> $req
     * @return array<string, mixed>
     */
    public function rows(array $req): array
    {
        $table = (string) ($req['table'] ?? '');
        $info = $this->table($table);
        $columns = $this->columns($table);
        $names = array_column($columns, 'name');
        $per = max(1, min(500, (int) ($req['per'] ?? 50)));
        $page = max(1, (int) ($req['page'] ?? 1));
        [$where, $params] = self::where($columns, (array) ($req['filters'] ?? []), (string) ($req['search'] ?? ''));
        $order = '';
        $sort = (string) ($req['sort'] ?? '');
        $key = array_values(array_column(array_filter($columns, static fn ($c) => $c['primary']), 'name'));
        if ($sort !== '' && in_array($sort, $names, true)) {
            $order = ' ORDER BY ' . self::ident($sort) . (strtolower((string) ($req['dir'] ?? 'asc')) === 'desc' ? ' DESC' : ' ASC');
            foreach ($key as $k) {
                $order .= $k !== $sort ? ', ' . self::ident($k) : '';
            }
        } elseif ($key !== []) {
            $order = ' ORDER BY ' . implode(', ', array_map([self::class, 'ident'], $key));
        }
        $sql = 'SELECT * FROM ' . self::ident($table) . ($where !== '' ? " WHERE {$where}" : '') . $order . ' LIMIT ' . $per . ' OFFSET ' . (($page - 1) * $per);
        $link = $this->link(false);
        [$cols, $rows] = $this->select($link, $sql, $params, $per);

        // Counting a big table can take longer than the page: use MySQL's estimate when nothing is filtered.
        $approx = false;
        if ($where === '' && ($info['rows'] ?? 0) > 200000) {
            $total = (int) $info['rows'];
            $approx = true;
        } else {
            [, $count] = $this->select($link, 'SELECT COUNT(*) AS n FROM ' . self::ident($table) . ($where !== '' ? " WHERE {$where}" : ''), $params, 1);
            $total = (int) ($count[0][0] ?? 0);
        }
        return [
            'table' => $info,
            'columns' => $columns,
            'key' => $key,
            'rows' => $rows,
            'total' => $total,
            'approx' => $approx,
            'page' => $page,
            'per' => $per,
            'result_columns' => $cols,
        ];
    }

    /**
     * Change one row (by its primary key) or add one. Returns the row before and after, for the log.
     * @param array<string, mixed>|null $key @param array<string, mixed> $values
     * @return array<string, mixed>
     */
    public function save(string $table, ?array $key, array $values): array
    {
        $info = $this->table($table);
        if ($info['view']) {
            throw new BrowserException('Views can\'t be edited here.');
        }
        $columns = array_column($this->columns($table), null, 'name');
        $set = [];
        foreach ($values as $col => $v) {
            $col = (string) $col;
            if (!isset($columns[$col])) {
                throw new BrowserException("{$table} has no column {$col}");
            }
            if ($columns[$col]['generated']) {
                continue;
            }
            $null = is_array($v) ? (bool) ($v['null'] ?? false) : $v === null;
            $value = is_array($v) ? ($v['value'] ?? null) : $v;
            if ($null && !$columns[$col]['nullable']) {
                throw new BrowserException("{$col} can't be empty (NULL).");
            }
            $set[$col] = $null ? null : (string) $value;
        }
        if ($set === []) {
            throw new BrowserException('Nothing to save.');
        }
        $link = $this->link(true);
        $insertId = null;
        $link->begin_transaction();
        try {
            $before = null;
            if ($key !== null) {
                [$where, $params] = $this->keyWhere($table, $columns, $key);
                $before = $this->one($link, 'SELECT * FROM ' . self::ident($table) . " WHERE {$where} FOR UPDATE", $params);
                if ($before === null) {
                    throw new BrowserException('That row is no longer there (someone changed or deleted it). Reload and try again.');
                }
                $sql = 'UPDATE ' . self::ident($table) . ' SET ' . implode(', ', array_map(static fn ($c) => self::ident((string) $c) . ' = ?', array_keys($set))) . " WHERE {$where} LIMIT 1";
                $affected = $this->exec($link, $sql, [...array_values($set), ...$params]);
                $after = $this->one($link, 'SELECT * FROM ' . self::ident($table) . ' WHERE ' . $this->keyWhere($table, $columns, self::newKey($key, $set))[0], $this->keyWhere($table, $columns, self::newKey($key, $set))[1]);
            } else {
                $sql = 'INSERT INTO ' . self::ident($table) . ' (' . implode(', ', array_map(static fn ($c) => self::ident((string) $c), array_keys($set))) . ') VALUES (' . implode(', ', array_fill(0, count($set), '?')) . ')';
                $affected = $this->exec($link, $sql, array_values($set));
                $insertId = (string) $link->insert_id;
                $after = null;
                $pk = array_values(array_filter($columns, static fn ($c) => $c['primary']));
                if ($pk !== []) {
                    $k = [];
                    foreach ($pk as $c) {
                        $k[$c['name']] = array_key_exists($c['name'], $set) ? $set[$c['name']] : ($c['auto'] ? $insertId : null);
                    }
                    if (!in_array(null, $k, true)) {
                        [$w, $p] = $this->keyWhere($table, $columns, $k);
                        $after = $this->one($link, 'SELECT * FROM ' . self::ident($table) . " WHERE {$w}", $p);
                    }
                }
            }
            $link->commit();
        } catch (\Throwable $e) {
            $link->rollback();
            throw $e instanceof \mysqli_sql_exception ? new BrowserException($e->getMessage()) : $e;
        }
        return ['affected' => $affected, 'before' => $before, 'after' => $after, 'insert_id' => $key === null && $insertId !== '0' ? $insertId : null];
    }

    /**
     * Delete one row by its primary key.
     * @param array<string, mixed> $key
     * @return array<string, mixed>
     */
    public function delete(string $table, array $key): array
    {
        $info = $this->table($table);
        if ($info['view']) {
            throw new BrowserException('Views can\'t be edited here.');
        }
        $columns = array_column($this->columns($table), null, 'name');
        [$where, $params] = $this->keyWhere($table, $columns, $key);
        $link = $this->link(true);
        $link->begin_transaction();
        try {
            $before = $this->one($link, 'SELECT * FROM ' . self::ident($table) . " WHERE {$where} FOR UPDATE", $params);
            if ($before === null) {
                throw new BrowserException('That row is no longer there.');
            }
            $affected = $this->exec($link, 'DELETE FROM ' . self::ident($table) . " WHERE {$where} LIMIT 1", $params);
            $link->commit();
        } catch (\Throwable $e) {
            $link->rollback();
            throw $e instanceof \mysqli_sql_exception ? new BrowserException($e->getMessage()) : $e;
        }
        return ['affected' => $affected, 'before' => $before];
    }

    // ------------------------------------------------------------ queries

    /**
     * One statement, as typed. Reads run as the read-only account; anything
     * else only when the panel says it's a confirmed write.
     * @return array<string, mixed>
     */
    public function query(string $sql, bool $write): array
    {
        $sql = self::single($sql);
        $reads = self::isRead($sql);
        if (!$reads && !$write) {
            throw new BrowserException('This statement changes the database: confirm it\'s you to run it.');
        }
        $started = microtime(true);
        if ($reads) {
            $link = $this->link(false);
            [$cols, $rows, $more] = $this->stream($link, $sql);
            return ['columns' => $cols, 'rows' => $rows, 'more' => $more, 'affected' => null, 'ms' => (int) round((microtime(true) - $started) * 1000), 'write' => false];
        }
        $link = $this->link(true);
        $result = $this->async($link, $sql);
        $out = ['columns' => [], 'rows' => [], 'more' => false, 'affected' => null, 'ms' => 0, 'write' => true, 'warnings' => (int) $link->warning_count];
        if ($result instanceof mysqli_result) {
            [$out['columns'], $out['rows'], $out['more']] = $this->collect($result, self::maxRows());
            $result->free();
        } else {
            $out['affected'] = (int) $link->affected_rows;
            $out['insert_id'] = $link->insert_id ? (string) $link->insert_id : null;
        }
        while ($link->more_results() && $link->next_result()) {
            // A CALL's trailing status result.
        }
        $out['ms'] = (int) round((microtime(true) - $started) * 1000);
        return $out;
    }

    /** Read statements: run as the read-only account (which would refuse anything else anyway). */
    public static function isRead(string $sql): bool
    {
        $s = self::stripLeading($sql);
        if (!preg_match('/^\(*\s*([A-Za-z]+)/', $s, $m)) {
            return false;
        }
        $first = strtoupper($m[1]);
        if ($first === 'WITH') {
            // WITH … SELECT reads; WITH … UPDATE/DELETE doesn't.
            return !preg_match('/\)\s*(UPDATE|DELETE|INSERT|REPLACE)\b/i', self::blankStrings($s));
        }
        if ($first === 'SELECT' && preg_match('/\bINTO\s+(OUTFILE|DUMPFILE)\b/i', self::blankStrings($s))) {
            return false;
        }
        return in_array($first, ['SELECT', 'SHOW', 'DESCRIBE', 'DESC', 'EXPLAIN', 'TABLE', 'VALUES', 'CHECKSUM', 'HELP'], true);
    }

    /**
     * One statement only: a trailing semicolon is fine, a second statement isn't.
     * Loading files is refused outright.
     */
    public static function single(string $sql): string
    {
        $sql = trim($sql);
        while (str_ends_with($sql, ';')) {
            $sql = rtrim(substr($sql, 0, -1));
        }
        if ($sql === '' || self::stripLeading($sql) === '') {
            throw new BrowserException('Type a statement to run.');
        }
        if (strlen($sql) > 1048576) {
            throw new BrowserException('That statement is too long (1 MB at most).');
        }
        if (str_contains(self::blankStrings($sql), ';')) {
            throw new BrowserException('Run one statement at a time.');
        }
        $s = strtoupper(self::stripLeading($sql));
        if (preg_match('/^(LOAD\s+(DATA|XML)|SELECT\b.*\bINTO\s+(OUTFILE|DUMPFILE))/s', self::blankStrings($s))) {
            throw new BrowserException('Reading or writing files on the server isn\'t allowed. Use Import or Export instead.');
        }
        if (preg_match('/^(USE|GRANT|REVOKE|CREATE\s+(USER|ROLE|DATABASE|SCHEMA)|DROP\s+(USER|ROLE|DATABASE|SCHEMA)|SET\s+(GLOBAL|PERSIST|PASSWORD)|SHUTDOWN|KILL|INSTALL|UNINSTALL|CLONE|RESTART)\b/', $s)) {
            throw new BrowserException('That statement acts outside this database and isn\'t allowed here.');
        }
        return $sql;
    }

    /** The statement without leading whitespace and comments. */
    private static function stripLeading(string $sql): string
    {
        $prev = null;
        while ($prev !== $sql) {
            $prev = $sql;
            $sql = ltrim($sql);
            $sql = (string) preg_replace('/^(?:--[^\n]*(?:\n|$)|#[^\n]*(?:\n|$)|\/\*(?!!).*?\*\/)/s', '', $sql);
        }
        return $sql;
    }

    /** Quoted strings, quoted names and comments replaced by blanks, so keywords inside them don't count. */
    public static function blankStrings(string $sql): string
    {
        return (string) preg_replace_callback(
            '/\'(?:[^\'\\\\]|\\\\.|\'\')*\'|"(?:[^"\\\\]|\\\\.|"")*"|`(?:[^`]|``)*`|--[^\n]*|#[^\n]*|\/\*.*?\*\//s',
            static fn ($m) => str_repeat(' ', strlen($m[0])),
            $sql,
        );
    }

    // ------------------------------------------------------------ helpers

    /**
     * WHERE for the rows view: filters (column, operator, value) ANDed; the search box matches any text column.
     * @param list<array<string, mixed>> $columns @param array<int, mixed> $filters
     * @return array{0: string, 1: list<string>}
     */
    public static function where(array $columns, array $filters, string $search): array
    {
        $byName = array_column($columns, null, 'name');
        $parts = [];
        $params = [];
        foreach (array_slice($filters, 0, 20) as $f) {
            if (!is_array($f)) {
                continue;
            }
            $col = (string) ($f['column'] ?? '');
            $op = (string) ($f['op'] ?? '=');
            $value = (string) ($f['value'] ?? '');
            if (!isset($byName[$col])) {
                throw new BrowserException("There is no column {$col}.");
            }
            $c = self::ident($col);
            switch ($op) {
                case '=': case '!=': case '<': case '<=': case '>': case '>=':
                    $parts[] = "{$c} " . ($op === '!=' ? '<>' : $op) . ' ?';
                    $params[] = $value;
                    break;
                case 'contains': case 'not_contains': case 'starts': case 'ends':
                    $like = addcslashes($value, '\\%_');
                    $parts[] = "{$c} " . ($op === 'not_contains' ? 'NOT LIKE' : 'LIKE') . ' ?';
                    $params[] = match ($op) { 'starts' => "{$like}%", 'ends' => "%{$like}", default => "%{$like}%" };
                    break;
                case 'null':
                    $parts[] = "{$c} IS NULL";
                    break;
                case 'not_null':
                    $parts[] = "{$c} IS NOT NULL";
                    break;
                default:
                    throw new BrowserException("Unknown filter: {$op}");
            }
        }
        $search = trim($search);
        if ($search !== '') {
            $any = [];
            $like = '%' . addcslashes($search, '\\%_') . '%';
            foreach ($columns as $c) {
                if ($c['text']) {
                    $any[] = self::ident((string) $c['name']) . ' LIKE ?';
                    $params[] = $like;
                } elseif ($c['numeric'] && is_numeric($search)) {
                    $any[] = self::ident((string) $c['name']) . ' = ?';
                    $params[] = $search;
                }
            }
            $parts[] = $any === [] ? '0 = 1' : '(' . implode(' OR ', $any) . ')';
        }
        return [implode(' AND ', $parts), $params];
    }

    public static function ident(string $name): string
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }

    /** @return array<string, mixed> */
    private function table(string $table): array
    {
        if ($table === '' || strlen($table) > 64) {
            throw new BrowserException('Choose a table.');
        }
        $stmt = $this->root->prepare(
            'SELECT TABLE_NAME AS name, TABLE_TYPE AS type, ENGINE AS engine, TABLE_ROWS AS row_estimate, DATA_LENGTH AS data_bytes, INDEX_LENGTH AS index_bytes,
                    AUTO_INCREMENT AS auto_increment, TABLE_COLLATION AS collation, CREATE_TIME AS created, UPDATE_TIME AS updated, TABLE_COMMENT AS comment
               FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?',
        );
        $stmt->execute([$this->name, $table]);
        $t = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($t === false) {
            throw new BrowserException("There is no table {$table} in this database.");
        }
        return [
            'name' => (string) $t['name'], 'view' => $t['type'] === 'VIEW', 'engine' => $t['engine'],
            'rows' => $t['row_estimate'] === null ? null : (int) $t['row_estimate'],
            'data_bytes' => (int) $t['data_bytes'], 'index_bytes' => (int) $t['index_bytes'],
            'auto_increment' => $t['auto_increment'] === null ? null : (int) $t['auto_increment'],
            'collation' => $t['collation'], 'created' => $t['created'], 'updated' => $t['updated'],
            'comment' => $t['type'] === 'VIEW' ? '' : (string) $t['comment'],
        ];
    }

    /** @return list<array<string, mixed>> */
    private function columns(string $table): array
    {
        $stmt = $this->root->prepare(
            'SELECT COLUMN_NAME AS name, DATA_TYPE AS data_type, COLUMN_TYPE AS type, IS_NULLABLE AS nullable, COLUMN_DEFAULT AS dflt, COLUMN_KEY AS ckey, EXTRA AS extra,
                    CHARACTER_MAXIMUM_LENGTH AS max_length, COLUMN_COMMENT AS comment, GENERATION_EXPRESSION AS gen
               FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION',
        );
        $stmt->execute([$this->name, $table]);
        $out = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $c) {
            $dt = strtolower((string) $c['data_type']);
            $out[] = [
                'name' => (string) $c['name'],
                'type' => (string) $c['type'],
                'data_type' => $dt,
                'nullable' => $c['nullable'] === 'YES',
                'default' => $c['dflt'],
                'primary' => $c['ckey'] === 'PRI',
                'key' => (string) $c['ckey'],
                'extra' => (string) $c['extra'],
                'auto' => str_contains((string) $c['extra'], 'auto_increment'),
                'generated' => (string) $c['gen'] !== '' || preg_match('/\b(VIRTUAL|STORED) GENERATED\b/i', (string) $c['extra']) === 1,
                'max_length' => $c['max_length'] === null ? null : (int) $c['max_length'],
                'comment' => (string) $c['comment'],
                'text' => in_array($dt, ['char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext', 'enum', 'set', 'json'], true),
                'numeric' => in_array($dt, ['tinyint', 'smallint', 'mediumint', 'int', 'integer', 'bigint', 'decimal', 'numeric', 'float', 'double', 'bit'], true),
                'binary' => in_array($dt, ['binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', 'geometry', 'point', 'linestring', 'polygon', 'multipoint', 'multilinestring', 'multipolygon', 'geometrycollection'], true),
                'options' => in_array($dt, ['enum', 'set'], true) ? self::options((string) $c['type']) : null,
                'sensitive' => self::sensitive((string) $c['name']),
            ];
        }
        return $out;
    }

    /** Column names whose values are hidden until clicked (passwords, tokens, card details). */
    public static function sensitive(string $column): bool
    {
        return preg_match('/(^|_|\b)(pass(word|wd|phrase)?|pwd|secret|token|api_?key|private_?key|hash|salt|otp|totp|mfa|2fa|card_?(number|no)|pan|cvv|cvc|iban|ssn|nin)(_|$|\b)/i', $column) === 1;
    }

    /** @return list<string> */
    private static function options(string $type): array
    {
        preg_match_all("/'((?:[^'\\\\]|\\\\.|'')*)'/", $type, $m);
        return array_map(static fn ($s) => str_replace("''", "'", $s), $m[1]);
    }

    /**
     * WHERE for one row by its primary key.
     * @param array<string, array<string, mixed>> $columns @param array<string, mixed> $key
     * @return array{0: string, 1: list<string>}
     */
    private function keyWhere(string $table, array $columns, array $key): array
    {
        $pk = array_values(array_filter($columns, static fn ($c) => $c['primary']));
        if ($pk === []) {
            throw new BrowserException("{$table} has no primary key, so a single row can't be picked out. Use a query instead.");
        }
        $parts = [];
        $params = [];
        foreach ($pk as $c) {
            if (!array_key_exists($c['name'], $key) || $key[$c['name']] === null || is_array($key[$c['name']])) {
                throw new BrowserException("The row's {$c['name']} is missing.");
            }
            $parts[] = self::ident($c['name']) . ' = ?';
            $params[] = (string) $key[$c['name']];
        }
        return [implode(' AND ', $parts), $params];
    }

    /** The key after an update that may have changed it. @param array<string, mixed> $key @param array<string, mixed> $set @return array<string, mixed> */
    private static function newKey(array $key, array $set): array
    {
        foreach ($key as $k => $v) {
            if (array_key_exists($k, $set)) {
                $key[$k] = $set[$k];
            }
        }
        return $key;
    }

    /**
     * A prepared SELECT (rows view, counts): at most $limit rows.
     * @param list<string> $params
     * @return array{0: list<array<string, mixed>>, 1: list<list<mixed>>}
     */
    private function select(mysqli $link, string $sql, array $params, int $limit): array
    {
        try {
            $stmt = $link->prepare($sql);
            if ($params !== []) {
                $stmt->bind_param(str_repeat('s', count($params)), ...$params);
            }
            $stmt->execute();
            $res = $stmt->get_result();
        } catch (\mysqli_sql_exception $e) {
            throw new BrowserException(self::friendly($e));
        }
        [$cols, $rows] = $this->collect($res, $limit);
        $res->free();
        $stmt->close();
        return [$cols, $rows];
    }

    /** @param list<string> $params @return array<string, mixed>|null */
    private function one(mysqli $link, string $sql, array $params): ?array
    {
        $stmt = $link->prepare($sql);
        if ($params !== []) {
            $stmt->bind_param(str_repeat('s', count($params)), ...$params);
        }
        $stmt->execute();
        $res = $stmt->get_result();
        $row = $res->fetch_assoc();
        $res->free();
        $stmt->close();
        if ($row === null) {
            return null;
        }
        return array_map(static fn ($v) => self::cell($v), $row);
    }

    /** @param list<string|null> $params */
    private function exec(mysqli $link, string $sql, array $params): int
    {
        try {
            $stmt = $link->prepare($sql);
            if ($params !== []) {
                $stmt->bind_param(str_repeat('s', count($params)), ...$params);
            }
            $stmt->execute();
            $n = $stmt->affected_rows;
            $stmt->close();
            return (int) $n;
        } catch (\mysqli_sql_exception $e) {
            throw new BrowserException(self::friendly($e));
        }
    }

    /**
     * A read query, streamed: stops after max rows and then cuts the server off,
     * so a SELECT * of a huge table neither fills memory nor keeps running.
     * @return array{0: list<array<string, mixed>>, 1: list<list<mixed>>, 2: bool}
     */
    private function stream(mysqli $link, string $sql): array
    {
        try {
            if (!$link->real_query($sql)) {
                throw new BrowserException($link->error);
            }
            $res = $link->use_result();
        } catch (\mysqli_sql_exception $e) {
            throw new BrowserException(self::friendly($e));
        }
        if (!$res instanceof mysqli_result) {
            return [[], [], false];
        }
        $max = self::maxRows();
        try {
            [$cols, $rows, $more] = $this->collect($res, $max);
        } catch (\mysqli_sql_exception $e) {
            $this->forget(false);
            throw new BrowserException(self::friendly($e));
        }
        if ($more) {
            // Stop the rest being sent, then drop this connection: it's mid-result.
            $this->kill($link);
            $this->forget(false);
        } else {
            $res->free();
        }
        return [$cols, $rows, $more];
    }

    /** Run a statement that may not be a SELECT, stopping it at the time limit. */
    private function async(mysqli $link, string $sql): mysqli_result|bool
    {
        $link->query($sql, MYSQLI_ASYNC);
        $deadline = microtime(true) + self::timeout();
        while (true) {
            $read = $error = $reject = [$link];
            $ready = mysqli::poll($read, $error, $reject, 0, 200000);
            if ($ready > 0 || $error !== [] || $reject !== []) {
                try {
                    return $link->reap_async_query();
                } catch (\mysqli_sql_exception $e) {
                    throw new BrowserException(self::friendly($e));
                }
            }
            if (microtime(true) > $deadline) {
                $this->kill($link);
                try {
                    $link->reap_async_query();
                } catch (\Throwable) {
                }
                $this->forget(true);
                throw new BrowserException('Stopped after ' . self::timeout() . ' seconds (data_browser.timeout). Anything it changed was rolled back.');
            }
        }
    }

    private function kill(mysqli $link): void
    {
        try {
            $this->root->exec('KILL QUERY ' . (int) $link->thread_id);
        } catch (\Throwable) {
        }
    }

    /**
     * Rows as lists of JSON-safe values: text as is (cut at MAX_CELL), other bytes as hex.
     * @return array{0: list<array<string, mixed>>, 1: list<list<mixed>>, 2: bool}
     */
    private function collect(mysqli_result $res, int $limit): array
    {
        $cols = array_map(static fn ($f) => ['name' => $f->name, 'table' => $f->orgtable ?: null, 'type' => (int) $f->type], $res->fetch_fields() ?: []);
        $rows = [];
        $bytes = 0;
        $more = false;
        while (($row = $res->fetch_row()) !== null) {
            if (count($rows) >= $limit || $bytes > self::MAX_RESULT) {
                $more = true;
                break;
            }
            $out = [];
            foreach ($row as $v) {
                $out[] = self::cell($v);
                $bytes += is_string($v) ? min(strlen($v), self::MAX_CELL) : 8;
            }
            $rows[] = $out;
        }
        return [$cols, $rows, $more];
    }

    /** One value for the panel: null, a string, or a marker for long or binary values. */
    public static function cell(mixed $v): mixed
    {
        if ($v === null || is_int($v) || is_float($v)) {
            return $v === null ? null : (string) $v;
        }
        $v = (string) $v;
        if (!mb_check_encoding($v, 'UTF-8')) {
            return ['bin' => strlen($v), 'hex' => bin2hex(substr($v, 0, 32))];
        }
        if (strlen($v) > self::MAX_CELL) {
            return ['cut' => strlen($v), 'text' => mb_strcut($v, 0, self::MAX_CELL)];
        }
        return $v;
    }

    private static function friendly(\mysqli_sql_exception $e): string
    {
        $m = $e->getMessage();
        if ($e->getCode() === 3024) {
            return 'Stopped after ' . self::timeout() . ' seconds (data_browser.timeout). Add a WHERE or a LIMIT, or an index.';
        }
        if (in_array($e->getCode(), [1142, 1044, 1227, 1370], true)) {
            return 'Not allowed here: ' . $m;
        }
        return $m;
    }

    // ------------------------------------------------------------ accounts

    /** The database's read-only or read-write account, connected. */
    public function link(bool $write): mysqli
    {
        $k = $this->id . ($write ? 'w' : 'r');
        if (isset(self::$links[$k])) {
            try {
                if (self::$links[$k]->query('SELECT 1')) {
                    return self::$links[$k];
                }
            } catch (\Throwable) {
            }
            unset(self::$links[$k]);
        }
        $user = ($write ? 'mh_rw_' : 'mh_ro_') . $this->id;
        $password = bin2hex(random_bytes(18));
        $account = "'{$user}'@'localhost'";
        $logBin = null;
        try {
            try {
                $logBin = (int) $this->root->query('SELECT @@SESSION.sql_log_bin')->fetchColumn();
                $this->root->exec('SET SESSION sql_log_bin = 0');
            } catch (\Throwable) {
                $logBin = null;
            }
            $this->root->exec("CREATE USER IF NOT EXISTS {$account} IDENTIFIED BY " . $this->root->quote($password));
            $this->root->exec("ALTER USER {$account} IDENTIFIED BY " . $this->root->quote($password) . ' WITH MAX_USER_CONNECTIONS 4');
            $this->root->exec("REVOKE ALL PRIVILEGES, GRANT OPTION FROM {$account}");
            $this->root->exec('GRANT ' . ($write ? self::WRITE_GRANTS : self::READ_GRANTS) . " ON `{$this->name}`.* TO {$account}");
        } finally {
            if ($logBin !== null) {
                $this->root->exec('SET SESSION sql_log_bin = ' . $logBin);
            }
        }
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
        $link = mysqli_init();
        $link->options(MYSQLI_OPT_LOCAL_INFILE, false);
        $link->options(MYSQLI_OPT_CONNECT_TIMEOUT, 5);
        $link->options(MYSQLI_OPT_INT_AND_FLOAT_NATIVE, false);
        $socket = $this->socket ?? (string) Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock');
        $link->real_connect('localhost', $user, $password, $this->name, 0, $socket);
        $link->set_charset('utf8mb4');
        $ms = self::timeout() * 1000;
        $link->query("SET SESSION max_execution_time = {$ms}, SESSION innodb_lock_wait_timeout = 10, SESSION lock_wait_timeout = 10, SESSION time_zone = '+00:00'");
        if (!$write) {
            $link->query('SET SESSION TRANSACTION READ ONLY');
        }
        return self::$links[$k] = $link;
    }

    private function forget(bool $write): void
    {
        $k = $this->id . ($write ? 'w' : 'r');
        if (isset(self::$links[$k])) {
            try {
                self::$links[$k]->close();
            } catch (\Throwable) {
            }
            unset(self::$links[$k]);
        }
    }

    /** Close every connection (the agent between rounds of work, and at exit). */
    public static function closeAll(): void
    {
        foreach (self::$links as $link) {
            try {
                $link->close();
            } catch (\Throwable) {
            }
        }
        self::$links = [];
    }

    /** Remove a database's accounts (it was deleted, or moved away). */
    public static function dropAccounts(PDO $root, int $databaseId): void
    {
        foreach (['mh_ro_', 'mh_rw_'] as $p) {
            try {
                $root->exec('SET SESSION sql_log_bin = 0');
                $root->exec("DROP USER IF EXISTS '{$p}{$databaseId}'@'localhost'");
            } catch (\Throwable) {
            } finally {
                try {
                    $root->exec('SET SESSION sql_log_bin = 1');
                } catch (\Throwable) {
                }
            }
        }
        unset(self::$links[$databaseId . 'r'], self::$links[$databaseId . 'w']);
    }
}
