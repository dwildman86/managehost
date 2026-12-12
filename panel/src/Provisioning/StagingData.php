<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use PDO;

/**
 * On the database server: copy production's databases into staging's own
 * (emptied first), then take the personal data out of the copies (Anonymiser).
 * Production is read with a consistent snapshot and never written.
 */
final class StagingData
{
    /** @var list<string> */
    private array $mysqlArgs = [];

    /** @param \Closure(): PDO $mysql root access to this server's MySQL */
    public function __construct(
        private readonly Database $db,
        private readonly System $system,
        private readonly \Closure $mysql,
    ) {
    }

    /** @param array<string, mixed> $payload refresh_id, copies (production name => staging name), password_hash, rules */
    public function run(array $payload, string $jobCreatedAt): void
    {
        $refresh = $this->db->first('SELECT * FROM staging_refreshes WHERE id = ?', [(int) ($payload['refresh_id'] ?? 0)])
            ?? throw new ProvisioningException('That staging refresh is not for this server');
        if (in_array($refresh['status'], ['done', 'failed'], true)) {
            return;
        }
        $copies = [];
        foreach ((array) ($payload['copies'] ?? []) as $from => $to) {
            if (!Validator::dbIdentifier((string) $from) || !Validator::dbIdentifier((string) $to) || $from === $to) {
                throw new ProvisioningException('Invalid database names for the staging refresh');
            }
            $copies[(string) $from] = (string) $to;
        }
        // Both on this server; staging's new copies may still be being created.
        foreach ($copies as $from => $to) {
            $source = $this->db->scalar('SELECT status FROM `databases` WHERE name = ?', [$from]);
            $copy = $this->db->scalar('SELECT status FROM `databases` WHERE name = ?', [$to]);
            if ($source !== 'active') {
                $this->fail($refresh, "Production's database {$from} isn't on this server or isn't active.");
                return;
            }
            if ($copy === 'error') {
                $this->fail($refresh, "Staging's database {$to} could not be created.");
                return;
            }
            if ($copy !== 'active') {
                if (strtotime("{$jobCreatedAt} UTC") < time() - 1800) {
                    $this->fail($refresh, "Staging's database {$to} was not ready within 30 minutes.");
                    return;
                }
                throw new DeferJob(15, "waiting for staging's database {$to}");
            }
        }
        $this->db->update('staging_refreshes', ['status' => 'copying'], 'id = ?', [$refresh['id']]);
        [$rules] = Anonymiser::rules((string) ($payload['rules'] ?? ''));
        $summary = [];
        $dir = rtrim((string) \ManageHost\Core\Config::get('paths.backups', '/var/backups/managehost'), '/') . "/staging-refresh-{$refresh['id']}";
        try {
            $this->system->ensureDir($dir, 0700, 'root', 'root');
            $this->mysqlArgs = [
                '--socket=' . \ManageHost\Core\Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock'),
                '--user=' . \ManageHost\Core\Config::get('provisioner.mysql_user', 'root'),
            ];
            $password = (string) \ManageHost\Core\Config::get('provisioner.mysql_password', '');
            if ($password !== '') {
                $this->system->writeFile("{$dir}/.my.cnf", "[client]\npassword=\"" . addcslashes($password, "\"\\") . "\"\n", 0600, 'root', 'root');
                array_unshift($this->mysqlArgs, "--defaults-extra-file={$dir}/.my.cnf");
            }
            foreach ($copies as $from => $to) {
                $file = "{$dir}/{$from}.sql";
                $this->system->run([
                    'mysqldump', ...$this->mysqlArgs, '--single-transaction', '--quick', '--routines', '--triggers',
                    '--no-tablespaces', '--set-gtid-purged=OFF', '--skip-add-locks', "--result-file={$file}", $from,
                ]);
                // Production's account owns its views, triggers and routines; on staging they belong to whoever imports.
                $this->system->run(['sed', '-E', '-i', '-e', 's#/\\*!50017 DEFINER=`[^`]*`@`[^`]*`\\*/##g', '-e', 's/DEFINER=`[^`]*`@`[^`]*`//g', $file]);
                $this->emptyDatabase($to);
                $this->system->run(['mysql', ...$this->mysqlArgs, $to], true, $file);
                @unlink($file);
                $tables = (int) $this->pdo()->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $this->pdo()->quote($to))->fetchColumn();
                $summary[] = "Copied {$from} into {$to} ({$tables} tables).";
                if ((int) $refresh['anonymise']) {
                    $lines = $this->anonymise($to, $rules, (string) ($payload['password_hash'] ?? ''));
                    $summary = array_merge($summary, $lines === [] ? ['Nothing that looked like personal data was found.'] : array_map(static fn ($l) => "  {$l}", $lines));
                } else {
                    $summary[] = '  Not anonymised: this copy holds production\'s personal data.';
                }
            }
        } catch (\Throwable $e) {
            $this->fail($refresh, $e->getMessage(), $summary);
            throw $e;
        } finally {
            $this->system->run(['rm', '-rf', '--', $dir], false);
        }
        $this->db->update('staging_refreshes', ['status' => 'done', 'summary' => mb_substr(implode("\n", $summary), 0, 60000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$refresh['id']]);
        $this->system->log(implode("\n", $summary));
    }

    /**
     * Apply the anonymiser to one database; returns what changed, for people.
     * @param array<string, string> $rules
     * @return list<string>
     */
    public function anonymise(string $database, array $rules, string $passwordHash): array
    {
        $pdo = $this->pdo();
        $st = $pdo->prepare(
            "SELECT c.TABLE_NAME, c.COLUMN_NAME, c.DATA_TYPE, c.IS_NULLABLE FROM information_schema.COLUMNS c
               JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME AND t.TABLE_TYPE = 'BASE TABLE'
              WHERE c.TABLE_SCHEMA = ? AND c.GENERATION_EXPRESSION = '' ORDER BY c.TABLE_NAME, c.ORDINAL_POSITION",
        );
        $st->execute([$database]);
        $columns = [];
        $info = [];
        foreach ($st->fetchAll(PDO::FETCH_NUM) as [$table, $column, $type, $nullable]) {
            $columns[] = ['table' => (string) $table, 'column' => (string) $column, 'type' => (string) $type, 'nullable' => $nullable === 'YES'];
            $info[(string) $table][(string) $column] = ['nullable' => $nullable === 'YES'];
        }
        $plan = Anonymiser::plan($columns, $rules);
        $pdo->exec('USE ' . self::id($database));
        $pdo->exec('SET SESSION foreign_key_checks = 0');
        try {
            foreach (Anonymiser::sql($plan, $info, $passwordHash) as $sql) {
                $pdo->exec($sql);
            }
        } finally {
            $pdo->exec('SET SESSION foreign_key_checks = 1');
        }
        return Anonymiser::describe($plan);
    }

    /** Drop everything in staging's copy (its grants stay with the database name). */
    private function emptyDatabase(string $name): void
    {
        $pdo = $this->pdo();
        $q = self::id($name);
        $pdo->exec('SET SESSION foreign_key_checks = 0');
        try {
            foreach ($pdo->query('SELECT TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $pdo->quote($name))->fetchAll(PDO::FETCH_NUM) as [$table, $type]) {
                $pdo->exec(($type === 'VIEW' ? 'DROP VIEW IF EXISTS ' : 'DROP TABLE IF EXISTS ') . "{$q}." . self::id((string) $table));
            }
            foreach ($pdo->query('SELECT ROUTINE_NAME, ROUTINE_TYPE FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ' . $pdo->quote($name))->fetchAll(PDO::FETCH_NUM) as [$routine, $type]) {
                $pdo->exec(($type === 'FUNCTION' ? 'DROP FUNCTION IF EXISTS ' : 'DROP PROCEDURE IF EXISTS ') . "{$q}." . self::id((string) $routine));
            }
        } finally {
            $pdo->exec('SET SESSION foreign_key_checks = 1');
        }
    }

    /** @param array<string, mixed> $refresh @param list<string> $summary */
    private function fail(array $refresh, string $error, array $summary = []): void
    {
        $this->db->update('staging_refreshes', [
            'status' => 'failed', 'error' => mb_substr($error, 0, 1000), 'summary' => $summary === [] ? null : implode("\n", $summary), 'finished_at' => gmdate('Y-m-d H:i:s'),
        ], 'id = ?', [$refresh['id']]);
    }

    private ?PDO $pdo = null;

    private function pdo(): PDO
    {
        return $this->pdo ??= ($this->mysql)();
    }

    private static function id(string $name): string
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }
}
