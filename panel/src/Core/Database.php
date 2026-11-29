<?php
declare(strict_types=1);

namespace ManageHost\Core;

use PDO;
use PDOStatement;

/**
 * Thin PDO wrapper for the panel's own database (Percona Server).
 */
final class Database
{
    private static ?self $instance = null;

    public function __construct(private readonly PDO $pdo)
    {
    }

    public static function connection(): self
    {
        if (self::$instance === null) {
            self::$instance = self::connect(
                (string) Config::get('db.host', '127.0.0.1'),
                (int) Config::get('db.port', 3306),
                (string) Config::get('db.name', 'managehost'),
                (string) Config::get('db.user', 'managehost'),
                (string) Config::get('db.password', ''),
                Config::get('db.socket'),
                Config::get('db.ssl_ca') ? ['ssl_ca' => (string) Config::get('db.ssl_ca'), 'ssl_verify' => (bool) Config::get('db.ssl_verify', false)] : [],
            );
        }
        return self::$instance;
    }

    public static function setConnection(?self $db): void
    {
        self::$instance = $db;
    }

    /** @param array{ssl_ca?: string, ssl_verify?: bool} $tls TLS to a remote control-plane database (node agents) */
    public static function connect(string $host, int $port, ?string $name, string $user, string $password, ?string $socket = null, array $tls = []): self
    {
        $dsn = $socket
            ? "mysql:unix_socket={$socket};charset=utf8mb4"
            : "mysql:host={$host};port={$port};charset=utf8mb4";
        if ($name !== null && $name !== '') {
            $dsn .= ";dbname={$name}";
        }
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_STRINGIFY_FETCHES => false,
        ];
        if (!empty($tls['ssl_ca'])) {
            $options[PDO::MYSQL_ATTR_SSL_CA] = $tls['ssl_ca'];
            $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = (bool) ($tls['ssl_verify'] ?? false);
        }
        $pdo = new PDO($dsn, $user, $password, $options);
        $pdo->exec("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO', time_zone = '+00:00'");
        return new self($pdo);
    }

    public function pdo(): PDO
    {
        return $this->pdo;
    }

    /** @param array<int|string, mixed> $params */
    public function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    /** @param array<int|string, mixed> $params @return array<string, mixed>|null */
    public function first(string $sql, array $params = []): ?array
    {
        $row = $this->query($sql, $params)->fetch();
        return $row === false ? null : $row;
    }

    /** @param array<int|string, mixed> $params @return list<array<string, mixed>> */
    public function all(string $sql, array $params = []): array
    {
        return $this->query($sql, $params)->fetchAll();
    }

    /** @param array<int|string, mixed> $params */
    public function scalar(string $sql, array $params = []): mixed
    {
        $value = $this->query($sql, $params)->fetchColumn();
        return $value === false ? null : $value;
    }

    /** @param array<string, mixed> $data */
    public function insert(string $table, array $data): int
    {
        $cols = array_keys($data);
        $sql = sprintf(
            'INSERT INTO `%s` (%s) VALUES (%s)',
            $table,
            implode(', ', array_map(static fn ($c) => "`{$c}`", $cols)),
            implode(', ', array_fill(0, count($cols), '?')),
        );
        $this->query($sql, array_values($data));
        return (int) $this->pdo->lastInsertId();
    }

    /** @param array<string, mixed> $data @param array<int|string, mixed> $whereParams */
    public function update(string $table, array $data, string $where, array $whereParams = []): int
    {
        $set = implode(', ', array_map(static fn ($c) => "`{$c}` = ?", array_keys($data)));
        return $this->query("UPDATE `{$table}` SET {$set} WHERE {$where}", [...array_values($data), ...$whereParams])->rowCount();
    }

    public function transaction(callable $fn): mixed
    {
        if ($this->pdo->inTransaction()) {
            return $fn($this); // nested: part of the caller's transaction
        }
        $this->pdo->beginTransaction();
        try {
            $result = $fn($this);
            $this->pdo->commit();
            return $result;
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }
}
