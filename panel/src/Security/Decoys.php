<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Services\JobQueue;

/**
 * Decoy customers: a made-up person added to a site's own users or customers table, with an email address on
 * a domain the platform watches (data_watch.decoy_domain). Nobody real knows the address, so:
 *
 *  - mail to it from anyone but the site itself means the table was copied and the list is being used
 *    (decoy_mail, critical): you know which site, and roughly when;
 *  - the address in a request to the site (a search, an API lookup, a sign-in link) means someone is working
 *    through copied data (decoy_seen, critical).
 *
 * An administrator plants one per database (site page → Databases), because it changes the customer's data:
 * tell them, since it shows in their own user lists. The row is written by the server holding the database,
 * filling only the columns the table requires; tables it can't fill safely (a required link to another
 * table, for example) are left alone and the reason shown.
 */
final class Decoys
{
    /** Tables tried, in order (any prefix: wp_users, shop_customers). */
    private const TABLES = ['customers', 'customer', 'users', 'members', 'accounts', 'clients', 'user'];
    private const EMAIL_COLUMNS = ['email', 'user_email', 'email_address', 'customer_email', 'mail'];
    private const FIRST = ['Olivia', 'Amelia', 'Isla', 'Ava', 'Grace', 'Freya', 'Lily', 'Emily', 'Sophie', 'Ella', 'Harriet', 'Imogen', 'Rosie', 'Eleanor', 'Martha',
        'Oliver', 'George', 'Harry', 'Jack', 'Thomas', 'James', 'William', 'Henry', 'Alfie', 'Samuel', 'Edward', 'Joseph', 'Daniel', 'Matthew', 'Lewis'];
    private const LAST = ['Hartley', 'Pemberton', 'Ashworth', 'Whitmore', 'Fairbairn', 'Kendall', 'Holloway', 'Prescott', 'Lancaster', 'Merriman', 'Ellison', 'Radcliffe',
        'Thornton', 'Wainwright', 'Beckett', 'Calloway', 'Hollins', 'Marsden', 'Pickering', 'Rowntree', 'Sutcliffe', 'Tennant', 'Ogden', 'Haworth', 'Bramley'];

    public function __construct(private readonly Database $db, private readonly ?JobQueue $jobs = null)
    {
    }

    public static function domain(): string
    {
        return strtolower(trim((string) Config::get('data_watch.decoy_domain', '')));
    }

    public static function enabled(): bool
    {
        return (bool) preg_match('/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', self::domain());
    }

    /** @return array{first: string, last: string, email: string, token: string} a made-up person with a unique address */
    public static function person(): array
    {
        $first = self::FIRST[random_int(0, count(self::FIRST) - 1)];
        $last = self::LAST[random_int(0, count(self::LAST) - 1)];
        $token = strtolower("{$first}.{$last}") . '.' . substr(bin2hex(random_bytes(3)), 0, 5);
        return ['first' => $first, 'last' => $last, 'email' => $token . '@' . self::domain(), 'token' => $token];
    }

    // ------------------------------------------------------------------ control

    /** Plant a decoy in one of the site's databases (an administrator chose to). @param array<string, mixed> $database */
    public function plant(array $database, int $actor): int
    {
        if (!self::enabled()) {
            throw new ValidationException(['decoy' => 'Set data_watch.decoy_domain first: a domain whose mail reaches the panel (docs/OPERATIONS.md, Decoy customers).']);
        }
        if ($database['site_id'] === null || $database['status'] !== 'active') {
            throw new ValidationException(['decoy' => 'Only an active database linked to a site can hold a decoy.']);
        }
        if ($this->db->scalar("SELECT 1 FROM decoys WHERE database_id = ? AND status IN ('planting','planted','removing')", [$database['id']])) {
            throw new ValidationException(['decoy' => 'This database already has a decoy.']);
        }
        $p = self::person();
        $id = (int) $this->db->insert('decoys', [
            'site_id' => $database['site_id'], 'database_id' => $database['id'], 'first_name' => $p['first'], 'last_name' => $p['last'],
            'email' => $p['email'], 'token' => $p['token'], 'status' => 'planting', 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->jobs?->dispatch('database.decoy', ['decoy_id' => $id, 'action' => 'plant'], $actor, (int) $database['site_id'], (int) $database['id'], (int) $database['server_id']);
        return $id;
    }

    /** @param array<string, mixed> $decoy */
    public function remove(array $decoy, int $actor): void
    {
        if ($decoy['status'] !== 'planted') {
            $this->db->update('decoys', ['status' => 'removed', 'removed_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$decoy['id']]);
            return;
        }
        $this->db->update('decoys', ['status' => 'removing'], 'id = ?', [$decoy['id']]);
        $server = (int) $this->db->scalar('SELECT server_id FROM `databases` WHERE id = ?', [$decoy['database_id']]);
        $this->jobs?->dispatch('database.decoy', ['decoy_id' => (int) $decoy['id'], 'action' => 'remove'], $actor, (int) $decoy['site_id'], (int) $decoy['database_id'], $server);
    }

    // ------------------------------------------------------------------ the server holding the database

    /** Plant or remove, on the server holding the database (as the MySQL administrator). */
    public function apply(int $decoyId, string $action, \PDO $mysql): void
    {
        $decoy = $this->db->first('SELECT * FROM decoys WHERE id = ?', [$decoyId]);
        if ($decoy === null || $decoy['status'] !== ($action === 'remove' ? 'removing' : 'planting')) {
            return; // dismissed (or already done) since the job was queued
        }
        $schema = (string) $this->db->scalar('SELECT name FROM `databases` WHERE id = ?', [$decoy['database_id']]);
        if (!preg_match('/^[A-Za-z0-9_]{1,64}$/', $schema)) {
            throw new \RuntimeException('The database is gone');
        }
        if ($action === 'remove') {
            if ($decoy['table_name'] !== null && preg_match('/^[A-Za-z0-9_$]{1,64}$/', (string) $decoy['table_name'] . (string) $decoy['key_column'] . (string) $decoy['email_column'])) {
                $mysql->prepare('DELETE FROM ' . self::q($schema) . '.' . self::q((string) $decoy['table_name']) . ' WHERE ' . self::q((string) $decoy['key_column']) . ' = ? AND ' . self::q((string) $decoy['email_column']) . ' = ? LIMIT 1')
                    ->execute([$decoy['key_value'], $decoy['email']]);
            }
            $this->db->update('decoys', ['status' => 'removed', 'removed_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$decoyId]);
            return;
        }
        try {
            [$table, $plan, $why] = $this->choose($mysql, $schema);
            if ($table === null) {
                throw new \RuntimeException($why);
            }
            $row = self::row($plan['columns'], $decoy);
            $cols = array_keys($row);
            $sql = 'INSERT INTO ' . self::q($schema) . '.' . self::q($table) . ' (' . implode(', ', array_map([self::class, 'q'], $cols)) . ') VALUES (' . implode(', ', array_fill(0, count($cols), '?')) . ')';
            $mysql->prepare($sql)->execute(array_values($row));
            $key = $row[$plan['key']] ?? (string) $mysql->lastInsertId();
            $this->db->update('decoys', [
                'status' => 'planted', 'table_name' => $table, 'key_column' => $plan['key'], 'key_value' => (string) $key,
                'email_column' => $plan['email'], 'error' => null, 'planted_at' => gmdate('Y-m-d H:i:s'),
            ], 'id = ?', [$decoyId]);
        } catch (\Throwable $e) {
            $this->db->update('decoys', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000)], 'id = ?', [$decoyId]);
            throw $e;
        }
    }

    /**
     * The first table that looks like people and can be filled safely.
     * @return array{0: ?string, 1: array{key: string, email: string, columns: list<array<string, mixed>>}, 2: string}
     */
    private function choose(\PDO $mysql, string $schema): array
    {
        $tables = $mysql->prepare('SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = ?');
        $tables->execute([$schema, 'BASE TABLE']);
        $names = $tables->fetchAll(\PDO::FETCH_COLUMN);
        $reasons = [];
        foreach (self::TABLES as $want) {
            foreach ($names as $name) {
                if (strcasecmp($name, $want) !== 0 && !preg_match('/^[a-z0-9]+_' . preg_quote($want, '/') . '$/i', (string) $name)) {
                    continue;
                }
                $q = $mysql->prepare('SELECT COLUMN_NAME AS name, DATA_TYPE AS type, COLUMN_TYPE AS ctype, IS_NULLABLE AS nullable, COLUMN_DEFAULT AS def, EXTRA AS extra, COLUMN_KEY AS ckey, CHARACTER_MAXIMUM_LENGTH AS len
                    FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION');
                $q->execute([$schema, $name]);
                $columns = $q->fetchAll(\PDO::FETCH_ASSOC);
                $fk = $mysql->prepare('SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND REFERENCED_TABLE_NAME IS NOT NULL');
                $fk->execute([$schema, $name]);
                $pk = $mysql->prepare("SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND CONSTRAINT_NAME = 'PRIMARY'");
                $pk->execute([$schema, $name]);
                $plan = self::plan($columns, $pk->fetchAll(\PDO::FETCH_COLUMN), $fk->fetchAll(\PDO::FETCH_COLUMN));
                if (is_string($plan)) {
                    $reasons[] = "{$name}: {$plan}";
                    continue;
                }
                return [(string) $name, $plan, ''];
            }
        }
        return [null, ['key' => '', 'email' => '', 'columns' => []], $reasons === []
            ? 'No users or customers table in this database (looked for ' . implode(', ', self::TABLES) . ').'
            : 'No table could take a decoy safely: ' . implode('; ', $reasons)];
    }

    /**
     * Whether a table can take a decoy, and how: or why not.
     * @param list<array<string, mixed>> $columns from information_schema.COLUMNS
     * @param list<string> $primary
     * @param list<string> $foreign columns that refer to another table
     * @return array{key: string, email: string, columns: list<array<string, mixed>>}|string
     */
    public static function plan(array $columns, array $primary, array $foreign): array|string
    {
        $byName = [];
        foreach ($columns as $c) {
            $byName[strtolower((string) $c['name'])] = $c;
        }
        $email = null;
        foreach (self::EMAIL_COLUMNS as $e) {
            if (isset($byName[$e]) && in_array(strtolower((string) $byName[$e]['type']), ['varchar', 'char', 'text', 'tinytext', 'mediumtext'], true)) {
                $email = (string) $byName[$e]['name'];
                break;
            }
        }
        if ($email === null) {
            return 'no email column';
        }
        if (count($primary) !== 1) {
            return 'no single-column primary key';
        }
        $key = (string) $primary[0];
        $k = $byName[strtolower($key)] ?? null;
        $keyAuto = $k !== null && str_contains(strtolower((string) $k['extra']), 'auto_increment');
        if (!$keyAuto && !($k !== null && in_array(strtolower((string) $k['type']), ['char', 'varchar'], true) && (int) $k['len'] >= 16)) {
            return 'its key is neither a counter nor text';
        }
        foreach ($columns as $c) {
            $required = $c['nullable'] === 'NO' && $c['def'] === null && !str_contains(strtolower((string) $c['extra']), 'auto_increment') && !str_contains(strtolower((string) $c['extra']), 'generated');
            if ($required && in_array((string) $c['name'], $foreign, true)) {
                return "{$c['name']} must link to another table";
            }
            if ($required && $c['ckey'] === 'UNI' && !in_array(strtolower((string) $c['type']), ['varchar', 'char', 'text', 'tinytext'], true) && strcasecmp((string) $c['name'], $email) !== 0) {
                return "{$c['name']} must be unique and isn't text";
            }
            if ($required && self::value($c, ['first' => 'A', 'last' => 'B', 'email' => 'a@b.c', 'token' => 'a']) === null) {
                return "{$c['name']} ({$c['ctype']}) can't be filled in";
            }
        }
        return ['key' => $key, 'email' => $email, 'columns' => $columns];
    }

    /**
     * The values to insert: the person's name and address where the table has such columns, and something
     * plausible in every other column it requires. Optional columns are left to the table.
     * @param list<array<string, mixed>> $columns
     * @param array<string, mixed> $decoy
     * @return array<string, mixed>
     */
    public static function row(array $columns, array $decoy): array
    {
        $p = ['first' => (string) $decoy['first_name'], 'last' => (string) $decoy['last_name'], 'email' => (string) $decoy['email'], 'token' => (string) $decoy['token']];
        $row = [];
        foreach ($columns as $c) {
            $name = strtolower((string) $c['name']);
            if (str_contains(strtolower((string) $c['extra']), 'auto_increment') || str_contains(strtolower((string) $c['extra']), 'generated')) {
                continue;
            }
            $named = self::named($name, $p);
            $required = $c['nullable'] === 'NO' && $c['def'] === null;
            if ($named !== null && in_array(strtolower((string) $c['type']), ['varchar', 'char', 'text', 'tinytext', 'mediumtext', 'longtext'], true)) {
                $row[(string) $c['name']] = $c['len'] !== null ? mb_substr($named, 0, (int) $c['len']) : $named;
            } elseif ($c['ckey'] === 'PRI' && in_array(strtolower((string) $c['type']), ['char', 'varchar'], true)) {
                $row[(string) $c['name']] = self::uuid();
            } elseif ($required) {
                $row[(string) $c['name']] = self::value($c, $p);
            }
        }
        return $row;
    }

    /** @param array{first: string, last: string, email: string, token: string} $p */
    private static function named(string $column, array $p): ?string
    {
        return match (true) {
            in_array($column, self::EMAIL_COLUMNS, true) => $p['email'],
            in_array($column, ['first_name', 'firstname', 'given_name', 'forename'], true) => $p['first'],
            in_array($column, ['last_name', 'lastname', 'surname', 'family_name'], true) => $p['last'],
            in_array($column, ['name', 'full_name', 'fullname', 'display_name', 'customer_name'], true) => "{$p['first']} {$p['last']}",
            in_array($column, ['username', 'user_name', 'user_login', 'login', 'user_nicename', 'nickname', 'handle'], true) => $p['token'],
            in_array($column, ['password', 'user_pass', 'password_hash', 'passwd', 'pass'], true) => password_hash(bin2hex(random_bytes(24)), PASSWORD_BCRYPT),
            default => null,
        };
    }

    /** A plausible value for a required column of this type, or null when there isn't one. @param array<string, mixed> $c */
    private static function value(array $c, array $p): mixed
    {
        $type = strtolower((string) $c['type']);
        $len = $c['len'] !== null ? (int) $c['len'] : null;
        return match (true) {
            in_array($type, ['tinyint', 'smallint', 'mediumint', 'int', 'integer', 'bigint', 'decimal', 'numeric', 'float', 'double', 'bit', 'year'], true) => $type === 'year' ? (int) gmdate('Y') : 0,
            in_array($type, ['datetime', 'timestamp'], true) => gmdate('Y-m-d H:i:s', time() - random_int(30, 400) * 86400),
            $type === 'date' => gmdate('Y-m-d', time() - random_int(30, 400) * 86400),
            $type === 'time' => '00:00:00',
            $type === 'json' => '{}',
            $type === 'enum' => preg_match("/^enum\\('((?:[^'\\\\]|\\\\.|'')*)'/i", (string) $c['ctype'], $m) ? str_replace("''", "'", $m[1]) : null,
            in_array($type, ['varchar', 'char', 'text', 'tinytext', 'mediumtext', 'longtext'], true) => $len !== null && $len < 1 ? null : mb_substr($c['ckey'] === 'UNI' ? $p['token'] : '', 0, $len ?? 255),
            in_array($type, ['blob', 'tinyblob', 'mediumblob', 'longblob', 'binary', 'varbinary'], true) => '',
            default => null,
        };
    }

    private static function uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    private static function q(string $name): string
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }

    // ------------------------------------------------------------------ noticing it used

    /**
     * Mail arrived for the decoy domain (POST /hooks/decoy-mail/<secret> from the inbound mail service). Any
     * decoy address in it is checked; mail from the site's own domain is the site mailing its users (a
     * newsletter), anything else means the list left the site.
     * @return int decoys it named
     */
    public function mail(string $raw, string $from, string $subject, ?int $now = null): int
    {
        $now ??= time();
        $hits = 0;
        $lower = strtolower($raw);
        foreach ($this->db->all("SELECT d.*, s.domain FROM decoys d JOIN sites s ON s.id = d.site_id WHERE d.status IN ('planted','removed')") as $d) {
            if (!str_contains($lower, strtolower((string) $d['email']))) {
                continue;
            }
            $hits++;
            $sender = strtolower(trim($from));
            $senderDomain = preg_match('/@([a-z0-9.\-]+)>?\s*$/', $sender, $m) ? $m[1] : '';
            $site = strtolower((string) $d['domain']);
            $own = $senderDomain !== '' && ($senderDomain === $site || str_ends_with($senderDomain, ".{$site}") || str_ends_with($site, ".{$senderDomain}"));
            $this->db->insert('decoy_mail', ['decoy_id' => $d['id'], 'sender' => mb_substr($from, 0, 255), 'subject' => mb_substr($subject, 0, 255), 'from_site' => $own ? 1 : 0, 'received_at' => gmdate('Y-m-d H:i:s', $now)]);
            $this->db->update('decoys', ['last_mail_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$d['id']]);
            if ($own) {
                continue; // the site emailing its customers, decoy included: expected
            }
            $summary = "Mail to {$d['domain']}'s decoy customer, from " . ($senderDomain !== '' ? $senderDomain : 'an unknown sender');
            $detail = "{$d['first_name']} {$d['last_name']} <{$d['email']}> exists only in the database of {$d['domain']} (planted {$d['planted_at']} UTC). Mail from " . mb_substr($from, 0, 200)
                . ($subject !== '' ? ', subject "' . mb_substr($subject, 0, 200) . '"' : '') . ', so a copy of that table has reached someone else. Open an incident for the site: '
                . 'find how the data left (Logs, the bulk-read alerts, Slow queries) and whose data it held. Personal data may mean telling the ICO within 72 hours.';
            (new SecurityEvents($this->db))->record(1, (int) $d['site_id'], 'decoy_mail', 'critical', $summary, $detail, "decoy_mail:{$d['id']}:" . md5($senderDomain . gmdate('Y-m-d', $now)), null, $now);
        }
        return $hits;
    }

    /**
     * The decoys of a site, for its access log: a request naming one is someone using the copied data.
     * @return list<array{id: int, token: string}>
     */
    public static function tokens(Database $db, int $siteId): array
    {
        return array_map(static fn ($r) => ['id' => (int) $r['id'], 'token' => (string) $r['token']], $db->all("SELECT id, token FROM decoys WHERE site_id = ? AND status = 'planted'", [$siteId]));
    }
}
