<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/**
 * Personal data out of a copy of a production database, for staging.
 *
 * Columns are recognised by name (emails, names, phone numbers, addresses,
 * IP addresses, dates of birth, tokens, passwords), with WordPress's and
 * WooCommerce's key/value tables handled by key; tables holding sessions,
 * reset tokens and queued jobs are emptied. A site's own rules
 * ("table.column = rule", "table = empty") add to or override the guesses.
 *
 * Replacements keep things working: emails stay unique (a hash of the original
 * at example.invalid), NULLs and empty values stay as they are, and every
 * password becomes one new password shown once to whoever started the refresh.
 */
final class Anonymiser
{
    public const RULES = ['email', 'first_name', 'last_name', 'name', 'phone', 'address', 'postcode', 'ip', 'date', 'null', 'empty', 'text', 'password', 'keep'];

    /** Tables emptied, by name without the app's prefix. */
    private const EMPTY_TABLES = [
        'sessions', 'password_resets', 'password_reset_tokens', 'personal_access_tokens', 'failed_jobs', 'jobs', 'job_batches',
        'oauth_access_tokens', 'oauth_refresh_tokens', 'oauth_auth_codes', 'notifications',
        'telescope_entries', 'telescope_entries_tags', 'telescope_monitoring', 'woocommerce_sessions', 'wc_sessions',
    ];

    private const TEXT_TYPES = ['char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext'];
    private const PEOPLE_TABLES = '/(^|_)(users?|customers?|members?|contacts?|clients?|subscribers?|people|persons?|employees?|accounts?|guests?|leads?|patients?|students?)$/';

    /**
     * What to do to each column and table.
     * @param list<array{table: string, column: string, type: string, nullable: bool}> $columns
     * @param array<string, string> $custom "table.column" or "table" => rule, from rules()
     * @return array{columns: array<string, array<string, string>>, empty: list<string>, meta: list<array{table: string, key: string, value: string}>}
     */
    public static function plan(array $columns, array $custom = []): array
    {
        $tables = [];
        foreach ($columns as $c) {
            $tables[$c['table']][$c['column']] = $c;
        }
        $plan = ['columns' => [], 'empty' => [], 'meta' => []];
        foreach ($tables as $table => $cols) {
            $bare = self::bare($table, array_keys($tables));
            if (($custom[$table] ?? null) === 'empty' || (!isset($custom[$table]) && in_array($bare, self::EMPTY_TABLES, true))) {
                $plan['empty'][] = $table;
                continue;
            }
            if (($custom[$table] ?? null) === 'keep') {
                continue;
            }
            // WordPress-style key/value tables: by key.
            if (isset($cols['meta_key'], $cols['meta_value'])) {
                if (str_ends_with($bare, 'usermeta')) {
                    $plan['meta'][] = ['table' => $table, 'key' => 'session_tokens', 'value' => 'delete'];
                    foreach (['first_name', 'last_name', 'nickname', 'description', 'billing_%', 'shipping_%', 'wc_last_active'] as $k) {
                        $plan['meta'][] = ['table' => $table, 'key' => $k, 'value' => 'empty'];
                    }
                } elseif (str_ends_with($bare, 'postmeta') || str_ends_with($bare, 'orders_meta')) {
                    foreach (['_billing_%', '_shipping_%', '_customer_ip_address', '_customer_user_agent'] as $k) {
                        $plan['meta'][] = ['table' => $table, 'key' => $k, 'value' => 'empty'];
                    }
                }
            }
            foreach ($cols as $name => $c) {
                $rule = $custom["{$table}.{$name}"] ?? self::guess($bare, $name, $c['type']);
                if ($rule !== null && $rule !== 'keep') {
                    $plan['columns'][$table][$name] = $rule;
                }
            }
        }
        return $plan;
    }

    /** The rule a column's name and type suggest, or null to leave it. */
    public static function guess(string $table, string $column, string $type): ?string
    {
        $c = strtolower($column);
        $type = strtolower($type);
        $text = in_array($type, self::TEXT_TYPES, true);
        if (in_array($type, ['date', 'datetime', 'timestamp'], true)) {
            return preg_match('/(^|_)(dob|date_of_birth|birth_?date|birthday)$/', $c) ? 'date' : null;
        }
        if (!$text) {
            return null;
        }
        return match (true) {
            (bool) preg_match('/^(password|passwd|user_pass|password_hash|encrypted_password)$/', $c) => 'password',
            (bool) preg_match('/(^|_)(remember_token|api_token|api_key|access_token|refresh_token|two_factor_secret|two_factor_recovery_codes|user_activation_key|activation_key|reset_token)$/', $c) => 'null',
            (bool) preg_match('/(^|_)e?-?mail(_?address)?$/', $c) => 'email',
            (bool) preg_match('/(^|_)(first_?name|given_?name|forename)$/', $c) => 'first_name',
            (bool) preg_match('/(^|_)(last_?name|surname|family_?name)$/', $c) => 'last_name',
            (bool) preg_match('/^(full_?name|display_name|customer_name|contact_name|billing_name|shipping_name|comment_author|card_holder|cardholder_name|account_name)$/', $c) => 'name',
            $c === 'name' && (bool) preg_match(self::PEOPLE_TABLES, $table) => 'name',
            (bool) preg_match('/(^|_)(phone|phone_?number|telephone|tel|mobile|mobile_?number|cell|fax)$/', $c) => 'phone',
            (bool) preg_match('/(^|_)(address|address_?(line)?_?[1-3]|street|street_?address|house_?(number|name))$/', $c) => 'address',
            (bool) preg_match('/(^|_)(post_?code|zip|zip_?code|postal_?code)$/', $c) => 'postcode',
            (bool) preg_match('/(^|_)(ip|ip_?address|last_?ip|last_login_ip|remote_addr|comment_author_ip|customer_ip_address|registration_ip)$/', $c) => 'ip',
            (bool) preg_match('/(^|_)(dob|date_of_birth|birth_?date|birthday|national_insurance(_number)?|ni_number|ssn|tax_id|passport(_number)?|iban|sort_code|account_number)$/', $c) => 'text',
            default => null,
        };
    }

    /**
     * SQL for a plan, against one database (identifiers checked and quoted).
     * @param array{columns: array<string, array<string, string>>, empty: list<string>, meta: list<array{table: string, key: string, value: string}>} $plan
     * @param array<string, array<string, array{nullable: bool}>> $info table => column => info
     * @return list<string>
     */
    public static function sql(array $plan, array $info, string $passwordHash): array
    {
        $q = static fn (string $id): string => '`' . str_replace('`', '``', $id) . '`';
        $out = [];
        foreach ($plan['empty'] as $table) {
            $out[] = 'DELETE FROM ' . $q($table);
        }
        foreach ($plan['meta'] as $m) {
            $op = str_contains($m['key'], '%') ? 'LIKE' : '=';
            $key = str_replace(['\\', "'"], ['\\\\', "''"], $m['key']);
            $key = "'" . ($op === 'LIKE' ? str_replace('_', '\\\\_', $key) : $key) . "'"; // a literal _ in LIKE
            $out[] = $m['value'] === 'delete'
                ? 'DELETE FROM ' . $q($m['table']) . " WHERE meta_key {$op} {$key}"
                : 'UPDATE ' . $q($m['table']) . " SET meta_value = '' WHERE meta_key {$op} {$key} AND meta_value <> ''";
        }
        $hash = "'" . str_replace(['\\', "'"], ['\\\\', "''"], $passwordHash) . "'";
        foreach ($plan['columns'] as $table => $cols) {
            $sets = [];
            foreach ($cols as $col => $rule) {
                $c = $q($col);
                $nullable = (bool) ($info[$table][$col]['nullable'] ?? false);
                $keep = $rule === 'date' ? "{$c} IS NULL" : "{$c} IS NULL OR {$c} = ''";
                $value = match ($rule) {
                    'email' => "CONCAT('user-', LEFT(SHA2({$c}, 256), 12), '@example.invalid')",
                    'first_name' => "'Test'",
                    'last_name' => "'User'",
                    'name' => "CONCAT('Test user ', LEFT(SHA2({$c}, 256), 6))",
                    'phone' => "'01632 960000'",
                    'address' => "'1 Test Street'",
                    'postcode' => "'AB1 2CD'",
                    'ip' => "'192.0.2.1'",
                    'date' => "'1970-01-01'",
                    'null' => $nullable ? 'NULL' : "''",
                    'empty' => "''",
                    'text' => "'removed'",
                    'password' => $hash,
                    default => null,
                };
                if ($value !== null) {
                    $sets[] = "{$c} = IF({$keep}, {$c}, {$value})";
                }
            }
            if ($sets !== []) {
                $out[] = 'UPDATE ' . $q($table) . ' SET ' . implode(', ', $sets);
            }
        }
        return $out;
    }

    /** One line per change, for people. @param array{columns: array<string, array<string, string>>, empty: list<string>, meta: list<array{table: string, key: string, value: string}>} $plan @return list<string> */
    public static function describe(array $plan): array
    {
        $lines = [];
        foreach ($plan['columns'] as $table => $cols) {
            $lines[] = "{$table}: " . implode(', ', array_map(static fn ($c, $r) => "{$c} ({$r})", array_keys($cols), $cols));
        }
        $meta = [];
        foreach ($plan['meta'] as $m) {
            $meta[$m['table']][] = $m['key'];
        }
        foreach ($meta as $table => $keys) {
            $lines[] = "{$table}: " . implode(', ', $keys) . ' (cleared)';
        }
        if ($plan['empty'] !== []) {
            $lines[] = 'Emptied: ' . implode(', ', $plan['empty']);
        }
        return $lines;
    }

    /**
     * A site's own rules: "table.column = rule" or "table = empty|keep", one per line, # for comments.
     * @return array{0: array<string, string>, 1: list<string>} rules, and errors (line: message)
     */
    public static function rules(string $text): array
    {
        $rules = [];
        $errors = [];
        foreach (preg_split('/\R/', $text) ?: [] as $i => $line) {
            $line = trim((string) preg_replace('/#.*$/', '', $line));
            if ($line === '') {
                continue;
            }
            if (!preg_match('/^([A-Za-z0-9_$]{1,64})(?:\.([A-Za-z0-9_$]{1,64}))?\s*[=:]\s*([a-z_]+)$/', $line, $m)) {
                $errors[] = 'Line ' . ($i + 1) . ': write table.column = rule, or table = empty';
                continue;
            }
            $column = $m[2] ?? '';
            $allowed = $column === '' ? ['empty', 'keep'] : self::RULES;
            if (!in_array($m[3], $allowed, true)) {
                $errors[] = 'Line ' . ($i + 1) . ': ' . ($column === '' ? 'a whole table can be "empty" or "keep"' : 'use one of ' . implode(', ', self::RULES));
                continue;
            }
            $rules[$column === '' ? $m[1] : "{$m[1]}.{$column}"] = $m[3];
        }
        return [$rules, $errors];
    }

    /** A table's name without the app's prefix (wp_, or one all tables share). @param list<string> $all */
    private static function bare(string $table, array $all): string
    {
        $t = strtolower($table);
        if (preg_match('/^[a-z0-9]+_(usermeta|postmeta|users|options|posts|comments|commentmeta|wc_.+|woocommerce_.+)$/', $t, $m)) {
            return $m[1];
        }
        return $t;
    }
}
