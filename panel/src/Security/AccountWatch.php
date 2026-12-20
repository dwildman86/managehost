<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Auth;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\Placements;

/**
 * Changes to who can do what, and data leaving: the account holder is
 * emailed (AccountNotices), and the riskiest changes are security events
 * the team is alerted to straight away: a new administrator, an
 * administrator losing their second factor, an SSH key or export from an
 * address the person never signed in from, more exports than usual.
 */
final class AccountWatch
{
    public const KIND_ACCOUNT = 'account_change';
    public const KIND_EXPORTS = 'export_volume';
    public const KIND_ADDRESS = 'unusual_address';

    /** A security event for the team; never breaks the request. */
    public static function event(string $kind, string $severity, string $summary, string $detail, string $key, ?int $siteId = null): void
    {
        try {
            $who = Auth::user();
            (new SecurityEvents(Database::connection()))->record(
                Placements::localServerId(), $siteId, $kind, $severity, $summary, $detail, $key,
                $_SERVER['REMOTE_ADDR'] ?? null, null, $who !== null ? mb_substr((string) $who['email'], 0, 64) : null,
            );
        } catch (\Throwable $e) {
            error_log("account watch ({$kind}): " . $e->getMessage());
        }
    }

    /** The signed-in person, for notices: "Sam Jones" or "Sam Jones (our team)". */
    public static function actor(): string
    {
        $u = Auth::user();
        if ($u === null) {
            return 'someone';
        }
        return $u['role'] === 'admin' ? "{$u['name']} (" . Config::get('app.name', 'ManageHost') . ' team)' : (string) $u['name'];
    }

    /**
     * A sensitive action from an address the person never signed in from:
     * their session may be in someone else's hands.
     */
    public static function checkAddress(string $what, ?int $siteId = null): void
    {
        $u = Auth::user();
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        if ($u === null || !SignIns::unusualAddress((int) $u['id'], $ip)) {
            return;
        }
        self::event(self::KIND_ADDRESS, 'warning',
            "{$what} by {$u['email']} from {$ip}, an address they didn't sign in from",
            "The session signed in from " . (\ManageHost\Core\Session::get('_sign_in_ip') ?: 'another address') . " and this came from {$ip}, which this person has never signed in from. A phone moving between networks does this too; if that's not it, end their sessions and check the audit log.",
            'addr:' . $u['id'] . ':' . $ip . ':' . gmdate('Ymd'), $siteId);
    }

    /**
     * An export was made or downloaded: tell the account holder, and flag
     * a person downloading more than usual.
     * @param array<string, mixed> $database
     * @param array<string, mixed> $export
     */
    public static function exported(array $database, array $export, bool $downloaded): void
    {
        try {
            $db = Database::connection();
            $notices = new AccountNotices($db);
            $what = match ($export['scope']) {
                'database' => 'the whole database',
                'table' => "the table {$export['table_name']}",
                default => 'the result of a query',
            };
            $holder = $notices->holder(isset($database['user_id']) ? (int) $database['user_id'] : null);
            if ($holder !== null && (bool) Config::get('data_browser.export_notices', true)) {
                $notices->queue(
                    (int) $holder['id'], $downloaded ? 'export_download' : 'export',
                    $downloaded ? "An export of {$database['name']} was downloaded" : "Your database {$database['name']} is being exported",
                    ($downloaded ? 'Downloaded' : 'Export of') . " {$what} from {$database['name']} ({$export['filename']}) by " . self::actor() . '.'
                        . ($downloaded ? '' : "\nIt can be downloaded for " . \ManageHost\Data\Exports::hours() . ' hours, and every download is emailed to you too.'),
                    $_SERVER['REMOTE_ADDR'] ?? null,
                );
            }
            if (!$downloaded) {
                return;
            }
            self::checkAddress("Download of an export of {$database['name']}");
            $u = Auth::user();
            if ($u === null) {
                return;
            }
            $limit = max(1, (int) Config::get('data_browser.export_alert_per_day', 5));
            $count = (int) $db->scalar(
                "SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action = 'database.export_download' AND created_at > (UTC_TIMESTAMP() - INTERVAL 1 DAY)",
                [$u['id']],
            );
            if ($count > $limit) {
                self::event(self::KIND_EXPORTS, $count > 3 * $limit ? 'critical' : 'warning',
                    "{$u['email']} has downloaded {$count} database exports in a day",
                    "More than the usual {$limit} a day (data_browser.export_alert_per_day). The latest: {$export['filename']} of {$database['name']}. If this isn't expected, end their sessions and check Security → Data and the audit log for what was taken.",
                    'exports:' . $u['id'] . ':' . gmdate('Ymd') . ':' . ($count > 3 * $limit ? 'c' : 'w'));
            }
        } catch (\Throwable $e) {
            error_log('export notice: ' . $e->getMessage());
        }
    }
}
