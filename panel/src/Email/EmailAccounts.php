<?php
declare(strict_types=1);

namespace ManageHost\Email;

use ManageHost\Core\Auth;
use ManageHost\Core\Database;

/** Which GhostParse account is a customer's (users.ghostparse_account_id), linked by an admin in Email ops. */
final class EmailAccounts
{
    /** Is there an Email page for the signed-in person? Admins always (when connected); customers and their team once linked. */
    public static function visible(): bool
    {
        if (!GhostParseClient::configured() || !Auth::check()) {
            return false;
        }
        if (Auth::isAdmin()) {
            return true;
        }
        try {
            return Database::connection()->scalar('SELECT ghostparse_account_id FROM users WHERE id = ?', [Auth::accountId()]) !== null;
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Link a customer to a GhostParse account (or unlink, with null). One customer per account.
     * @throws \InvalidArgumentException when the account is already someone else's
     */
    public static function link(Database $db, int $customerId, ?string $accountId): void
    {
        if ($accountId !== null) {
            $holder = $db->first('SELECT id, name, company FROM users WHERE ghostparse_account_id = ? AND id <> ?', [$accountId, $customerId]);
            if ($holder !== null) {
                throw new \InvalidArgumentException('That account is already linked to ' . ($holder['company'] ?: $holder['name']) . '.');
            }
            $current = $db->scalar('SELECT ghostparse_account_id FROM users WHERE id = ?', [$customerId]);
            if ($current !== null && (string) $current !== $accountId) {
                throw new \InvalidArgumentException('That customer already has another email account. Unlink it first.');
            }
        }
        $db->update('users', ['ghostparse_account_id' => $accountId], 'id = ?', [$customerId]);
    }
}
