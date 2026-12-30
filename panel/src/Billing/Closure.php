<?php
declare(strict_types=1);

namespace ManageHost\Billing;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Non-payment and cancellation, on a timeline customers are told about (docs/BILLING.md, the terms):
 *
 *   Unpaid invoice           Cancelled (from the end of the paid period)
 *   day 0   email (Billing::notifyFailed)
 *   day 7   reminder, with the suspension date
 *   day 14  sites suspended   day 0   sites suspended
 *   day 23  final warning     day 23  final warning, with the deletion date
 *   day 30  a final backup of each site, then its sites and their databases are deleted
 *
 * Paying (or a new subscription) before day 30 brings suspended sites back by themselves. Day 30 is
 * the earliest: nothing is deleted until a final warning went out at least 3 days before, and each
 * site has a backup taken after that warning. Final backups are kept for billing.final_backup_days
 * (90), then deleted. An admin can put a customer on hold (billing_hold), which stops the clock.
 */
final class Closure
{
    public const NOTICE_GAP = 3 * 86400;

    /** @param (callable(array<string, mixed>, string, string): bool)|null $mailer sends one email to the customer (tests) */
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs, private $mailer = null)
    {
    }

    /** @return array{remind: int, suspend: int, delete: int, warn: int, keep: int} days */
    public static function timeline(): array
    {
        $delete = max(0, (int) Config::get('billing.delete_after_days', 30));
        return [
            'remind' => max(1, (int) Config::get('billing.remind_after_days', 7)),
            'suspend' => max(1, (int) Config::get('billing.suspend_after_days', 14)),
            'delete' => $delete === 0 ? 0 : max(21, $delete),
            'warn' => max(3, (int) Config::get('billing.final_warning_days', 7)),
            'keep' => max(7, (int) Config::get('billing.final_backup_days', 90)),
        ];
    }

    /**
     * Where a customer is on the timeline, or null when they're paying.
     * @param array<string, mixed> $user
     * @return array{kind: 'unpaid'|'cancelled', start: int, suspend_at: int, delete_at: ?int}|null
     */
    public static function state(array $user, ?int $now = null): ?array
    {
        $t = self::timeline();
        if (!empty($user['billing_past_due_since'])) {
            $start = (int) strtotime($user['billing_past_due_since'] . ' UTC');
            $kind = 'unpaid';
            $suspendAt = $start + $t['suspend'] * 86400;
        } elseif (($user['billing_status'] ?? '') === 'canceled' && !empty($user['stripe_subscription_id'])) {
            $start = !empty($user['billing_period_end']) ? (int) strtotime($user['billing_period_end'] . ' UTC') : ($now ?? time());
            $kind = 'cancelled';
            $suspendAt = $start;
        } else {
            return null;
        }
        return ['kind' => $kind, 'start' => $start, 'suspend_at' => $suspendAt, 'delete_at' => $t['delete'] > 0 ? $start + $t['delete'] * 86400 : null];
    }

    /**
     * Hourly on the control server (Billing::maintain).
     * @return list<string> what happened, for the log
     */
    public function run(?int $now = null): array
    {
        $now ??= time();
        $out = [];
        $users = $this->db->all(
            "SELECT * FROM users WHERE role = 'customer' AND billing_closed_at IS NULL AND billing_hold = 0
               AND (billing_past_due_since IS NOT NULL OR (billing_status = 'canceled' AND stripe_subscription_id IS NOT NULL))"
        );
        foreach ($users as $u) {
            try {
                array_push($out, ...$this->step($u, $now));
            } catch (\Throwable $e) {
                $out[] = "customer #{$u['id']}: " . $e->getMessage();
            }
        }
        array_push($out, ...$this->expireFinalBackups($now));
        return $out;
    }

    /** @param array<string, mixed> $u @return list<string> */
    public function step(array $u, int $now): array
    {
        $state = self::state($u, $now);
        if ($state === null) {
            return [];
        }
        $t = self::timeline();
        $notices = self::notices($u);
        $out = [];
        $id = (int) $u['id'];
        $when = static fn (int $ts): string => gmdate('j F Y', $ts);

        if ($state['kind'] === 'unpaid' && $now >= $state['start'] + $t['remind'] * 86400 && $now < $state['suspend_at'] && !isset($notices['remind'])) {
            $this->email($u, 'Reminder: your hosting invoice is unpaid',
                "Your hosting invoice is still unpaid. Your sites keep running for now, but if it isn't paid by "
                . $when($state['suspend_at']) . ", they will be suspended (visitors see a holding page; nothing is deleted).\n\n"
                . "Please pay or update your payment details here:\n" . Billing::panelUrl('/billing'));
            $notices['remind'] = $now;
            $out[] = "customer #{$id}: reminder sent";
        }

        if ($now >= $state['suspend_at'] && empty($u['billing_suspended_at'])) {
            $n = $this->suspend($u);
            $deleteLine = $state['delete_at'] !== null
                ? "If nothing changes, your sites and their databases will be deleted on " . $when($state['delete_at']) . ", after a final backup. "
                : '';
            if ($state['kind'] === 'unpaid') {
                $this->email($u, 'Your sites are suspended: unpaid invoice',
                    "Your hosting invoice is " . $t['suspend'] . " days overdue, so your sites are now suspended. Visitors see a holding page. Your files, databases and backups are untouched.\n\n"
                    . $deleteLine . "Paying brings your sites back within a few minutes:\n" . Billing::panelUrl('/billing'));
            } else {
                $this->email($u, 'Your hosting has ended',
                    "Your hosting subscription has ended, so your sites are now suspended. Your files, databases and backups are untouched.\n\n"
                    . $deleteLine . "To keep anything, download it now (SFTP, or a backup from each site's Backups page), or contact us to restart your hosting.");
            }
            $notices['suspend'] = $now;
            $out[] = "customer #{$id}: {$n} site(s) suspended ({$state['kind']})";
        }

        if ($state['delete_at'] !== null && $now >= $state['delete_at'] - $t['warn'] * 86400 && !isset($notices['final'])) {
            // Never less than NOTICE_GAP before deletion, even when the clock was stopped and restarted late.
            $deleteAt = max($state['delete_at'], $now + self::NOTICE_GAP);
            $sent = $this->email($u, 'Final notice: your sites will be deleted on ' . $when($deleteAt),
                "This is a final notice. On " . $when($deleteAt) . ", your sites and their databases will be deleted, after a final backup that we keep for "
                . $t['keep'] . " days.\n\n" . ($state['kind'] === 'unpaid'
                    ? "Paying before then stops this and brings your sites back:\n" . Billing::panelUrl('/billing')
                    : "If you want to keep anything, download it before then, or contact us to restart your hosting."));
            if ($sent) {
                $notices['final'] = $now;
                $out[] = "customer #{$id}: final notice sent, deletion on " . gmdate('Y-m-d', $deleteAt);
            } else {
                // Nothing is deleted until the customer has actually been told: this is tried again next hour.
                $out[] = "customer #{$id}: the final notice couldn't be emailed (is GhostParse mail set up?); deletion waits until it is";
            }
        }

        if ($state['delete_at'] !== null && $now >= $state['delete_at'] && isset($notices['final']) && $now >= $notices['final'] + self::NOTICE_GAP) {
            array_push($out, ...$this->close($u, (int) $notices['final'], $now));
            $u = $this->db->first('SELECT * FROM users WHERE id = ?', [$id]) ?? $u;
        }

        $this->db->update('users', ['billing_notices' => json_encode($notices)], 'id = ?', [$id]);
        return $out;
    }

    /** Suspend the customer's live sites (not ones an admin already suspended). @param array<string, mixed> $u */
    public function suspend(array $u): int
    {
        $n = 0;
        $placements = new Placements($this->db);
        foreach ($this->db->all("SELECT * FROM sites WHERE user_id = ? AND status = 'active'", [$u['id']]) as $s) {
            $this->db->update('sites', ['billing_suspended' => 1], 'id = ?', [$s['id']]);
            $placements->fanOut($this->jobs, (int) $s['id'], 'site.suspend', [], null);
            $n++;
        }
        $this->db->update('users', ['billing_suspended_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$u['id']]);
        $this->log($u, 'panel.sites_suspended');
        return $n;
    }

    /**
     * Paid (or subscribed again) before deletion: sites suspended for non-payment come back.
     * @param array<string, mixed> $u
     */
    public function reinstate(array $u): int
    {
        if (!empty($u['billing_closed_at'])) {
            return 0;
        }
        $n = 0;
        $placements = new Placements($this->db);
        foreach ($this->db->all("SELECT * FROM sites WHERE user_id = ? AND billing_suspended = 1", [$u['id']]) as $s) {
            $this->db->update('sites', ['billing_suspended' => 0], 'id = ?', [$s['id']]);
            if ($s['status'] === 'suspended') {
                $placements->fanOut($this->jobs, (int) $s['id'], 'site.unsuspend', [], null);
                $n++;
            }
        }
        $this->db->update('users', ['billing_suspended_at' => null, 'billing_notices' => null], 'id = ?', [$u['id']]);
        if ($n > 0) {
            $this->log($u, 'panel.sites_reinstated');
        }
        return $n;
    }

    /**
     * Day 30: a backup of each site taken after the final notice, then the sites and their databases go.
     * @param array<string, mixed> $u
     * @return list<string>
     */
    private function close(array $u, int $noticedAt, int $now): array
    {
        $id = (int) $u['id'];
        $sites = $this->db->all("SELECT * FROM sites WHERE user_id = ? AND status <> 'deleting'", [$id]);
        $waiting = 0;
        $backups = [];
        foreach ($sites as $s) {
            $done = $this->db->scalar("SELECT MAX(id) FROM backups WHERE site_id = ? AND scope = 'full' AND status = 'done' AND started_at >= ?", [$s['id'], gmdate('Y-m-d H:i:s', $noticedAt)]);
            if ($done) {
                $backups[(int) $s['id']] = (int) $done;
                continue;
            }
            $waiting++;
            $pending = $this->db->scalar("SELECT 1 FROM jobs WHERE type = 'site.backup' AND site_id = ? AND status IN ('queued','running') LIMIT 1", [$s['id']]);
            if (!$pending) {
                $this->jobs->dispatch('site.backup', ['site_id' => (int) $s['id'], 'final' => true], null, (int) $s['id']);
            }
        }
        if ($waiting > 0) {
            return ["customer #{$id}: waiting for the final backup of {$waiting} site(s)"];
        }
        $dbs = 0;
        foreach ($sites as $s) {
            foreach ($this->db->all("SELECT * FROM `databases` WHERE site_id = ? AND status <> 'deleting'", [$s['id']]) as $d) {
                $this->db->update('databases', ['status' => 'deleting'], 'id = ?', [$d['id']]);
                $this->jobs->dispatch('database.delete', ['database_id' => (int) $d['id']], null, null, (int) $d['id'], (int) $d['server_id']);
                $dbs++;
            }
            $this->db->update('sites', ['status' => 'deleting'], 'id = ?', [$s['id']]);
            $this->jobs->dispatch('site.delete', ['site_id' => (int) $s['id']], null, (int) $s['id']);
        }
        $this->db->update('users', ['billing_closed_at' => gmdate('Y-m-d H:i:s', $now), 'billing_final_backups' => implode(',', $backups) ?: null], 'id = ?', [$id]);
        \ManageHost\Desk\HostedDesk::customerState($this->db, $id, 'closed');
        $this->log($u, 'panel.account_closed');
        $keep = self::timeline()['keep'];
        $this->email($u, 'Your sites have been deleted',
            "As we told you, your sites and their databases have now been deleted. We keep a final backup of each for {$keep} days (until "
            . gmdate('j F Y', $now + $keep * 86400) . "): contact us before then if you need a copy.");
        return ["customer #{$id}: closed: " . count($sites) . " site(s) and {$dbs} database(s) deleted after their final backups"];
    }

    /** Final backups of closed accounts, once kept for billing.final_backup_days. @return list<string> */
    private function expireFinalBackups(int $now): array
    {
        $keep = self::timeline()['keep'];
        $out = [];
        foreach ($this->db->all('SELECT id, billing_final_backups FROM users WHERE billing_closed_at IS NOT NULL AND billing_closed_at <= ? AND billing_final_backups IS NOT NULL', [gmdate('Y-m-d H:i:s', $now - $keep * 86400)]) as $u) {
            $ids = array_filter(array_map('intval', explode(',', (string) $u['billing_final_backups'])));
            $manager = \ManageHost\Backup\BackupManager::fromConfig($this->db, new \ManageHost\Provisioning\System());
            $left = [];
            foreach ($ids as $b) {
                if (!$manager->deleteBackup($b)) {
                    $left[] = $b;
                }
            }
            $this->db->update('users', ['billing_final_backups' => $left ? implode(',', $left) : null], 'id = ?', [$u['id']]);
            $out[] = "customer #{$u['id']}: " . (count($ids) - count($left)) . ' final backup(s) deleted after ' . $keep . ' days';
        }
        return $out;
    }

    /** @param array<string, mixed> $u @return array<string, int> */
    public static function notices(array $u): array
    {
        $n = json_decode((string) ($u['billing_notices'] ?? ''), true);
        return is_array($n) ? array_map('intval', $n) : [];
    }

    /** @param array<string, mixed> $u */
    /** @param array<string, mixed> $u @return bool whether it was sent (or queued to send) */
    private function email(array $u, string $subject, string $body): bool
    {
        if ($this->mailer !== null) {
            return (bool) ($this->mailer)($u, $subject, $body);
        }
        if (!\ManageHost\Mail\GhostParse::configured() || !filter_var((string) $u['email'], FILTER_VALIDATE_EMAIL)) {
            return false;
        }
        $name = (string) Config::get('app.name', 'ManageHost');
        $text = "Hello {$u['name']},\n\n{$body}\n\n{$name}";
        try {
            \ManageHost\Mail\GhostParse::fromConfig()->send((string) Config::get('alerts.from'), $name, [(string) $u['email']], $subject, $text,
                '<p>' . nl2br(htmlspecialchars($text, ENT_QUOTES)) . '</p>', 'mh-closure-' . $u['id'] . '-' . substr(sha1($subject), 0, 10));
            return true;
        } catch (\Throwable $e) {
            error_log('billing: closure email: ' . $e->getMessage());
            return false;
        }
    }

    /** @param array<string, mixed> $u */
    private function log(array $u, string $type): void
    {
        $this->db->insert('billing_events', ['id' => $type . ':' . $u['id'] . ':' . bin2hex(random_bytes(6)), 'type' => $type, 'user_id' => $u['id'], 'received_at' => gmdate('Y-m-d H:i:s')]);
    }
}
