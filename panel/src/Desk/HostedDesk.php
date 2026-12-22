<?php
declare(strict_types=1);

namespace ManageHost\Desk;

use ManageHost\Billing\Billing;
use ManageHost\Billing\Catalogue;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * Hosted Desk sold from the panel. desk-cloud runs each organisation (its own database, key, files and GhostParse
 * account); the panel keeps what it bills (desk_orgs) and drives desk-cloud over its API:
 *
 *  - customers buy a Desk (Essentials or Business, a number of people, extra storage), change it, and cancel it;
 *  - it's billed on their ManageHost subscription, prorated, from the moment it's set up (Catalogue::DESK_PLANS);
 *  - when their payments fall behind, Desk follows: past_due (administrators are warned) when an invoice fails,
 *    read_only when their add-ons are paused (billing.pause_after_days), active once paid. A cancelled subscription
 *    closes their Desks (read-only until an operator deletes them).
 *
 * State changes are recorded here first (state_pending) and sent to desk-cloud straight away; whatever doesn't
 * get through (desk-cloud busy or down) is sent again by the control worker each minute (pushPending).
 */
final class HostedDesk
{
    public const STATES = ['active', 'past_due', 'read_only', 'closed'];
    public const NOTICES = [
        'past_due' => 'A payment to ManageHost has failed. Desk keeps working: an administrator can pay it in the ManageHost panel.',
        'read_only' => 'Sending and changes are paused until the overdue ManageHost invoice is paid. Everything can still be read and downloaded.',
    ];

    private ?DeskCloudClient $client;

    public function __construct(private readonly Database $db, ?DeskCloudClient $client = null)
    {
        $this->client = $client;
    }

    public static function enabled(): bool
    {
        return DeskCloudClient::configured();
    }

    private function client(): DeskCloudClient
    {
        return $this->client ??= DeskCloudClient::fromConfig();
    }

    public static function ref(int $userId): string
    {
        return "managehost:{$userId}";
    }

    /** @return list<array<string, mixed>> a customer's Desks, newest first, cancelled ones last */
    public function forUser(int $userId): array
    {
        return $this->db->all("SELECT * FROM desk_orgs WHERE user_id = ? ORDER BY state = 'closed', id DESC", [$userId]);
    }

    /** @return array<string, mixed>|null */
    public function find(string $slug): ?array
    {
        return $this->db->first('SELECT * FROM desk_orgs WHERE slug = ?', [strtolower($slug)]);
    }

    /**
     * What a customer pays for Desk, by lookup key: every Desk that's set up and not cancelled.
     * @return array<string, int>
     */
    public static function quantities(Database $db, int $userId): array
    {
        $q = [];
        foreach ($db->all("SELECT plan, seats, storage_units FROM desk_orgs WHERE user_id = ? AND status = 'ready' AND state <> 'closed'", [$userId]) as $o) {
            if (!isset(Catalogue::DESK_PLANS[$o['plan']])) {
                continue;
            }
            $q[Catalogue::deskKey((string) $o['plan'])] = ($q[Catalogue::deskKey((string) $o['plan'])] ?? 0) + (int) $o['seats'];
            if ((int) $o['storage_units'] > 0) {
                $q[Catalogue::deskKey('storage')] = ($q[Catalogue::deskKey('storage')] ?? 0) + (int) $o['storage_units'];
            }
        }
        return $q;
    }

    /**
     * Why this customer can't buy (or reopen) a Desk now, or null. With billing on, it goes on their subscription,
     * so they need one that's being paid.
     * @param array<string, mixed> $user
     */
    public static function cannotBuy(array $user): ?string
    {
        if (!self::enabled()) {
            return 'Hosted Desk isn\'t available here yet.';
        }
        if (($user['role'] ?? '') !== 'customer') {
            return 'Desk is bought for a customer: open the customer first.';
        }
        if (!Billing::enabled()) {
            return null; // invoiced by hand
        }
        if (empty($user['billing_plan']) || empty($user['stripe_subscription_id']) || !in_array($user['billing_status'], ['active', 'trialing', 'past_due'], true)) {
            return 'Set up payment on the Billing page first: Desk is added to your monthly invoice.';
        }
        if (!empty($user['billing_past_due_since'])) {
            return 'Please pay the overdue invoice on the Billing page first.';
        }
        return null;
    }

    /** Is this address free? @return array{ok: bool, problem: ?string, host: ?string} */
    public function checkSlug(string $slug): array
    {
        $a = $this->client()->call('GET', 'slugs/' . rawurlencode(strtolower(trim($slug))));
        return ['ok' => (bool) ($a['ok'] ?? false), 'problem' => $a['problem'] ?? null, 'host' => $a['host'] ?? null];
    }

    /**
     * Buy a Desk: desk-cloud makes it and sets it up (a few seconds), then it's added to the subscription.
     * @param array<string, mixed> $user
     * @param array<string, mixed> $in slug, name, owner_email, owner_name, plan, seats, storage_units
     * @return array{org: array<string, mixed>, password: ?string, billing: ?string}
     */
    public function create(array $user, array $in, ?int $actor, bool $reviewed = false): array
    {
        if (($why = self::cannotBuy($user)) !== null) {
            throw new ValidationException(['desk' => $why]);
        }
        $slug = strtolower(trim((string) ($in['slug'] ?? '')));
        $name = trim((string) ($in['name'] ?? ''));
        $owner = strtolower(trim((string) ($in['owner_email'] ?? '')));
        [$plan, $seats, $units] = self::planInput($in);
        $errors = [];
        if (!preg_match('/^[a-z][a-z0-9-]{1,38}[a-z0-9]$/D', $slug) || str_contains($slug, '--')) {
            $errors['slug'] = 'Use 3 to 40 lower-case letters, digits and single hyphens, starting with a letter.';
        }
        if ($name === '' || mb_strlen($name) > 120) {
            $errors['name'] = 'Give the organisation a name (up to 120 characters).';
        }
        if (!filter_var($owner, FILTER_VALIDATE_EMAIL)) {
            $errors['owner_email'] = 'Give the email address of the person who\'ll run it (Desk\'s first administrator).';
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        try {
            $a = $this->client()->call('POST', 'orgs', [
                'slug' => $slug, 'name' => $name, 'owner_email' => $owner, 'owner_name' => trim((string) ($in['owner_name'] ?? '')),
                'ref' => self::ref((int) $user['id']), 'plan' => $plan, 'seats' => $seats, 'storage_units' => $units,
                'manage_url' => Billing::panelUrl('/desk/' . $slug), 'reviewed' => $reviewed,
            ]);
        } catch (DeskCloudException $e) {
            throw $e->status() === 422 ? new ValidationException(['slug' => $e->getMessage()]) : $e;
        }
        $o = (array) $a['org'];
        $now = gmdate('Y-m-d H:i:s');
        $this->db->insert('desk_orgs', [
            'user_id' => (int) $user['id'], 'slug' => $slug, 'name' => $name, 'url' => $o['url'] ?? null, 'owner_email' => $owner,
            'ghostparse_account_id' => self::gpId($o),
            'plan' => $plan, 'seats' => $seats, 'storage_units' => $units,
            'status' => (string) ($o['status'] ?? 'provisioning'), 'state' => 'active', 'error' => $o['error'] ?? null,
            'created_by' => $actor, 'created_at' => $now, 'updated_at' => $now,
        ]);
        $billing = (new Billing($this->db))->afterChange((int) $user['id']);
        return ['org' => $this->find($slug) ?? [], 'password' => isset($a['password']) ? (string) $a['password'] : null, 'billing' => $billing];
    }

    /** Carry on setting up one that stopped. @return array{org: array<string, mixed>, password: ?string} */
    public function retry(array $org): array
    {
        $a = $this->client()->call('POST', 'orgs/' . $org['slug'] . '/provision');
        $this->record($org, (array) $a['org']);
        (new Billing($this->db))->afterChange((int) $org['user_id']);
        return ['org' => $this->find((string) $org['slug']) ?? $org, 'password' => isset($a['password']) ? (string) $a['password'] : null];
    }

    /** Change the plan, people or storage: desk-cloud first (it refuses fewer people than use it), then the subscription. */
    public function change(array $org, array $in): ?string
    {
        if ($org['state'] === 'closed') {
            throw new ValidationException(['plan' => 'This Desk is cancelled: reopen it first.']);
        }
        [$plan, $seats, $units] = self::planInput($in);
        try {
            $a = $this->client()->call('POST', 'orgs/' . $org['slug'] . '/plan', ['plan' => $plan, 'seats' => $seats, 'storage_units' => $units]);
        } catch (DeskCloudException $e) {
            throw $e->status() === 422 ? new ValidationException(['seats' => $e->getMessage()]) : $e;
        }
        $this->db->update('desk_orgs', ['plan' => $plan, 'seats' => $seats, 'storage_units' => $units, 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$org['id']]);
        $this->record($org, (array) $a['org']);
        return (new Billing($this->db))->afterChange((int) $org['user_id']);
    }

    /** Cancel: read-only straight away, no longer billed; an operator deletes it after desk-cloud's days. */
    public function close(array $org): ?string
    {
        $this->client()->call('POST', 'orgs/' . $org['slug'] . '/close');
        $now = gmdate('Y-m-d H:i:s');
        $this->db->update('desk_orgs', ['state' => 'closed', 'closed_at' => $now, 'state_pending' => 0, 'sync_error' => null, 'updated_at' => $now], 'id = ?', [$org['id']]);
        return (new Billing($this->db))->afterChange((int) $org['user_id']);
    }

    /** @param array<string, mixed> $user */
    public function reopen(array $user, array $org): ?string
    {
        if (($why = self::cannotBuy($user)) !== null) {
            throw new ValidationException(['desk' => $why]);
        }
        $this->client()->call('POST', 'orgs/' . $org['slug'] . '/reopen');
        $this->db->update('desk_orgs', ['state' => 'active', 'closed_at' => null, 'state_pending' => 0, 'sync_error' => null, 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$org['id']]);
        return (new Billing($this->db))->afterChange((int) $org['user_id']);
    }

    /** desk-cloud's view of it now, with what it uses (null: it didn't answer). @return array<string, mixed>|null */
    public function refresh(array $org): ?array
    {
        try {
            $o = (array) ($this->client()->call('GET', 'orgs/' . $org['slug'])['org'] ?? []);
        } catch (DeskCloudException) {
            return null;
        }
        $this->record($org, $o);
        return $o;
    }

    /** Keep what desk-cloud reports about setting it up (and its address, once it has its own domain). */
    private function record(array $org, array $o): void
    {
        $set = [];
        foreach (['status' => 'status', 'url' => 'url', 'error' => 'error'] as $mine => $theirs) {
            if (array_key_exists($theirs, $o) && ($o[$theirs] ?? null) !== $org[$mine]) {
                $set[$mine] = $o[$theirs] === null ? null : mb_substr((string) $o[$theirs], 0, $mine === 'error' ? 1000 : 300);
            }
        }
        // Its GhostParse account: its calls and large meetings are billed from that account's usage.
        if (($gp = self::gpId($o)) !== null && $gp !== ($org['ghostparse_account_id'] ?? null)) {
            $set['ghostparse_account_id'] = $gp;
        }
        if ($set !== []) {
            $this->db->update('desk_orgs', $set + ['updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$org['id']]);
        }
    }

    /** @param array<string, mixed> $o desk-cloud's organisation */
    private static function gpId(array $o): ?string
    {
        $id = (string) ($o['ghostparse_account_id'] ?? '');
        return preg_match('/^[\w-]{1,64}$/D', $id) ? $id : null;
    }

    /** @return array{0: string, 1: int, 2: int} */
    private static function planInput(array $in): array
    {
        $plan = (string) ($in['plan'] ?? '');
        $seats = (int) ($in['seats'] ?? 0);
        $units = (int) ($in['storage_units'] ?? 0);
        $errors = [];
        if (!isset(Catalogue::DESK_PLANS[$plan])) {
            $errors['plan'] = 'Choose Essentials or Business.';
        }
        if ($seats < 1 || $seats > 10000) {
            $errors['seats'] = 'Choose from 1 to 10,000 people.';
        }
        if ($units < 0 || $units > 1000) {
            $errors['storage_units'] = 'Choose up to 1,000 blocks of 100 GB.';
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        return [$plan, $seats, $units];
    }

    // ------------------------------------------------------------ following the customer's payments

    /**
     * A customer's payments changed (Billing): their Desks follow. 'active' only lifts past_due and read_only;
     * 'closed' closes every Desk. Never throws: what doesn't reach desk-cloud now is sent again (pushPending).
     */
    public static function customerState(Database $db, int $userId, string $state, ?DeskCloudClient $client = null): void
    {
        if (!in_array($state, self::STATES, true)) {
            throw new \InvalidArgumentException($state);
        }
        $from = match ($state) {
            'active' => ['past_due', 'read_only'],
            'past_due' => ['active'],
            'read_only' => ['active', 'past_due'],
            'closed' => ['active', 'past_due', 'read_only'],
        };
        $marks = implode(',', array_fill(0, count($from), '?'));
        $now = gmdate('Y-m-d H:i:s');
        $n = $db->query("UPDATE desk_orgs SET state = ?, state_pending = 1, updated_at = ?" . ($state === 'closed' ? ', closed_at = ?' : '')
            . " WHERE user_id = ? AND state IN ({$marks})", [$state, $now, ...($state === 'closed' ? [$now] : []), $userId, ...$from])->rowCount();
        if ($n > 0 && self::enabled()) {
            try {
                (new self($db, $client))->pushPending($userId);
            } catch (\Throwable $e) {
                error_log('hosted desk: ' . $e->getMessage());
            }
        }
    }

    /** Send desk-cloud the states it hasn't had yet. @return array{sent: int, failed: int} */
    public function pushPending(?int $userId = null): array
    {
        $out = ['sent' => 0, 'failed' => 0];
        $rows = $userId === null
            ? $this->db->all('SELECT * FROM desk_orgs WHERE state_pending = 1 ORDER BY id LIMIT 100')
            : $this->db->all('SELECT * FROM desk_orgs WHERE state_pending = 1 AND user_id = ? ORDER BY id', [$userId]);
        foreach ($rows as $o) {
            try {
                if ($o['status'] !== 'ready' && $o['status'] !== 'failed') {
                    continue; // still being set up: next time
                }
                $o['state'] === 'closed'
                    ? $this->client()->call('POST', 'orgs/' . $o['slug'] . '/close')
                    : $this->client()->call('POST', 'orgs/' . $o['slug'] . '/state', ['state' => $o['state'], 'notice' => self::NOTICES[$o['state']] ?? null]);
                $this->db->update('desk_orgs', ['state_pending' => 0, 'sync_error' => null], 'id = ? AND state = ?', [$o['id'], $o['state']]);
                $out['sent']++;
            } catch (DeskCloudException $e) {
                $this->db->update('desk_orgs', ['sync_error' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$o['id']]);
                $out['failed']++;
            }
        }
        return $out;
    }

    /** The control worker, each minute: states still to send. */
    public static function maintain(Database $db): void
    {
        if (!self::enabled()) {
            return;
        }
        $desk = new self($db);
        $r = $desk->pushPending();
        if ($r['failed'] > 0) {
            fwrite(STDERR, "hosted desk: {$r['failed']} state change(s) didn't reach desk-cloud; retrying\n");
        }
        // Hourly: organisations set up before desk-cloud said which GhostParse account is theirs, or still being set up.
        if ((int) gmdate('i') !== 17) {
            return;
        }
        foreach ($db->all("SELECT * FROM desk_orgs WHERE ghostparse_account_id IS NULL AND state <> 'closed' ORDER BY id LIMIT 20") as $org) {
            $desk->refresh($org);
        }
    }
}
