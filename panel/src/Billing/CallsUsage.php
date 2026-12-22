<?php
declare(strict_types=1);

namespace ManageHost\Billing;

use ManageHost\Core\Database;
use ManageHost\Email\GhostParseClient;

/**
 * Calls (on customers' own SIP trunks) and meetings of more than 6 people, measured by GhostParse and billed here by
 * the minute. Hourly, the panel copies the last few days from GhostParse (`GET /ops/api/usage`) for every GhostParse
 * account it bills: each customer's own (users.ghostparse_account_id) and each of their hosted Desk organisations'
 * (desk_orgs.ghostparse_account_id). Once a day is two days old (calls that end after midnight are counted by then), it
 * goes to Stripe's two meters, once, and isn't changed again.
 *
 * GhostParse only answers for accounts handed to ManageHost for billing (Email ops → the account → Billing by
 * ManageHost); for desk-cloud's own account, that covers every hosted Desk organisation.
 */
final class CallsUsage
{
    /** Days fetched each time; later corrections to older days aren't billed (or credited). */
    public const FETCH_DAYS = 5;

    /** @var callable(): GhostParseClient */
    private $client;

    public function __construct(private readonly Database $db, ?callable $client = null)
    {
        $this->client = $client ?? static fn (): GhostParseClient => GhostParseClient::fromConfig('ManageHost billing');
    }

    /** @return array<string, array{user_id: int, source: string}> GhostParse account id => who pays for it */
    public function accounts(?int $now = null): array
    {
        $out = [];
        foreach ($this->db->all("SELECT id, ghostparse_account_id FROM users WHERE role = 'customer' AND ghostparse_account_id IS NOT NULL") as $u) {
            $out[(string) $u['ghostparse_account_id']] = ['user_id' => (int) $u['id'], 'source' => 'Email'];
        }
        // Closed organisations for a while yet: their last days still get billed.
        $since = gmdate('Y-m-d H:i:s', ($now ?? time()) - 40 * 86400);
        foreach ($this->db->all('SELECT user_id, slug, ghostparse_account_id FROM desk_orgs WHERE ghostparse_account_id IS NOT NULL AND (closed_at IS NULL OR closed_at > ?)', [$since]) as $o) {
            $out[(string) $o['ghostparse_account_id']] ??= ['user_id' => (int) $o['user_id'], 'source' => 'Desk: ' . $o['slug']];
        }
        return $out;
    }

    /**
     * Copy the last few days from GhostParse. Days already sent to Stripe aren't changed.
     * @return array{rows: int, not_billed_here: list<string>}
     */
    public function import(?int $now = null): array
    {
        $now ??= time();
        $accounts = $this->accounts($now);
        $out = ['rows' => 0, 'not_billed_here' => []];
        if ($accounts === []) {
            return $out;
        }
        $from = gmdate('Y-m-d', $now - self::FETCH_DAYS * 86400);
        $fetched = gmdate('Y-m-d H:i:s', $now);
        foreach (array_chunk(array_keys($accounts), 200) as $ids) {
            $r = ($this->client)()->ops('GET', 'usage?' . http_build_query(['accounts' => implode(',', $ids), 'from' => $from]));
            foreach ((array) ($r['not_billed_here'] ?? []) as $id) {
                $out['not_billed_here'][] = (string) $id;
            }
            foreach ((array) ($r['usage'] ?? []) as $u) {
                $id = (string) ($u['account_id'] ?? '');
                $day = (string) ($u['day'] ?? '');
                if (!isset($accounts[$id]) || !preg_match('/^\d{4}-\d{2}-\d{2}$/D', $day)) {
                    continue;
                }
                $set = ['phone_minutes' => max(0, (int) ($u['phone_minutes'] ?? 0)), 'meeting_seconds' => max(0, (int) ($u['meeting_seconds'] ?? 0)), 'fetched_at' => $fetched];
                $have = $this->db->first('SELECT reported_at FROM voice_usage WHERE account_id = ? AND day = ?', [$id, $day]);
                if ($have === null) {
                    $this->db->insert('voice_usage', ['account_id' => $id, 'day' => $day, 'user_id' => $accounts[$id]['user_id'],
                        'source' => mb_substr($accounts[$id]['source'], 0, 120)] + $set);
                } elseif ($have['reported_at'] === null) {
                    $this->db->update('voice_usage', $set, 'account_id = ? AND day = ? AND reported_at IS NULL', [$id, $day]);
                } else {
                    continue; // already billed
                }
                $out['rows']++;
            }
        }
        return $out;
    }

    /**
     * Send each day that's at least two days old to Stripe: a call-minutes event and a meeting person-minutes event,
     * whose identifiers stop a retry counting twice.
     * @return array{sent: int, skipped: int, failed: int}
     */
    public function report(Billing $billing, ?int $now = null): array
    {
        $now ??= time();
        $out = ['sent' => 0, 'skipped' => 0, 'failed' => 0];
        $rows = $this->db->all(
            'SELECT v.*, x.stripe_customer_id, x.stripe_subscription_id, x.billing_status FROM voice_usage v JOIN users x ON x.id = v.user_id
              WHERE v.reported_at IS NULL AND v.day <= ? ORDER BY v.day, v.account_id LIMIT 500',
            [gmdate('Y-m-d', $now - 2 * 86400)],
        );
        $stamp = gmdate('Y-m-d H:i:s', $now);
        foreach ($rows as $r) {
            $minutes = (int) $r['phone_minutes'];
            $meeting = intdiv((int) $r['meeting_seconds'], 60);
            $note = null;
            if ($minutes === 0 && $meeting === 0) {
                $note = 'nothing to report';
            } elseif (empty($r['stripe_customer_id']) || empty($r['stripe_subscription_id']) || in_array($r['billing_status'], ['canceled', 'incomplete_expired'], true)) {
                $note = 'not billed: no subscription';
            } elseif (strtotime($r['day'] . ' UTC') < $now - 30 * 86400) {
                $note = 'too old to report (Stripe takes 35 days)';
            }
            $where = ['account_id = ? AND day = ?', [$r['account_id'], $r['day']]];
            if ($note !== null) {
                $this->db->update('voice_usage', ['reported_at' => $stamp, 'report_note' => $note], ...$where);
                $out['skipped']++;
                continue;
            }
            $ts = (int) strtotime($r['day'] . ' 23:59:00 UTC');
            $tag = substr(hash('sha256', $r['account_id']), 0, 16) . '-' . $r['day'];
            try {
                foreach ([[Catalogue::CALLS_METER_EVENT, 'mh-calls-', $minutes], [Catalogue::MEETINGS_METER_EVENT, 'mh-meet-', $meeting]] as [$event, $prefix, $value]) {
                    if ($value > 0) {
                        $billing->stripe()->post('/v1/billing/meter_events', [
                            'event_name' => $event,
                            'payload' => ['stripe_customer_id' => (string) $r['stripe_customer_id'], 'value' => (string) $value],
                            'identifier' => $prefix . $tag,
                            'timestamp' => $ts,
                        ], $prefix . $tag);
                    }
                }
                $this->db->update('voice_usage', ['reported_at' => $stamp, 'report_note' => 'sent'], ...$where);
                $out['sent']++;
            } catch (StripeException $e) {
                $this->db->update('voice_usage', ['report_note' => mb_substr('failed: ' . $e->getMessage(), 0, 255)], ...$where);
                $out['failed']++;
            }
        }
        return $out;
    }

    /**
     * This calendar month, for the Billing page.
     * @return array{phone_minutes: int, meeting_minutes: int, calls_cost: float, meetings_cost: float, by_source: array<string, array{phone_minutes: int, meeting_minutes: int}>, updated: ?string}
     */
    public static function month(Database $db, int $userId, ?int $now = null): array
    {
        $out = ['phone_minutes' => 0, 'meeting_minutes' => 0, 'calls_cost' => 0.0, 'meetings_cost' => 0.0, 'by_source' => [], 'updated' => null];
        foreach ($db->all('SELECT source, SUM(phone_minutes) AS p, SUM((meeting_seconds - meeting_seconds % 60) / 60) AS m, MAX(fetched_at) AS f FROM voice_usage WHERE user_id = ? AND day >= ? GROUP BY source ORDER BY source',
            [$userId, gmdate('Y-m-01', $now ?? time())]) as $r) {
            $out['by_source'][(string) $r['source']] = ['phone_minutes' => (int) $r['p'], 'meeting_minutes' => (int) $r['m']];
            $out['phone_minutes'] += (int) $r['p'];
            $out['meeting_minutes'] += (int) $r['m'];
            $out['updated'] = max((string) $out['updated'], (string) $r['f']) ?: null;
        }
        $out['calls_cost'] = Catalogue::callsCost($out['phone_minutes']);
        $out['meetings_cost'] = Catalogue::meetingsCost($out['meeting_minutes']);
        return $out;
    }

    /** Whether a customer's subscription carries the calls and meetings prices: they have email or hosted Desk with us. */
    public static function applies(Database $db, int $userId): bool
    {
        return (bool) $db->scalar(
            "SELECT (SELECT COUNT(*) FROM users WHERE id = ? AND ghostparse_account_id IS NOT NULL) + (SELECT COUNT(*) FROM desk_orgs WHERE user_id = ?)",
            [$userId, $userId],
        );
    }
}
