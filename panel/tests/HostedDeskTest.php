<?php
declare(strict_types=1);

use ManageHost\Billing\Billing;
use ManageHost\Billing\Catalogue;
use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Desk\DeskCloudClient;
use ManageHost\Desk\DeskCloudException;
use ManageHost\Desk\HostedDesk;

/**
 * desk-cloud's API, as far as the panel needs it: checks each request's signature the way desk-cloud does, keeps
 * organisations in memory, and can be made to fail.
 */
final class FakeDeskCloud
{
    public const SECRET = 'a-shared-secret-of-more-than-thirty-two-characters';
    public array $orgs = [];
    public array $calls = [];
    public ?array $fail = null;      // [status, message] for every request until cleared
    public bool $stopAtGhostParse = false;
    public int $users = 1;

    public function client(): DeskCloudClient
    {
        return new DeskCloudClient('https://billing.desk.test/', self::SECRET, $this->transport());
    }

    public function transport(): callable
    {
        return function (string $method, string $url, array $headers, string $body): array {
            $h = [];
            foreach ($headers as $line) {
                [$k, $v] = explode(': ', $line, 2);
                $h[strtolower($k)] = $v;
            }
            $path = (string) parse_url($url, PHP_URL_PATH) . (($q = parse_url($url, PHP_URL_QUERY)) ? "?{$q}" : '');
            $want = DeskCloudClient::sign(self::SECRET, (int) $h['x-desk-timestamp'], $h['x-desk-nonce'], $method, $path, $body);
            if (!hash_equals($want, $h['x-desk-signature']) || abs(time() - (int) $h['x-desk-timestamp']) > 300) {
                return [401, '{"error":"unauthorized"}'];
            }
            $in = $body === '' ? [] : json_decode($body, true);
            $this->calls[] = "{$method} " . substr($path, strlen('/api/v1/')) . ($in ? ' ' . json_encode($in) : '');
            if ($this->fail !== null) {
                return [$this->fail[0], json_encode(['error' => 'x', 'message' => $this->fail[1]])];
            }
            if ($method === 'GET' && preg_match('#^/api/v1/slugs/(.+)$#', $path, $m)) {
                $free = !isset($this->orgs[$m[1]]);
                return [200, json_encode(['ok' => $free, 'problem' => $free ? null : 'Taken.', 'host' => "{$m[1]}.desk.test"])];
            }
            if ($method === 'POST' && $path === '/api/v1/orgs') {
                if (isset($this->orgs[$in['slug']])) {
                    return [422, json_encode(['error' => 'invalid', 'message' => "“{$in['slug']}” is taken."])];
                }
                $this->orgs[$in['slug']] = ['slug' => $in['slug'], 'url' => "https://{$in['slug']}.desk.test/", 'status' => $this->stopAtGhostParse ? 'failed' : 'ready',
                    'error' => $this->stopAtGhostParse ? 'ghostparse: down' : null, 'state' => 'active', 'plan' => $in['plan'], 'seats' => $in['seats'], 'manage_url' => $in['manage_url'], 'ref' => $in['ref'],
                    'ghostparse_account_id' => $this->stopAtGhostParse ? null : 'acct_desk_' . $in['slug']];
                return $this->stopAtGhostParse ? [202, json_encode(['org' => $this->orgs[$in['slug']]])] : [201, json_encode(['org' => $this->orgs[$in['slug']], 'password' => 'abcde-fghjk-mnpqr-stuvw'])];
            }
            if (!preg_match('#^/api/v1/orgs/([a-z0-9-]+)(?:/([a-z]+))?$#', $path, $m) || !isset($this->orgs[$m[1]])) {
                return [404, '{"error":"not_found"}'];
            }
            $o = &$this->orgs[$m[1]];
            switch ($m[2] ?? '') {
                case '':
                    return [200, json_encode(['org' => $o + ['usage' => ['users' => $this->users, 'storage_bytes' => 1 << 30]]])];
                case 'provision':
                    $o['ghostparse_account_id'] = 'acct_desk_' . $o['slug'];
                    $o['status'] = 'ready';
                    $o['error'] = null;
                    return [200, json_encode(['org' => $o, 'password' => 'vwxyz-abcde-fghjk-mnpqr'])];
                case 'plan':
                    if ($in['seats'] < $this->users) {
                        return [422, json_encode(['error' => 'invalid', 'message' => "{$this->users} people use this Desk now: choose at least {$this->users}."])];
                    }
                    $o['plan'] = $in['plan'];
                    $o['seats'] = $in['seats'];
                    break;
                case 'state':
                    $o['state'] = $in['state'];
                    $o['notice'] = $in['notice'] ?? null;
                    break;
                case 'close':
                    $o['state'] = 'closed';
                    break;
                case 'reopen':
                    $o['state'] = 'active';
                    break;
            }
            return [200, json_encode(['org' => $o])];
        };
    }
}

function desk_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, name TEXT, company TEXT, email TEXT, is_active INT DEFAULT 1, billing_plan TEXT, stripe_customer_id TEXT,
        stripe_subscription_id TEXT, billing_status TEXT, billing_past_due_since TEXT, billing_paused_at TEXT, billing_period_end TEXT, billing_cancel_at TEXT, billing_term_ends_at TEXT,
        billing_synced_at TEXT, billing_sync_error TEXT, ghostparse_account_id TEXT)");
    $pdo->exec('CREATE TABLE billing_catalogue (name TEXT PRIMARY KEY, stripe_id TEXT, amount TEXT, updated_at TEXT)');
    $pdo->exec("CREATE TABLE sites (id INTEGER PRIMARY KEY, user_id INT, domain TEXT, environment TEXT DEFAULT 'production', status TEXT DEFAULT 'active', autoscale_enabled INT DEFAULT 0,
        autoscale_warm INT DEFAULT 0, backup_frequency TEXT DEFAULT 'daily', backup_retention TEXT DEFAULT 'standard', billing_paused TEXT)");
    $pdo->exec('CREATE TABLE billing_extras (user_id INT, addon TEXT, quantity INT, updated_at TEXT)');
    $pdo->exec('CREATE TABLE billing_events (id TEXT PRIMARY KEY, type TEXT, user_id INT, received_at TEXT)');
    $sql = (string) file_get_contents(dirname(__DIR__) . '/migrations/070_hosted_desk.sql');
    $sql = preg_replace(['/--[^\n]*/', '/AUTO_INCREMENT PRIMARY KEY/', '/INT UNSIGNED/', '/,\s*KEY \w+ \(\w+\)/', '/,\s*CONSTRAINT[^\n]*/', '/\) ENGINE=.*$/s'],
        ['', 'PRIMARY KEY AUTOINCREMENT', 'INTEGER', '', '', ')'], $sql);
    $pdo->exec(str_replace('INTEGER PRIMARY KEY AUTOINCREMENT', 'INTEGER PRIMARY KEY AUTOINCREMENT', $sql));
    $pdo->exec('ALTER TABLE desk_orgs ADD COLUMN ghostparse_account_id TEXT');
    $pdo->exec('CREATE TABLE voice_usage (account_id TEXT, day TEXT, user_id INT, source TEXT, phone_minutes INT DEFAULT 0, meeting_seconds INT DEFAULT 0,
        fetched_at TEXT, reported_at TEXT, report_note TEXT, PRIMARY KEY (account_id, day))');
    $db = new \ManageHost\Core\Database($pdo);
    $db->insert('users', ['id' => 1, 'role' => 'admin', 'name' => 'Ops', 'email' => 'ops@example.test']);
    $db->insert('users', ['id' => 7, 'role' => 'customer', 'name' => 'Ada', 'company' => 'Acme', 'email' => 'ada@acme.test', 'billing_plan' => 'essential',
        'stripe_subscription_id' => 'sub_1', 'billing_status' => 'active']);
    return $db;
}

/** Run with hosted Desk set up (and billing as given), then put the settings back. */
function with_desk(callable $fn, bool $billing = false): void
{
    $saved = Config::all();
    Config::set(array_replace_recursive($saved, ['desk' => ['api_url' => 'https://billing.desk.test/', 'api_secret' => FakeDeskCloud::SECRET],
        'billing' => ['enabled' => $billing, 'stripe' => ['secret_key' => $billing ? 'rk_test_fake' : '']], 'app' => ['panel_domain' => 'panel.test']]));
    try {
        $fn();
    } finally {
        Config::set($saved);
    }
}

test('hosted desk: requests are signed the way desk-cloud checks them', function () {
    // Worked out with desk-cloud's own Api::sign: the two must never drift apart.
    assert_same('3c5639e240a4d4a19ab48279437667776f54f5d5ce9212bbb529cdeb880040df',
        DeskCloudClient::sign(FakeDeskCloud::SECRET, 1700000000, 'nonce0123456789ab', 'POST', '/api/v1/orgs/acme/plan', '{"plan":"business","seats":5,"storage_units":0}'));
    $fake = new FakeDeskCloud();
    $bad = new DeskCloudClient('https://billing.desk.test/', 'another-secret-of-more-than-thirty-two-chars', $fake->transport());
    $e = assert_throws(DeskCloudException::class, fn () => $bad->call('GET', 'orgs'));
    assert_same(401, $e->status());
    assert_same(true, $fake->client()->call('GET', 'slugs/acme')['ok']);
    assert_same(false, DeskCloudClient::configured(), 'off until set up');
    with_desk(fn () => assert_true(DeskCloudClient::configured() && HostedDesk::enabled()));
});

test('hosted desk: priced per person on the subscription, only once set up and until cancelled', function () {
    assert_same(['name' => 'Desk Business (a person)', 'amount' => 800], Catalogue::fixedPrices()['mh_desk_business']);
    assert_same(400 * 3 + 200 * 2, Catalogue::deskMonthly('essentials', 3, 2));
    $db = desk_db();
    $now = gmdate('Y-m-d H:i:s');
    foreach ([['a', 'essentials', 3, 1, 'ready', 'active'], ['b', 'essentials', 2, 0, 'ready', 'past_due'], ['c', 'business', 10, 2, 'ready', 'read_only'],
              ['d', 'business', 50, 0, 'failed', 'active'], ['e', 'business', 99, 0, 'ready', 'closed']] as [$slug, $plan, $seats, $units, $status, $state]) {
        $db->insert('desk_orgs', ['user_id' => 7, 'slug' => $slug, 'name' => $slug, 'owner_email' => 'x@acme.test', 'plan' => $plan, 'seats' => $seats,
            'storage_units' => $units, 'status' => $status, 'state' => $state, 'created_at' => $now, 'updated_at' => $now]);
    }
    assert_same(['mh_desk_essentials' => 5, 'mh_desk_storage' => 3, 'mh_desk_business' => 10], HostedDesk::quantities($db, 7));
    $user = $db->first('SELECT * FROM users WHERE id = 7');
    $q = (new Billing($db))->quantities($user);
    assert_same([1, 5, 10, 3], [$q['mh_plan_essential'], $q['mh_desk_essentials'], $q['mh_desk_business'], $q['mh_desk_storage']], 'on the same subscription as hosting');
});

test('hosted desk: buying one sets it up at desk-cloud, for this customer, and shows the first password once', function () {
    with_desk(function () {
        $db = desk_db();
        $fake = new FakeDeskCloud();
        $desk = new HostedDesk($db, $fake->client());
        $user = $db->first('SELECT * FROM users WHERE id = 7');
        $in = ['slug' => 'acme', 'name' => 'Acme Ltd', 'owner_email' => 'Ada@Acme.test', 'owner_name' => 'Ada', 'plan' => 'business', 'seats' => 4, 'storage_units' => 0];

        foreach ([['slug' => 'A!'], ['plan' => 'gold'], ['seats' => 0], ['owner_email' => 'nope'], ['name' => '']] as $bad) {
            assert_throws(ValidationException::class, fn () => $desk->create($user, $bad + $in, 7));
        }
        assert_same([], $fake->calls, 'checked here first');

        $made = $desk->create($user, $in, 7);
        assert_same(['acme', 'ready', 'active', 'business', 4, 'https://acme.desk.test/', 'ada@acme.test', 7], [$made['org']['slug'], $made['org']['status'], $made['org']['state'],
            $made['org']['plan'], (int) $made['org']['seats'], $made['org']['url'], $made['org']['owner_email'], (int) $made['org']['user_id']]);
        assert_same('abcde-fghjk-mnpqr-stuvw', $made['password']);
        assert_same(['managehost:7', 'https://panel.test/desk/acme'], [$fake->orgs['acme']['ref'], $fake->orgs['acme']['manage_url']], 'Desk\'s Settings → Billing comes back here');
        assert_same(1, (int) $db->scalar('SELECT COUNT(*) FROM desk_orgs'));

        // desk-cloud's reasons come back as the form's.
        $e = assert_throws(ValidationException::class, fn () => $desk->create($user, $in, 7));
        assert_true(str_contains($e->errors['slug'], 'taken'));
        // desk-cloud down: nothing is recorded or billed.
        $fake->fail = [502, 'Bad gateway'];
        assert_throws(DeskCloudException::class, fn () => $desk->create($user, ['slug' => 'acme2'] + $in, 7));
        $fake->fail = null;
        assert_same(1, (int) $db->scalar('SELECT COUNT(*) FROM desk_orgs'));

        // Set-up stopped part way: kept as failed, not billed, carried on later.
        $fake->stopAtGhostParse = true;
        $made = $desk->create($user, ['slug' => 'acme3'] + $in, 7);
        assert_same(['failed', null], [$made['org']['status'], $made['password']]);
        assert_same(['mh_desk_business' => 4], HostedDesk::quantities($db, 7), 'only the Desk that\'s set up is billed');
        $done = $desk->retry($made['org']);
        assert_same(['ready', 'vwxyz-abcde-fghjk-mnpqr'], [$done['org']['status'], $done['password']]);
        assert_same(8, HostedDesk::quantities($db, 7)['mh_desk_business']);
    });
});

test('hosted desk: only customers paying for hosting can buy, and not while an invoice is overdue', function () {
    with_desk(function () {
        $user = ['id' => 7, 'role' => 'customer', 'billing_plan' => 'essential', 'stripe_subscription_id' => 'sub_1', 'billing_status' => 'active', 'billing_past_due_since' => null];
        assert_same(null, HostedDesk::cannotBuy($user));
        assert_true(str_contains((string) HostedDesk::cannotBuy(['stripe_subscription_id' => null] + $user), 'Set up payment'));
        assert_true(str_contains((string) HostedDesk::cannotBuy(['billing_status' => 'canceled'] + $user), 'Set up payment'));
        assert_true(str_contains((string) HostedDesk::cannotBuy(['billing_past_due_since' => '2026-01-01'] + $user), 'overdue'));
        assert_true(str_contains((string) HostedDesk::cannotBuy(['role' => 'admin'] + $user), 'for a customer'));
    }, true);
    with_desk(fn () => assert_same(null, HostedDesk::cannotBuy(['id' => 7, 'role' => 'customer'])), false);
    assert_true(str_contains((string) HostedDesk::cannotBuy(['id' => 7, 'role' => 'customer']), 'isn\'t available'));
});

test('hosted desk: plan changes go to desk-cloud first, which refuses fewer people than use it; cancel and reopen', function () {
    with_desk(function () {
        $db = desk_db();
        $fake = new FakeDeskCloud();
        $desk = new HostedDesk($db, $fake->client());
        $user = $db->first('SELECT * FROM users WHERE id = 7');
        $org = $desk->create($user, ['slug' => 'acme', 'name' => 'Acme', 'owner_email' => 'ada@acme.test', 'plan' => 'essentials', 'seats' => 3, 'storage_units' => 0], 7)['org'];

        $fake->users = 3;
        $e = assert_throws(ValidationException::class, fn () => $desk->change($org, ['plan' => 'essentials', 'seats' => 2, 'storage_units' => 0]));
        assert_true(str_contains($e->errors['seats'], '3 people use'));
        assert_same(3, (int) $desk->find('acme')['seats'], 'unchanged');
        $desk->change($org, ['plan' => 'business', 'seats' => 6, 'storage_units' => 1]);
        $org = $desk->find('acme');
        assert_same(['business', 6, 1], [$org['plan'], (int) $org['seats'], (int) $org['storage_units']]);
        assert_same(['mh_desk_business' => 6, 'mh_desk_storage' => 1], HostedDesk::quantities($db, 7));

        $live = $desk->refresh($org);
        assert_same(3, $live['usage']['users']);

        $desk->close($org);
        assert_same(['closed', 'closed'], [$desk->find('acme')['state'], $fake->orgs['acme']['state']]);
        assert_same([], HostedDesk::quantities($db, 7), 'no longer billed');
        assert_throws(ValidationException::class, fn () => $desk->change($desk->find('acme'), ['plan' => 'business', 'seats' => 6, 'storage_units' => 0]));
        $desk->reopen($user, $desk->find('acme'));
        assert_same(['active', 'active', null], [$desk->find('acme')['state'], $fake->orgs['acme']['state'], $desk->find('acme')['closed_at']]);
    });
});

test('hosted desk: Desk follows the customer\'s payments, and what doesn\'t reach desk-cloud is sent again', function () {
    with_desk(function () {
        $db = desk_db();
        $fake = new FakeDeskCloud();
        $desk = new HostedDesk($db, $fake->client());
        $user = $db->first('SELECT * FROM users WHERE id = 7');
        foreach (['acme', 'acme-two'] as $slug) {
            $desk->create($user, ['slug' => $slug, 'name' => 'Acme', 'owner_email' => 'ada@acme.test', 'plan' => 'essentials', 'seats' => 2, 'storage_units' => 0], 7);
        }
        $desk->close($desk->find('acme-two'));

        HostedDesk::customerState($db, 7, 'past_due', $fake->client());
        assert_same(['past_due', 'closed'], [$fake->orgs['acme']['state'], $fake->orgs['acme-two']['state']], 'a cancelled Desk stays cancelled');
        assert_true(str_contains((string) $fake->orgs['acme']['notice'], 'payment to ManageHost has failed'));
        assert_same(0, (int) $desk->find('acme')['state_pending']);

        // desk-cloud down when add-ons are paused: recorded, sent when it's back.
        $fake->fail = [503, 'Busy'];
        HostedDesk::customerState($db, 7, 'read_only', $fake->client());
        $row = $desk->find('acme');
        assert_same(['read_only', 1, 'Busy'], [$row['state'], (int) $row['state_pending'], $row['sync_error']]);
        assert_same('past_due', $fake->orgs['acme']['state']);
        $fake->fail = null;
        assert_same(['sent' => 1, 'failed' => 0], $desk->pushPending());
        assert_same(['read_only', 0, null], [$fake->orgs['acme']['state'], (int) $desk->find('acme')['state_pending'], $desk->find('acme')['sync_error']]);
        assert_same(['sent' => 0, 'failed' => 0], $desk->pushPending(), 'nothing left');

        HostedDesk::customerState($db, 7, 'past_due', $fake->client());
        assert_same('read_only', $desk->find('acme')['state'], 'a later failed payment doesn\'t lift read-only');
        HostedDesk::customerState($db, 7, 'active', $fake->client());
        assert_same(['active', null], [$fake->orgs['acme']['state'], $fake->orgs['acme']['notice']]);

        // Their subscription ends: every Desk closes, and stops being billed.
        HostedDesk::customerState($db, 7, 'closed', $fake->client());
        assert_same(['closed', 'closed'], [$fake->orgs['acme']['state'], $desk->find('acme')['state']]);
        assert_true($desk->find('acme')['closed_at'] !== null);
        assert_same([], HostedDesk::quantities($db, 7));
    });
});

test('hosted desk: pausing and resuming a customer\'s add-ons takes their Desk with them', function () {
    with_desk(function () {
        $db = desk_db();
        $now = gmdate('Y-m-d H:i:s');
        $db->insert('desk_orgs', ['user_id' => 7, 'slug' => 'acme', 'name' => 'Acme', 'owner_email' => 'a@acme.test', 'plan' => 'essentials', 'seats' => 2,
            'status' => 'ready', 'state' => 'past_due', 'created_at' => $now, 'updated_at' => $now]);
        $billing = new Billing($db);
        $user = $db->first('SELECT * FROM users WHERE id = 7');
        // desk-cloud isn't reachable from here (no transport): the state is kept for the worker to send.
        Config::set(array_replace_recursive(Config::all(), ['desk' => ['api_url' => 'https://127.0.0.1:9/']]));
        $billing->pause($user);
        assert_same(['read_only', 1], [$db->first('SELECT * FROM desk_orgs')['state'], (int) $db->first('SELECT * FROM desk_orgs')['state_pending']]);
        $billing->resume($db->first('SELECT * FROM users WHERE id = 7'));
        assert_same('active', $db->first('SELECT * FROM desk_orgs')['state']);
    });
});


/** GhostParse's ops usage API, as far as the panel's billing needs it. */
function fake_gp_usage(array &$asked, array $usage, array $notHere = []): callable
{
    return function () use (&$asked, $usage, $notHere): \ManageHost\Email\GhostParseClient {
        return new \ManageHost\Email\GhostParseClient('https://gp.test', str_repeat('s', 40), 'ManageHost billing', function (string $method, string $url) use (&$asked, $usage, $notHere): array {
            parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
            $asked[] = [$method, (string) parse_url($url, PHP_URL_PATH), explode(',', (string) $q['accounts']), (string) $q['from']];
            return [200, json_encode(['usage' => $usage, 'not_billed_here' => $notHere])];
        });
    };
}

test('calls and meetings: GhostParse usage per account and day, for the customer\'s email and each Desk organisation, billed once', function () {
    $db = desk_db();
    $now = (int) strtotime('2026-12-10 12:30:00 UTC');
    $db->update('users', ['ghostparse_account_id' => 'acct_ada', 'stripe_customer_id' => 'cus_ada'], 'id = 7', []);
    $db->insert('users', ['id' => 8, 'role' => 'customer', 'name' => 'Bea', 'email' => 'bea@b.test', 'billing_plan' => 'essential', 'ghostparse_account_id' => 'acct_bea']);
    $t = gmdate('Y-m-d H:i:s', $now);
    $db->insert('desk_orgs', ['user_id' => 7, 'slug' => 'acme', 'name' => 'Acme', 'owner_email' => 'x@acme.test', 'plan' => 'business', 'seats' => 3,
        'storage_units' => 0, 'status' => 'ready', 'state' => 'active', 'ghostparse_account_id' => 'acct_desk_acme', 'created_at' => $t, 'updated_at' => $t]);
    $db->insert('desk_orgs', ['user_id' => 7, 'slug' => 'gone', 'name' => 'Gone', 'owner_email' => 'x@acme.test', 'plan' => 'business', 'seats' => 3, 'storage_units' => 0,
        'status' => 'ready', 'state' => 'closed', 'closed_at' => '2026-09-01 00:00:00', 'ghostparse_account_id' => 'acct_desk_gone', 'created_at' => $t, 'updated_at' => $t]);
    $calls = new \ManageHost\Billing\CallsUsage($db);
    assert_same(['acct_ada' => ['user_id' => 7, 'source' => 'Email'], 'acct_bea' => ['user_id' => 8, 'source' => 'Email'], 'acct_desk_acme' => ['user_id' => 7, 'source' => 'Desk: acme']],
        $calls->accounts($now), 'long-closed organisations are left out');

    $asked = [];
    $usage = [
        ['account_id' => 'acct_ada', 'day' => '2026-12-07', 'phone_minutes' => 30, 'meeting_seconds' => 0],
        ['account_id' => 'acct_desk_acme', 'day' => '2026-12-07', 'phone_minutes' => 12, 'meeting_seconds' => 7259],
        ['account_id' => 'acct_desk_acme', 'day' => '2026-12-09', 'phone_minutes' => 5, 'meeting_seconds' => 600],
        ['account_id' => 'acct_bea', 'day' => '2026-12-07', 'phone_minutes' => 3, 'meeting_seconds' => 0],
        ['account_id' => 'acct_someone_else', 'day' => '2026-12-07', 'phone_minutes' => 999, 'meeting_seconds' => 0],
    ];
    $calls = new \ManageHost\Billing\CallsUsage($db, fake_gp_usage($asked, $usage, ['acct_bea_x']));
    $r = $calls->import($now);
    assert_same(4, $r['rows'], 'never an account the panel didn\'t ask about');
    assert_same(['acct_bea_x'], $r['not_billed_here']);
    assert_same(['GET', '/ops/api/usage', ['acct_ada', 'acct_bea', 'acct_desk_acme'], '2026-12-05'], $asked[0]);

    // Days two days old go to Stripe: call minutes and whole meeting person-minutes, once each; Bea has no subscription.
    $fake = new FakeStripe();
    $billing = new Billing($db, $fake->client());
    $sent = $calls->report($billing, $now);
    assert_same(['sent' => 2, 'skipped' => 1, 'failed' => 0], $sent);
    $events = array_map(fn ($e) => [$e['event_name'], $e['payload']['value'], $e['payload']['stripe_customer_id'], $e['timestamp']], $fake->meterEvents);
    $ts = (string) strtotime('2026-12-07 23:59:00 UTC');
    assert_same([['managehost_call_minutes', '30', 'cus_ada', $ts], ['managehost_call_minutes', '12', 'cus_ada', $ts], ['managehost_meeting_minutes', '120', 'cus_ada', $ts]], $events);
    assert_same(3, count(array_unique(array_column($fake->meterEvents, 'identifier'))), 'each its own identifier');
    assert_same('not billed: no subscription', $db->scalar("SELECT report_note FROM voice_usage WHERE account_id = 'acct_bea'"));

    // GhostParse's later figures change days not yet sent, never ones that were.
    $usage[1]['phone_minutes'] = 50;
    $usage[2]['phone_minutes'] = 8;
    (new \ManageHost\Billing\CallsUsage($db, fake_gp_usage($asked, $usage)))->import($now);
    assert_same([12, 8], array_map(fn ($r) => (int) $r['phone_minutes'], $db->all("SELECT phone_minutes FROM voice_usage WHERE account_id = 'acct_desk_acme' ORDER BY day")));
    assert_same(['sent' => 0, 'skipped' => 0, 'failed' => 0], $calls->report($billing, $now), 'sent once; the 9th isn\'t two days old');
    assert_same(['sent' => 1, 'skipped' => 0, 'failed' => 0], $calls->report($billing, $now + 86400));

    // The Billing page: this month, by where it came from, and what it costs so far.
    $m = \ManageHost\Billing\CallsUsage::month($db, 7, $now);
    assert_same([30 + 12 + 8, 120 + 10], [$m['phone_minutes'], $m['meeting_minutes']]);
    assert_same(50.0, $m['calls_cost']);
    assert_same(26.0, round($m['meetings_cost'], 2), '130 person-minutes at 12p an hour');
    assert_same(['Desk: acme', 'Email'], array_keys($m['by_source']));
});

test('calls and meetings: on the subscriptions of customers with email or Desk, metered, and never taken off', function () {
    $db = desk_db();
    foreach (['mh_plan_essential' => 'price_plan', 'mh_burst_essential' => 'price_burst', 'mh_calls' => 'price_calls', 'mh_meetings' => 'price_meet'] as $k => $id) {
        $db->insert('billing_catalogue', ['name' => $k, 'stripe_id' => $id]);
    }
    $billing = new Billing($db, (new FakeStripe())->client());
    $user = $db->first('SELECT * FROM users WHERE id = 7');
    assert_same(['mh_burst_essential'], $billing->meteredKeys($user), 'hosting only');
    $db->update('users', ['ghostparse_account_id' => 'acct_ada'], 'id = 7', []);
    $user = $db->first('SELECT * FROM users WHERE id = 7');
    $metered = $billing->meteredKeys($user);
    assert_same(['mh_burst_essential', 'mh_calls', 'mh_meetings'], $metered);
    $sub = ['items' => ['data' => [['id' => 'si_plan', 'price' => ['id' => 'price_plan', 'lookup_key' => 'mh_plan_essential'], 'quantity' => 1],
        ['id' => 'si_burst', 'price' => ['id' => 'price_burst', 'lookup_key' => 'mh_burst_essential']]]]];
    assert_same([['price' => 'price_calls'], ['price' => 'price_meet']], $billing->itemChanges($sub, ['mh_plan_essential' => 1], 'essential', $metered), 'added without a quantity');
    $sub['items']['data'][] = ['id' => 'si_calls', 'price' => ['id' => 'price_calls', 'lookup_key' => 'mh_calls']];
    $sub['items']['data'][] = ['id' => 'si_meet', 'price' => ['id' => 'price_meet', 'lookup_key' => 'mh_meetings']];
    assert_same([], $billing->itemChanges($sub, ['mh_plan_essential' => 1], 'essential', ['mh_burst_essential']), 'kept even without email now: usage may be waiting');
    $db->query("DELETE FROM billing_catalogue WHERE name = 'mh_calls'");
    assert_same(['mh_burst_essential'], $billing->meteredKeys($user), 'not until the catalogue has them');
    assert_same('1', Catalogue::callsPencePerMinute());
    assert_same(12.0, Catalogue::meetingsCost(60));
});

test('calls and meetings: Desk organisations keep their GhostParse account from desk-cloud', function () {
    with_desk(function () {
        $db = desk_db();
        $fake = new FakeDeskCloud();
        $desk = new HostedDesk($db, $fake->client());
        $user = $db->first('SELECT * FROM users WHERE id = 7');
        $desk->create($user, ['slug' => 'acme', 'name' => 'Acme', 'owner_email' => 'ada@acme.test', 'plan' => 'business', 'seats' => 3], 1);
        assert_same('acct_desk_acme', $db->scalar("SELECT ghostparse_account_id FROM desk_orgs WHERE slug = 'acme'"));
        $fake->stopAtGhostParse = true;
        $desk->create($user, ['slug' => 'later', 'name' => 'Later', 'owner_email' => 'ada@acme.test', 'plan' => 'business', 'seats' => 3], 1);
        assert_same(null, $db->scalar("SELECT ghostparse_account_id FROM desk_orgs WHERE slug = 'later'"));
        $fake->stopAtGhostParse = false;
        $desk->retry($desk->find('later'));
        assert_same('acct_desk_later', $db->scalar("SELECT ghostparse_account_id FROM desk_orgs WHERE slug = 'later'"));
    });
});
