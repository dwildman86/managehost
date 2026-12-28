<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\View;
use ManageHost\Security\HumanCheck;

test('human check: a solved puzzle passes once; wrong, reused, expired or other-form answers fail', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $saved = Config::all();
    try {
        Config::set(array_replace_recursive(Config::all(), ['human_check' => ['enabled' => true, 'bits' => 12]]));
        $p = HumanCheck::issue($db, 'login', '198.51.100.7');
        assert_same(12, $p['bits']);
        $answer = HumanCheck::solve($p['salt'], 12);
        assert_true(HumanCheck::leadingZeroBits(hash('sha256', $p['salt'] . ':' . $answer, true)) >= 12);
        assert_true(!HumanCheck::verify($db, 'signup', $p['salt'], $answer), 'a puzzle for another form');
        assert_true(!HumanCheck::verify($db, 'login', $p['salt'], $answer), 'used up by the first try, right or wrong');

        $p = HumanCheck::issue($db, 'login', '198.51.100.7');
        $wrong = '0';
        while (HumanCheck::leadingZeroBits(hash('sha256', $p['salt'] . ':' . $wrong, true)) >= 12) {
            $wrong = (string) ((int) $wrong + 1);
        }
        assert_true(!HumanCheck::verify($db, 'login', $p['salt'], $wrong), 'a wrong answer');

        $p = HumanCheck::issue($db, 'login', '198.51.100.7');
        $answer = HumanCheck::solve($p['salt'], 12);
        assert_true(HumanCheck::verify($db, 'login', $p['salt'], $answer));
        assert_true(!HumanCheck::verify($db, 'login', $p['salt'], $answer), 'not twice');

        assert_true(!HumanCheck::verify($db, 'login', str_repeat('a', 32), '1'), 'a puzzle never handed out');
        assert_true(!HumanCheck::verify($db, 'login', '', ''), 'no answer at all');
        assert_true(!HumanCheck::verify($db, 'login', "x' OR 1=1 --", '1'));

        $p = HumanCheck::issue($db, 'login', '198.51.100.7');
        $answer = HumanCheck::solve($p['salt'], 12);
        HumanCheck::$now = time() + HumanCheck::TTL + 5;
        assert_true(!HumanCheck::verify($db, 'login', $p['salt'], $answer), 'expired');
        HumanCheck::$now = null;

        // Recent failed sign-ins from an address make its puzzles harder.
        $at = gmdate('Y-m-d H:i:s');
        for ($i = 0; $i < 3; $i++) {
            $db->insert('login_attempts', ['email' => 'x@example.com', 'ip' => '203.0.113.9', 'attempted_at' => $at]);
        }
        assert_same(14, HumanCheck::bits($db, '203.0.113.9'));
        for ($i = 0; $i < 7; $i++) {
            $db->insert('login_attempts', ['email' => 'x@example.com', 'ip' => '203.0.113.9', 'attempted_at' => $at]);
        }
        assert_same(16, HumanCheck::bits($db, '203.0.113.9'));
        assert_same(12, HumanCheck::bits($db, '198.51.100.7'));

        // One address can't pile up puzzles: the oldest go first.
        for ($i = 0; $i < HumanCheck::PER_IP + 5; $i++) {
            $last = HumanCheck::issue($db, 'login', '192.0.2.77');
        }
        assert_same(HumanCheck::PER_IP, (int) $db->scalar('SELECT COUNT(*) FROM human_checks WHERE ip = ?', ['192.0.2.77']));
        assert_true(HumanCheck::verify($db, 'login', $last['salt'], HumanCheck::solve($last['salt'], 12)), 'the newest still works');

        Config::set(array_replace_recursive(Config::all(), ['human_check' => ['enabled' => false]]));
        assert_same(null, HumanCheck::issue($db, 'login', '198.51.100.7'));
        assert_true(HumanCheck::verify($db, 'login', '', ''), 'off: nothing to check');
    } finally {
        HumanCheck::$now = null;
        Config::set($saved);
    }
});

test('human check: sign-in and sign-up forms start with their buttons off and carry the puzzle', function () {
    $check = ['salt' => str_repeat('ab', 16), 'bits' => 18];
    $html = View::capture('auth/login', ['errors' => [], 'old' => [], 'human' => $check]);
    assert_true(str_contains($html, 'data-human-check') && str_contains($html, 'data-salt="' . $check['salt'] . '"') && str_contains($html, 'name="hc_nonce"'));
    assert_true((bool) preg_match('/<button class="btn btn-primary btn-block" disabled>Sign in<\/button>/', $html), 'Sign in is off until the check finishes');
    $html = View::capture('auth/login', ['errors' => ['human' => 'The browser check didn\'t finish.'], 'old' => [], 'human' => $check]);
    assert_true(str_contains($html, 'The browser check didn'));
    $html = View::capture('auth/login', ['errors' => [], 'old' => [], 'human' => null]);
    assert_true(!str_contains($html, 'data-human-check') && !str_contains($html, ' disabled>Sign in'), 'check off: a plain form');
    $html = View::capture('auth/signup', ['errors' => [], 'old' => [], 'human' => $check, 'plans' => [], 'plan' => '', 'terms' => '']);
    assert_true(str_contains($html, 'data-human-check') && str_contains($html, ' disabled>Continue'));
    $layout = file_get_contents(dirname(__DIR__) . '/views/layouts/guest.php');
    assert_true(str_contains($layout, '/assets/human-check.js'));
});
