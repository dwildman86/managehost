<?php
declare(strict_types=1);

use ManageHost\Provisioning\SiteMail;

test('site mail: a plain mail() message is sent from the site\'s address, with a different From as Reply-To', function () {
    $raw = "To: Ann <ann@example.org>, bob@example.org\r\nSubject: =?UTF-8?B?SGVsbG8g4pyT?=\r\nFrom: visitor@gmail.com\r\nCc: carol@example.org\r\n\r\nHi there\r\n";
    $mail = SiteMail::toRequests($raw, [], 'hello@shop.example', 'Shop');
    $r = $mail['requests'][0];
    assert_same(['address' => 'hello@shop.example', 'name' => 'Shop'], $r['from']);
    assert_same('Hello ✓', $r['subject']);
    assert_same(['ann@example.org', 'bob@example.org'], $r['to']);
    assert_same(['carol@example.org'], $r['cc']);
    assert_same('visitor@gmail.com', $r['headers']['Reply-To']);
    assert_same("Hi there\n", $r['text']);
    // From on the site's own domain is kept.
    assert_same('orders@shop.example', SiteMail::toRequests("To: a@example.org\nFrom: orders@shop.example\n\nx", [], 'hello@shop.example')['requests'][0]['from']);
});

test('site mail: multipart HTML with an attachment, recipients on the command line, and large lists in batches of 50', function () {
    $raw = "To: a@example.org\nSubject: Invoice\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"B1\"\n\n--B1\n"
        . "Content-Type: multipart/alternative; boundary=\"B2\"\n\n--B2\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\nTotal =C2=A35\n--B2\n"
        . "Content-Type: text/html; charset=utf-8\n\n<p>Total &pound;5</p>\n--B2--\n--B1\nContent-Type: application/pdf; name=\"inv.pdf\"\nContent-Disposition: attachment; filename=\"inv.pdf\"\nContent-Transfer-Encoding: base64\n\n"
        . base64_encode('%PDF-1.4') . "\n--B1--\n";
    $r = SiteMail::toRequests($raw, ['extra@example.org'], 'hello@shop.example')['requests'][0];
    assert_same('Total £5', $r['text']);
    assert_same('<p>Total &pound;5</p>', $r['html']);
    assert_same([['filename' => 'inv.pdf', 'content_type' => 'application/pdf', 'content' => base64_encode('%PDF-1.4')]], $r['attachments']);
    assert_same(['extra@example.org'], $r['bcc'], 'command-line recipients not in the headers');

    $many = implode(', ', array_map(fn ($i) => "u{$i}@example.org", range(1, 120)));
    $batches = SiteMail::toRequests("To: {$many}\n\nx", [], 'hello@shop.example')['requests'];
    assert_same([50, 50, 20], array_map(fn ($b) => count($b['bcc']), $batches));
    assert_same(['hello@shop.example'], $batches[0]['to']);
});

test('site mail: refused without the site\'s sending address or recipients', function () {
    assert_true(str_contains(assert_throws(RuntimeException::class, fn () => SiteMail::toRequests("To: a@example.org\n\nx", [], ''))->getMessage(), 'GHOSTPARSE_FROM'));
    assert_same('No valid recipients', assert_throws(RuntimeException::class, fn () => SiteMail::toRequests("Subject: x\n\nx", [], 'hello@shop.example'))->getMessage());
});

test('site mail: each site sends at most so many an hour', function () {
    $f = tempnam(sys_get_temp_dir(), 'mc');
    unlink($f);
    $t = 1767225600;
    assert_true(SiteMail::underLimit($f, 2, $t) && SiteMail::underLimit($f, 2, $t + 10));
    assert_true(!SiteMail::underLimit($f, 2, $t + 20), 'the third in the hour waits');
    assert_true(SiteMail::underLimit($f, 2, $t + 3600), 'a new hour');
    @unlink($f);
});

test('site mail: sites can\'t reach port 25; the wrapper replaces sendmail only where no mail server owns it', function () {
    $rules = SiteMail::smtpRules();
    assert_true(str_contains($rules, 'meta skuid >= 100000 tcp dport 25 ct state new counter reject'), $rules);
    assert_true(!str_contains($rules, 'dport 587') && !str_contains($rules, 'dport 465'), 'submission ports stay open');
    $wrapper = SiteMail::wrapper('/opt/managehost');
    assert_true(str_contains($wrapper, SiteMail::MARKER) && str_contains($wrapper, "'/opt/managehost/bin/mh-sendmail'"), $wrapper);

    $saved = \ManageHost\Core\Config::all();
    $dir = sys_get_temp_dir() . '/mh-sendmail-' . bin2hex(random_bytes(3));
    mkdir($dir);
    try {
        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['paths' => ['sendmail' => "{$dir}/sendmail"]]));
        $system = new \ManageHost\Provisioning\System();
        file_put_contents("{$dir}/sendmail", "\x7fELF postfix");
        assert_same(false, SiteMail::ensureWrapper($system, '/opt/managehost'));
        assert_same("\x7fELF postfix", file_get_contents("{$dir}/sendmail"));
        unlink("{$dir}/sendmail");
        assert_same(true, SiteMail::ensureWrapper($system, '/opt/managehost'));
        assert_same($wrapper, file_get_contents("{$dir}/sendmail"));
    } finally {
        \ManageHost\Core\Config::set($saved);
        array_map('unlink', glob("{$dir}/*") ?: []);
        rmdir($dir);
    }
});
