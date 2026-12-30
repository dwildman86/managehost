<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/**
 * Mail from sites, on the servers that run them.
 *
 * - PHP's mail() (and anything built on it: PHPMailer's default, Drupal, plain scripts) runs
 *   /usr/sbin/sendmail. On ManageHost servers that is our relay (bin/mh-sendmail), run as the
 *   site's own user: it reads the message, and sends it through the GhostParse API with the
 *   site's own key (GHOSTPARSE_API_KEY and GHOSTPARSE_FROM in its .env), so mail is signed for
 *   the site's own domain, counted against its own GhostParse account, and logged in the site's
 *   logs/mail.log. A site sends at most hosting.mail_per_hour messages an hour this way.
 * - Sites can't deliver mail themselves: their users' outbound connections to port 25 are
 *   refused, so a compromised site can't send spam from the server's address and get it, and
 *   every site on it, blocklisted. Mail providers' submission ports (587, 465) stay open for
 *   apps that sign in to their own provider.
 *
 * Where the server already has a mail server of its own (a real /usr/sbin/sendmail), it's left alone.
 */
final class SiteMail
{
    public const MARKER = '# ManageHost site mail relay';
    public const TABLE = 'managehost_smtp';

    public static function sendmailPath(): string
    {
        return (string) Config::get('paths.sendmail', '/usr/sbin/sendmail');
    }

    /** The wrapper at /usr/sbin/sendmail, which runs the relay with this server's settings. */
    public static function wrapper(string $installDir): string
    {
        $root = escapeshellarg(Paths::sitesRoot());
        $perHour = (int) Config::get('hosting.mail_per_hour', 200);
        $relay = escapeshellarg(rtrim($installDir, '/') . '/bin/mh-sendmail');
        return "#!/bin/sh\n" . self::MARKER . " (sends through GhostParse as the site; see docs/EMAIL.md).\n"
            . "exec /usr/bin/php -d memory_limit=64M {$relay} --sites-root={$root} --per-hour={$perHour} \"\$@\"\n";
    }

    /** Install (or refresh) the wrapper, unless a real mail server owns sendmail. @return bool whether ours is in place */
    public static function ensureWrapper(System $system, string $installDir): bool
    {
        $path = self::sendmailPath();
        $want = self::wrapper($installDir);
        if (is_file($path) || is_link($path)) {
            $current = is_link($path) ? '' : (string) @file_get_contents($path, false, null, 0, 4096);
            if (!str_contains($current, self::MARKER)) {
                return false; // Postfix, Exim or another MTA: theirs.
            }
            if ($current === $want) {
                return true;
            }
        }
        $system->writeFile($path, $want, 0755, 'root', 'root');
        return true;
    }

    /** nftables: site users' (uid 100000 and up, NodeProvisioner::siteUid) new connections to port 25 are refused. */
    public static function smtpRules(): string
    {
        $t = 'inet ' . self::TABLE;
        return "table {$t}\ndelete table {$t}\ntable {$t} {\n"
            . "  chain output {\n    type filter hook output priority 0; policy accept;\n"
            . "    meta skuid >= 100000 tcp dport 25 ct state new counter reject with tcp reset comment \"sites send mail through GhostParse\"\n"
            . "  }\n}\n";
    }

    public static function applySmtpBlock(System $system): bool
    {
        if (!Config::get('hosting.block_smtp', true) || !is_executable('/usr/sbin/nft')) {
            return false;
        }
        $path = (string) Config::get('paths.smtp_rules', '/etc/managehost/smtp-block.nft');
        $rules = self::smtpRules();
        if ((string) @file_get_contents($path) !== $rules) {
            $system->writeFile($path, $rules, 0600, 'root', 'root');
        }
        [$code] = $system->run(['/usr/sbin/nft', 'list', 'table', 'inet', self::TABLE], false);
        if ($code !== 0) {
            $system->run(['/usr/sbin/nft', '-f', $path]);
        }
        return true;
    }

    // ---------------------------------------------------------------- the relay (bin/mh-sendmail)

    /**
     * Read one message (RFC 5322) into GhostParse API requests.
     * @param list<string> $argRecipients recipients given on the command line
     * @return array{requests: list<array<string, mixed>>, to: list<string>, subject: string}
     */
    public static function toRequests(string $raw, array $argRecipients, string $siteFrom, string $fromName = ''): array
    {
        [$headers, $body] = self::split($raw);
        $get = static fn (string $name): string => $headers[strtolower($name)][0] ?? '';
        $to = self::addresses(implode(',', $headers['to'] ?? []));
        $cc = self::addresses(implode(',', $headers['cc'] ?? []));
        $bcc = self::addresses(implode(',', $headers['bcc'] ?? []));
        foreach ($argRecipients as $r) {
            foreach (self::addresses($r) as $a) {
                if (!in_array($a, [...$to, ...$cc, ...$bcc], true)) {
                    $bcc[] = $a;
                }
            }
        }
        if ($to === [] && $cc === [] && $bcc === []) {
            throw new \RuntimeException('No valid recipients');
        }
        $from = self::addresses($get('From'))[0] ?? '';
        $replyTo = self::addresses($get('Reply-To'));
        if ($siteFrom === '' || !filter_var($siteFrom, FILTER_VALIDATE_EMAIL)) {
            throw new \RuntimeException('Mail isn\'t set up for this site: add GHOSTPARSE_API_KEY and GHOSTPARSE_FROM (an address on a domain verified in GhostParse) on its Environment tab');
        }
        // Sent from the site's own address; a different From (a contact form's visitor) becomes the Reply-To.
        $domain = static fn (string $a): string => strtolower(substr(strrchr($a, '@') ?: '', 1));
        if ($from === '' || $domain($from) !== $domain($siteFrom)) {
            if ($from !== '' && $replyTo === []) {
                $replyTo = [$from];
            }
            $from = $siteFrom;
        }
        $parts = self::parts(implode(', ', $headers['content-type'] ?? ['text/plain']), $get('Content-Transfer-Encoding'), $body);
        $subject = mb_substr(self::decodeHeader($get('Subject')), 0, 998);
        $request = ['from' => $fromName !== '' ? ['address' => $from, 'name' => $fromName] : $from, 'subject' => $subject];
        if ($parts['html'] !== null) {
            $request['html'] = $parts['html'];
        }
        $request['text'] = $parts['text'] ?? trim(html_entity_decode(strip_tags((string) $parts['html']), ENT_QUOTES, 'UTF-8'));
        $extra = ['X-Mailer' => 'ManageHost-sendmail'];
        if ($replyTo !== []) {
            $extra['Reply-To'] = implode(', ', array_slice(array_unique($replyTo), 0, 10));
        }
        $request['headers'] = $extra;
        if ($parts['attachments'] !== []) {
            $request['attachments'] = $parts['attachments'];
        }
        $all = array_values(array_unique([...$to, ...$cc, ...$bcc]));
        if (count($all) <= 50) {
            $requests = [$request + array_filter(['to' => array_values(array_unique($to)), 'cc' => array_values(array_unique($cc)), 'bcc' => array_values(array_unique($bcc))])];
        } else {
            $requests = [];
            foreach (array_chunk($all, 50) as $chunk) {
                $requests[] = $request + ['to' => [$from], 'bcc' => $chunk];
            }
        }
        return ['requests' => $requests, 'to' => $all, 'subject' => $subject];
    }

    /** @return array{0: array<string, list<string>>, 1: string} headers by lower-case name, body */
    public static function split(string $raw): array
    {
        $raw = str_replace("\r\n", "\n", $raw);
        $pos = strpos($raw, "\n\n");
        $head = $pos === false ? $raw : substr($raw, 0, $pos);
        $body = $pos === false ? '' : substr($raw, $pos + 2);
        $head = preg_replace("/\n[ \t]+/", ' ', $head) ?? $head; // unfold
        $headers = [];
        foreach (explode("\n", $head) as $line) {
            if (preg_match('/^([!-9;-~]+):\s*(.*)$/', $line, $m)) {
                $headers[strtolower($m[1])][] = trim($m[2]);
            }
        }
        return [$headers, $body];
    }

    /** @return list<string> */
    public static function addresses(string $value): array
    {
        $out = [];
        foreach (preg_split('/,(?=(?:[^"]*"[^"]*")*[^"]*$)/', self::decodeHeader($value)) ?: [] as $part) {
            $part = trim($part);
            $addr = preg_match('/<([^>]+)>/', $part, $m) ? trim($m[1]) : $part;
            if ($addr !== '' && filter_var($addr, FILTER_VALIDATE_EMAIL)) {
                $out[] = $addr;
            }
        }
        return array_values(array_unique($out));
    }

    public static function decodeHeader(string $value): string
    {
        return function_exists('iconv_mime_decode') ? (string) @iconv_mime_decode($value, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8') : $value;
    }

    /**
     * The text, HTML and attachments of a MIME body.
     * @return array{text: ?string, html: ?string, attachments: list<array{filename: string, content_type: string, content: string}>}
     */
    public static function parts(string $contentType, string $encoding, string $body, int $depth = 0): array
    {
        $out = ['text' => null, 'html' => null, 'attachments' => []];
        $type = strtolower(trim(explode(';', $contentType)[0]));
        if (str_starts_with($type, 'multipart/') && $depth < 5 && preg_match('/boundary="?([^";]+)"?/i', $contentType, $m)) {
            $chunks = explode('--' . $m[1], $body);
            array_shift($chunks); // the preamble
            foreach ($chunks as $chunk) {
                if (str_starts_with($chunk, '--')) {
                    break; // the closing boundary
                }
                [$h, $b] = self::split(ltrim($chunk, "\n"));
                $sub = self::parts(implode(', ', $h['content-type'] ?? ['text/plain']), $h['content-transfer-encoding'][0] ?? '', rtrim($b, "\n"), $depth + 1);
                $disposition = $h['content-disposition'][0] ?? '';
                $name = preg_match('/filename\*?="?([^";]+)"?/i', $disposition . ';' . implode(';', $h['content-type'] ?? []), $n) ? basename(self::decodeHeader($n[1])) : '';
                if ($name !== '' || str_starts_with(strtolower($disposition), 'attachment')) {
                    $ct = strtolower(trim(explode(';', $h['content-type'][0] ?? 'application/octet-stream')[0]));
                    $out['attachments'][] = ['filename' => $name !== '' ? $name : 'attachment', 'content_type' => $ct, 'content' => base64_encode(self::decode($b, $h['content-transfer-encoding'][0] ?? ''))];
                    continue;
                }
                $out['text'] ??= $sub['text'];
                $out['html'] ??= $sub['html'];
                array_push($out['attachments'], ...$sub['attachments']);
            }
            return $out;
        }
        $content = self::decode($body, $encoding);
        if (preg_match('/charset="?([^";]+)"?/i', $contentType, $c) && strtolower($c[1]) !== 'utf-8' && function_exists('mb_convert_encoding')) {
            $content = (string) @mb_convert_encoding($content, 'UTF-8', $c[1]);
        }
        if ($type === 'text/html') {
            $out['html'] = $content;
        } else {
            $out['text'] = $content;
        }
        return $out;
    }

    private static function decode(string $body, string $encoding): string
    {
        return match (strtolower(trim($encoding))) {
            'base64' => (string) base64_decode(preg_replace('/\s+/', '', $body) ?? '', false),
            'quoted-printable' => quoted_printable_decode($body),
            default => $body,
        };
    }

    /** Read KEY=value lines from a .env file (quotes removed). @return array<string, string> */
    public static function env(string $file): array
    {
        $out = [];
        foreach (@file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            if (preg_match('/^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$/', $line, $m)) {
                $v = trim($m[2]);
                if (strlen($v) >= 2 && ($v[0] === '"' || $v[0] === "'") && $v[-1] === $v[0]) {
                    $v = substr($v, 1, -1);
                }
                $out[$m[1]] = $v;
            }
        }
        return $out;
    }

    /** The hourly count: true when one more may be sent (and counts it). */
    public static function underLimit(string $stateFile, int $perHour, ?int $now = null): bool
    {
        if ($perHour <= 0) {
            return true;
        }
        $now ??= time();
        $hour = gmdate('YmdH', $now);
        $state = json_decode((string) @file_get_contents($stateFile), true);
        $count = is_array($state) && ($state['hour'] ?? '') === $hour ? (int) $state['count'] : 0;
        if ($count >= $perHour) {
            return false;
        }
        @file_put_contents($stateFile, json_encode(['hour' => $hour, 'count' => $count + 1]), LOCK_EX);
        return true;
    }
}
