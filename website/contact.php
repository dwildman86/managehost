<?php
declare(strict_types=1);

/**
 * WILDYE contact form handler. Validates the enquiry, filters obvious spam
 * (honeypot field, submissions faster than a person could type, a per-IP
 * hourly limit) and emails it. Redirects back to contact.html with a status.
 */

/**
 * Settings, later ones winning: the defaults; contact-config.php beside this
 * file; then the site's environment (.env one folder up when the site is
 * deployed from git, which is where the panel's Environment tab writes it):
 *   CONTACT_TO, CONTACT_FROM, CONTACT_PER_HOUR, GHOSTPARSE_API_KEY
 */
function env_file(string $path): array
{
    $vars = [];
    foreach (is_readable($path) ? (file($path, FILE_IGNORE_NEW_LINES) ?: []) : [] as $line) {
        if (preg_match('/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)$/', $line, $m)) {
            $v = trim($m[2]);
            if (preg_match('/^"((?:[^"\\\\]|\\\\.)*)"/', $v, $q)) {
                $v = strtr($q[1], ['\\\\' => '\\', '\\"' => '"', '\\$' => '$', '\\n' => "\n"]);
            } elseif (preg_match("/^'([^']*)'/", $v, $q)) {
                $v = $q[1];
            } else {
                $v = trim(preg_replace('/\s+#.*$/', '', $v) ?? '');
            }
            $vars[$m[1]] = $v;
        }
    }
    return $vars;
}

$env = env_file(dirname(__DIR__) . '/.env');
$config = array_replace(
    ['to' => 'hello@wildye.co.uk', 'from' => 'website@wildye.co.uk', 'per_hour' => 5, 'ghostparse_api_key' => '', 'ghostparse_url' => 'https://ghostparse.com'],
    is_file(__DIR__ . '/contact-config.php') ? (array) require __DIR__ . '/contact-config.php' : [],
    array_filter([
        'to' => $env['CONTACT_TO'] ?? '',
        'from' => $env['CONTACT_FROM'] ?? '',
        'per_hour' => $env['CONTACT_PER_HOUR'] ?? '',
        'ghostparse_api_key' => $env['GHOSTPARSE_API_KEY'] ?? '',
    ], static fn ($v) => $v !== ''),
);

function back(string $status): never
{
    header('Location: contact.html?' . ($status === 'sent' ? 'sent=1' : 'error=' . $status) . '#form', true, 303);
    exit;
}

function field(string $name, int $max): string
{
    $value = $_POST[$name] ?? '';
    $value = is_string($value) ? trim($value) : '';
    // Strip control characters (keeps newlines in the message body only).
    $value = preg_replace('/[^\P{C}\n]/u', '', $value) ?? '';
    return mb_substr($value, 0, $max);
}

/*
 * The browser check (our own, no third party; the same as the panel's sign-in). GET
 * contact.php?check=1 hands out a puzzle: find a number that, after the salt, gives a SHA-256
 * hash starting with `bits` zero bits. The page's script solves it in the background
 * (assets/human-check-worker.js) and only then turns the Send button on. The puzzle is signed
 * with a key kept beside the rate limits, lasts 30 minutes and is accepted once.
 */
const CHECK_BITS = 18;
const CHECK_TTL = 1800;

function check_dir(): string
{
    $dir = sys_get_temp_dir() . '/wildye-contact';
    @mkdir($dir, 0700, true);
    return $dir;
}

function check_key(): string
{
    $file = check_dir() . '/check.key';
    $key = is_readable($file) ? (string) file_get_contents($file) : '';
    if (strlen($key) !== 64) {
        $key = bin2hex(random_bytes(32));
        file_put_contents($file, $key, LOCK_EX);
        @chmod($file, 0600);
    }
    return $key;
}

function check_sign(string $salt, int $exp, int $bits): string
{
    return hash_hmac('sha256', "{$salt}.{$exp}.{$bits}", check_key());
}

function check_zero_bits(string $raw): int
{
    $n = 0;
    foreach (str_split($raw) as $c) {
        $b = ord($c);
        if ($b === 0) {
            $n += 8;
            continue;
        }
        for ($m = 0x80; ($b & $m) === 0; $m >>= 1) {
            $n++;
        }
        break;
    }
    return $n;
}

function check_passes(string $token, string $nonce): bool
{
    if (!preg_match('/^([0-9a-f]{32})\.([0-9]{10})\.([0-9]{1,2})\.([0-9a-f]{64})$/', $token, $m) || !preg_match('/^[0-9]{1,12}$/', $nonce)) {
        return false;
    }
    [, $salt, $exp, $bits, $sig] = $m;
    if (!hash_equals(check_sign($salt, (int) $exp, (int) $bits), $sig) || (int) $exp < time() || (int) $bits < CHECK_BITS) {
        return false;
    }
    if (check_zero_bits(hash('sha256', $salt . ':' . $nonce, true)) < (int) $bits) {
        return false;
    }
    // Once only: the used salt is remembered until well after it expires (cleared after 2 hours below).
    $used = check_dir() . '/used-' . $salt;
    $h = @fopen($used, 'x');
    if ($h === false) {
        return false;
    }
    fclose($h);
    return true;
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' && isset($_GET['check'])) {
    $salt = bin2hex(random_bytes(16));
    $exp = time() + CHECK_TTL;
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode(['salt' => $salt, 'bits' => CHECK_BITS, 'token' => $salt . '.' . $exp . '.' . CHECK_BITS . '.' . check_sign($salt, $exp, CHECK_BITS)]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    header('Location: contact.html', true, 303);
    exit;
}

if (!check_passes(is_string($_POST['hc_token'] ?? null) ? $_POST['hc_token'] : '', is_string($_POST['hc_nonce'] ?? null) ? $_POST['hc_nonce'] : '')) {
    back('check');
}

// Spam traps: a hidden field people never see, and a form filled in under three seconds.
$started = (int) ($_POST['started'] ?? 0);
if (field('fax', 100) !== '' || ($started > 0 && time() - $started < 3)) {
    back('sent'); // pretend it worked; bots learn nothing
}

$name = str_replace(["\r", "\n"], ' ', field('name', 120));
$email = filter_var(field('email', 190), FILTER_VALIDATE_EMAIL) ?: '';
$company = str_replace(["\r", "\n"], ' ', field('company', 190));
$website = filter_var(field('website', 250), FILTER_VALIDATE_URL) ?: '';
$type = in_array($_POST['type'] ?? '', ['product', 'api', 'wordpress', 'agency', 'email', 'firewall', 'other'], true) ? $_POST['type'] : 'not given';
$mailChoices = ['keep' => 'Keep current provider', 'desk' => 'Set up Desk and move email', 'info' => 'Wants to know more about Desk'];
$mail = $mailChoices[$_POST['mail'] ?? ''] ?? 'Not sure yet';
$tiers = ['app' => 'PHP App', 'essential' => 'Production', 'production' => 'Scale', 'critical' => 'Critical', 'wpsite' => 'WordPress Site', 'wpshop' => 'WordPress Shop', 'wpagency' => 'WordPress for agencies'];
$tier = $tiers[$_POST['tier'] ?? ''] ?? 'Not sure yet';
$message = field('message', 5000);

if ($name === '' || $email === '' || mb_strlen($message) < 5) {
    back('invalid');
}

// Hourly limit per visitor (IP stored only as a hash, in the system temp directory).
$dir = check_dir();
$ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
$bucket = $dir . '/' . hash('sha256', $ip . gmdate('YmdH'));
$count = (int) @file_get_contents($bucket);
if ($count >= (int) $config['per_hour']) {
    back('busy');
}
file_put_contents($bucket, (string) ($count + 1), LOCK_EX);
foreach (glob($dir . '/*') ?: [] as $old) {
    if (basename($old) !== 'check.key' && filemtime($old) < time() - 7200) {
        @unlink($old);
    }
}

$labels = ['product' => 'Product or SaaS', 'api' => 'API or app backend', 'wordpress' => 'WordPress or WooCommerce', 'agency' => 'Client builds (agency)', 'email' => 'Business email (Desk)', 'firewall' => 'WILDYE Firewall (coming soon)', 'other' => 'Something else', 'not given' => 'Not given'];
$body = "New enquiry from wildye website\n\n"
    . "Name:     {$name}\n"
    . "From:     {$email}\n"
    . 'Company:  ' . ($company ?: '-') . "\n"
    . 'Website:  ' . ($website ?: '-') . "\n"
    . "Running:  {$labels[$type]}\n"
    . "Service:  {$tier}\n"
    . "Email:    {$mail}\n\n"
    . "{$message}\n";

$subjectText = 'Website enquiry: ' . ($company ?: $name);

if ((string) $config['ghostparse_api_key'] !== '' && function_exists('curl_init')) {
    // Through GhostParse: the From address must be one GhostParse is allowed to send from on a verified domain.
    $ch = curl_init(rtrim((string) $config['ghostparse_url'], '/') . '/v1/emails');
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 20,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_HTTPHEADER => [
            'Authorization: Bearer ' . $config['ghostparse_api_key'],
            'Content-Type: application/json',
            'Accept: application/json',
            'User-Agent: wildye-contact',
        ],
        CURLOPT_POSTFIELDS => json_encode([
            'from' => ['address' => (string) $config['from'], 'name' => 'WILDYE website'],
            'to' => [(string) $config['to']],
            'subject' => $subjectText,
            'text' => $body,
            'headers' => ['Reply-To' => $email],
        ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
    ]);
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    if ($raw === false || $status < 200 || $status >= 300) {
        error_log('contact form: GhostParse send failed (HTTP ' . $status . '): ' . substr((string) $raw, 0, 300));
        back('failed');
    }
    back('sent');
}

$headers = [
    'From' => 'WILDYE website <' . $config['from'] . '>',
    'Reply-To' => $email,
    'Content-Type' => 'text/plain; charset=UTF-8',
    'X-Mailer' => 'wildye-contact',
];
$subject = '=?UTF-8?B?' . base64_encode($subjectText) . '?=';

$ok = @mail((string) $config['to'], $subject, $body, $headers);
back($ok ? 'sent' : 'failed');
