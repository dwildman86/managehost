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

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    header('Location: contact.html', true, 303);
    exit;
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
$dir = sys_get_temp_dir() . '/wildye-contact';
@mkdir($dir, 0700, true);
$ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
$bucket = $dir . '/' . hash('sha256', $ip . gmdate('YmdH'));
$count = (int) @file_get_contents($bucket);
if ($count >= (int) $config['per_hour']) {
    back('busy');
}
file_put_contents($bucket, (string) ($count + 1), LOCK_EX);
foreach (glob($dir . '/*') ?: [] as $old) {
    if (filemtime($old) < time() - 7200) {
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
