<?php
declare(strict_types=1);

/**
 * WILDYE contact form handler. Validates the enquiry, filters obvious spam
 * (honeypot field, submissions faster than a person could type, a per-IP
 * hourly limit) and emails it. Redirects back to contact.html with a status.
 */

$config = array_replace(
    ['to' => 'hello@wildye.co.uk', 'from' => 'website@wildye.co.uk', 'per_hour' => 5],
    is_file(__DIR__ . '/contact-config.php') ? (array) require __DIR__ . '/contact-config.php' : [],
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
$type = in_array($_POST['type'] ?? '', ['product', 'api', 'agency', 'email', 'other'], true) ? $_POST['type'] : 'not given';
$tier = in_array($_POST['tier'] ?? '', ['essential', 'production', 'critical'], true) ? ucfirst($_POST['tier']) : 'Not sure yet';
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

$labels = ['product' => 'Product or SaaS', 'api' => 'API or app backend', 'agency' => 'Client builds (agency)', 'email' => 'Business email (GhostParse Desk)', 'other' => 'Something else', 'not given' => 'Not given'];
$body = "New enquiry from wildye website\n\n"
    . "Name:     {$name}\n"
    . "Email:    {$email}\n"
    . 'Company:  ' . ($company ?: '-') . "\n"
    . 'Website:  ' . ($website ?: '-') . "\n"
    . "Running:  {$labels[$type]}\n"
    . "Service:  {$tier}\n\n"
    . "{$message}\n";

$headers = [
    'From' => 'WILDYE website <' . $config['from'] . '>',
    'Reply-To' => $email,
    'Content-Type' => 'text/plain; charset=UTF-8',
    'X-Mailer' => 'wildye-contact',
];
$subject = '=?UTF-8?B?' . base64_encode('Website enquiry: ' . ($company ?: $name)) . '?=';

$ok = @mail((string) $config['to'], $subject, $body, $headers);
back($ok ? 'sent' : 'failed');
