<?php
// Runs ManageHost's WordPress must-use plugin against stand-ins for the WordPress functions it uses, then
// prints what it registered and what it would send to GhostParse, as JSON. Usage: php mail-harness.php <case.json>
declare(strict_types=1);
define('ABSPATH', __DIR__ . '/');
$GLOBALS['filters'] = [];
$GLOBALS['actions'] = [];
$GLOBALS['posts'] = [];
$GLOBALS['response'] = ['response' => ['code' => 202], 'body' => '{"id":"msg_1"}'];
final class WP_Error { public function __construct(public string $code = '', public string $message = '', public mixed $data = null) {} public function get_error_message(): string { return $this->message; } }
function add_filter(string $hook, $cb, int $p = 10, int $n = 1): void { $GLOBALS['filters'][$hook][] = $cb; }
function add_action(string $hook, $cb, int $p = 10, int $n = 1): void { $GLOBALS['filters'][$hook][] = $cb; }
function remove_action(string $hook, $cb): void {}
function apply_filters(string $hook, $value, ...$args) { foreach ($GLOBALS['filters'][$hook] ?? [] as $cb) { $value = $cb($value, ...$args); } return $value; }
function do_action(string $hook, ...$args): void { $GLOBALS['actions'][] = [$hook, $args[0] instanceof WP_Error ? $args[0]->message : null]; }
function is_email(string $e) { return filter_var($e, FILTER_VALIDATE_EMAIL) !== false ? $e : false; }
function wp_parse_url(string $u, int $c = -1) { return parse_url($u, $c); }
function network_home_url(): string { return 'https://www.shop.example/'; }
function get_bloginfo(string $k): string { return 'Kirkby &amp; District Shop'; }
function wp_specialchars_decode(string $s, int $q = ENT_NOQUOTES): string { return htmlspecialchars_decode($s, ENT_QUOTES); }
function wp_strip_all_tags(string $s): string { return trim(strip_tags($s)); }
function wp_check_filetype(string $name): array { return ['type' => str_ends_with($name, '.pdf') ? 'application/pdf' : false]; }
function wp_json_encode($v, int $f = 0) { return json_encode($v, $f); }
function wp_remote_post(string $url, array $args) { $GLOBALS['posts'][] = ['url' => $url, 'headers' => $args['headers'], 'body' => json_decode($args['body'], true)]; return $GLOBALS['response']; }
function is_wp_error($v): bool { return $v instanceof WP_Error; }
function wp_remote_retrieve_response_code($r) { return $r['response']['code']; }
function wp_remote_retrieve_body($r) { return $r['body']; }
function is_user_logged_in(): bool { return $GLOBALS['logged_in'] ?? false; }
function current_user_can(string $c): bool { return true; }
function esc_url(string $u): string { return $u; }

$case = json_decode((string) file_get_contents($argv[1]), true);
foreach ($case['env'] ?? [] as $k => $v) {
    $_ENV[$k] = $v;
}
if (isset($case['status'])) {
    $GLOBALS['response'] = ['response' => ['code' => $case['status']], 'body' => '{"error":"domain_not_verified","message":"The sending domain is not verified"}'];
}
require $case['plugin'];
$result = ManageHost_WordPress::preWpMail(null, $case['mail'] ?? []);
$routes = ManageHost_WordPress::restEndpoints(['/wp/v2/users' => 1, '/wp/v2/users/(?P<id>[\d]+)' => 1, '/wp/v2/users/me' => 1, '/wp/v2/posts' => 1]);
echo json_encode([
    'result' => $result,
    'posts' => $GLOBALS['posts'],
    'actions' => $GLOBALS['actions'],
    'hooks' => array_keys($GLOBALS['filters']),
    'routes_anonymous' => array_keys($routes),
    'login_error' => ManageHost_WordPress::loginErrors('<strong>Error:</strong> The password you entered for the username <strong>derek</strong> is incorrect.'),
], JSON_UNESCAPED_SLASHES);
