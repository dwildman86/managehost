<?php
/**
 * Plugin Name: ManageHost
 * Description: Sends this site's email through the GhostParse API (no SMTP) and applies ManageHost's WordPress hardening. Installed and kept up to date by ManageHost: changes here are overwritten.
 * Version: 1.0.0
 * Author: ManageHost
 *
 * Settings (the site's Environment tab in ManageHost):
 *   GHOSTPARSE_API_KEY    API key with the send permission
 *   GHOSTPARSE_FROM       verified sending address, e.g. hello@example.com
 *   GHOSTPARSE_FROM_NAME  optional sender name (the site's title otherwise)
 *   GHOSTPARSE_API_URL    optional, https://ghostparse.com by default
 *   MH_PANEL_URL          optional link shown where plugins and themes would normally be installed
 */

defined('ABSPATH') || exit;

final class ManageHost_WordPress
{
    public const VERSION = '1.0.0';
    /** GhostParse takes at most 50 recipients per email. */
    public const MAX_RECIPIENTS = 50;
    public const MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024;

    public static function boot(): void
    {
        add_filter('pre_wp_mail', [self::class, 'preWpMail'], 10, 2);

        // XML-RPC: the old remote API brute-force tools love (nginx refuses it too).
        add_filter('xmlrpc_enabled', '__return_false');
        add_filter('xmlrpc_methods', static fn (): array => []);
        add_filter('wp_headers', static function (array $headers): array {
            unset($headers['X-Pingback']);
            return $headers;
        });
        // Don't list users to visitors: REST user endpoints and the user sitemap are for signed-in users only.
        add_filter('rest_endpoints', [self::class, 'restEndpoints']);
        add_filter('wp_sitemaps_add_provider', static fn ($provider, string $name) => $name === 'users' ? false : $provider, 10, 2);
        // No version number in the page source or feeds.
        add_filter('the_generator', '__return_empty_string');
        remove_action('wp_head', 'wp_generator');
        // The same answer for a wrong username and a wrong password.
        add_filter('login_errors', [self::class, 'loginErrors']);

        add_action('admin_notices', [self::class, 'adminNotices']);
    }

    public static function env(string $name): string
    {
        $value = $_ENV[$name] ?? $_SERVER[$name] ?? getenv($name);
        return is_string($value) ? trim($value) : '';
    }

    public static function mailConfigured(): bool
    {
        return self::env('GHOSTPARSE_API_KEY') !== '';
    }

    /** @param array<string, mixed> $endpoints */
    public static function restEndpoints(array $endpoints): array
    {
        if (!is_user_logged_in()) {
            foreach (array_keys($endpoints) as $route) {
                if (preg_match('#^/wp/v2/users(?:/|$)#', (string) $route)) {
                    unset($endpoints[$route]);
                }
            }
        }
        return $endpoints;
    }

    /** @param string $error */
    public static function loginErrors($error): string
    {
        $error = (string) $error;
        if (preg_match('/invalid_username|incorrect_password|invalid_email|Unknown username|Unknown email|password you entered/i', $error)) {
            return '<strong>Error:</strong> The username, email address or password is incorrect.';
        }
        return $error;
    }

    public static function adminNotices(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        $id = $screen !== null ? (string) $screen->id : '';
        if (!self::mailConfigured() && in_array($id, ['dashboard', 'options-general', 'plugins'], true)) {
            echo '<div class="notice notice-warning"><p><strong>Email isn\'t set up.</strong> This site sends email through GhostParse: add GHOSTPARSE_API_KEY and GHOSTPARSE_FROM on the site\'s Environment tab in ManageHost.</p></div>';
        }
        if (in_array($id, ['plugins', 'themes', 'update-core', 'plugin-install', 'theme-install'], true)) {
            $panel = self::env('MH_PANEL_URL');
            $link = $panel !== '' && preg_match('#^https://#', $panel) ? ' <a href="' . esc_url($panel) . '">Open ManageHost</a>' : '';
            echo '<div class="notice notice-info"><p>Plugins, themes and WordPress itself are installed and updated from your ManageHost control panel, on the site\'s WordPress tab. Activating and settings work here as usual.' . $link . '</p></div>';
        }
    }

    /**
     * wp_mail(), through the GhostParse API. Returning a value short-circuits WordPress's own sending.
     * Without an API key it returns null and WordPress carries on as usual.
     *
     * @param null|bool $return
     * @param array{to?: string|string[], subject?: string, message?: string, headers?: string|string[], attachments?: string|string[]} $atts
     * @return null|bool
     */
    public static function preWpMail($return, $atts)
    {
        if ($return !== null || !self::mailConfigured()) {
            return $return;
        }
        $atts = is_array($atts) ? $atts : [];
        $mailData = [
            'to' => $atts['to'] ?? [],
            'subject' => (string) ($atts['subject'] ?? ''),
            'message' => (string) ($atts['message'] ?? ''),
            'headers' => $atts['headers'] ?? [],
            'attachments' => $atts['attachments'] ?? [],
        ];
        try {
            $requests = self::build($mailData);
            foreach ($requests as $body) {
                self::post($body);
            }
        } catch (\Throwable $e) {
            $mailData['phpmailer_exception_code'] = 0;
            error_log('ManageHost mail: ' . $e->getMessage());
            do_action('wp_mail_failed', new WP_Error('wp_mail_failed', $e->getMessage(), $mailData));
            return false;
        }
        do_action('wp_mail_succeeded', $mailData);
        return true;
    }

    /**
     * Turn wp_mail()'s arguments into GhostParse requests (one per 50 recipients).
     * @param array{to: mixed, subject: string, message: string, headers: mixed, attachments: mixed} $mail
     * @return list<array<string, mixed>>
     */
    public static function build(array $mail): array
    {
        $to = self::addresses($mail['to']);
        $cc = [];
        $bcc = [];
        $replyTo = [];
        $from = '';
        $fromName = '';
        $contentType = 'text/plain';
        $extra = [];

        $headers = $mail['headers'];
        if (!is_array($headers)) {
            $headers = explode("\n", str_replace("\r\n", "\n", (string) $headers));
        }
        foreach ($headers as $header) {
            if (!is_string($header) || !str_contains($header, ':')) {
                continue;
            }
            [$name, $value] = array_map('trim', explode(':', $header, 2));
            switch (strtolower($name)) {
                case 'from':
                    [$parsed] = self::addresses($value, true) ?: [['', '']];
                    [$from, $fromName] = $parsed;
                    break;
                case 'cc':
                    $cc = array_merge($cc, self::addresses($value));
                    break;
                case 'bcc':
                    $bcc = array_merge($bcc, self::addresses($value));
                    break;
                case 'reply-to':
                    $replyTo = array_merge($replyTo, self::addresses($value));
                    break;
                case 'content-type':
                    $contentType = strtolower(trim(explode(';', $value)[0]));
                    break;
                default:
                    if (preg_match('/^(?:X-[A-Za-z0-9-]{1,60}|List-Unsubscribe(?:-Post)?|In-Reply-To|References)$/i', $name) && strlen($value) <= 998) {
                        $extra[$name] = $value;
                    }
            }
        }

        // The sending address must be verified in GhostParse. A plugin that sends "from" a visitor's address
        // (contact forms) still sends from the site's address, with the visitor as Reply-To.
        $site = self::env('GHOSTPARSE_FROM');
        if ($from === '' && $site === '') {
            $host = strtolower((string) wp_parse_url(network_home_url(), PHP_URL_HOST));
            $from = 'wordpress@' . (str_starts_with($host, 'www.') ? substr($host, 4) : $host);
        }
        if ($site !== '' && ($from === '' || strtolower(substr(strrchr($from, '@') ?: '', 1)) !== strtolower(substr(strrchr($site, '@') ?: '', 1)))) {
            if ($from !== '' && $replyTo === []) {
                $replyTo = [$from];
            }
            $from = $site;
            $fromName = ''; // not the visitor's name on the site's address
        }
        $from = (string) apply_filters('wp_mail_from', $from);
        $fromName = (string) apply_filters('wp_mail_from_name', $fromName !== '' ? $fromName : (self::env('GHOSTPARSE_FROM_NAME') !== '' ? self::env('GHOSTPARSE_FROM_NAME') : wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES)));
        if (!is_email($from)) {
            throw new \RuntimeException("The sending address '{$from}' isn't valid: set GHOSTPARSE_FROM to an address verified in GhostParse");
        }
        $contentType = (string) apply_filters('wp_mail_content_type', $contentType);

        $message = $mail['message'];
        $body = [
            'from' => $fromName !== '' ? ['address' => $from, 'name' => $fromName] : $from,
            'subject' => mb_substr(wp_specialchars_decode($mail['subject'], ENT_QUOTES), 0, 998),
        ];
        if (str_contains($contentType, 'html')) {
            $body['html'] = $message;
            $body['text'] = trim(html_entity_decode(wp_strip_all_tags(preg_replace('#<(br|/p|/div|/h[1-6]|/li|/tr)\b[^>]*>#i', "$0\n", $message)), ENT_QUOTES, 'UTF-8'));
        } else {
            $body['text'] = $message;
        }
        if ($replyTo !== []) {
            $extra['Reply-To'] = implode(', ', array_slice(array_unique($replyTo), 0, 10));
        }
        $extra['X-Mailer'] = 'ManageHost-WordPress/' . self::VERSION;
        $body['headers'] = $extra;
        $files = self::attachments($mail['attachments']);
        if ($files !== []) {
            $body['attachments'] = $files;
        }

        $to = array_values(array_unique($to));
        $cc = array_values(array_unique($cc));
        $bcc = array_values(array_unique($bcc));
        if ($to === [] && $cc === [] && $bcc === []) {
            throw new \RuntimeException('No valid recipients');
        }
        if (count($to) + count($cc) + count($bcc) <= self::MAX_RECIPIENTS) {
            return [$body + array_filter(['to' => $to, 'cc' => $cc, 'bcc' => $bcc])];
        }
        // More than GhostParse takes in one email: everyone gets their own copy, 50 at a time, as Bcc.
        $requests = [];
        foreach (array_chunk(array_values(array_unique([...$to, ...$cc, ...$bcc])), self::MAX_RECIPIENTS) as $chunk) {
            $requests[] = $body + ['to' => [$from], 'bcc' => $chunk];
        }
        return $requests;
    }

    /**
     * "a@x, Name <b@y>" (or a list of them) → addresses; with $named, [address, name] pairs.
     * @param mixed $value
     * @return list<string>|list<array{string, string}>
     */
    public static function addresses($value, bool $named = false): array
    {
        $items = is_array($value) ? $value : preg_split('/,(?=(?:[^"]*"[^"]*")*[^"]*$)/', (string) $value);
        $out = [];
        foreach ($items ?: [] as $item) {
            $item = trim((string) $item);
            $name = '';
            if (preg_match('/^(.*?)\s*<([^>]+)>$/', $item, $m)) {
                $name = trim($m[1], " \t\"'");
                $item = trim($m[2]);
            }
            if ($item === '' || !is_email($item)) {
                continue;
            }
            $out[] = $named ? [$item, $name] : $item;
        }
        return $out;
    }

    /**
     * @param mixed $attachments file paths (newline-separated string or list; string keys are file names)
     * @return list<array{filename: string, content_type: string, content: string}>
     */
    public static function attachments($attachments): array
    {
        if (!is_array($attachments)) {
            $attachments = array_filter(explode("\n", str_replace("\r\n", "\n", (string) $attachments)));
        }
        $out = [];
        $total = 0;
        foreach ($attachments as $key => $path) {
            $path = (string) $path;
            if ($path === '' || !is_file($path) || !is_readable($path)) {
                throw new \RuntimeException('Attachment not found: ' . basename($path));
            }
            $total += (int) filesize($path);
            if ($total > self::MAX_ATTACHMENT_BYTES) {
                throw new \RuntimeException('Attachments are larger than 20 MB');
            }
            $name = is_string($key) && $key !== '' ? $key : basename($path);
            $type = function_exists('wp_check_filetype') ? (string) (wp_check_filetype($name)['type'] ?: '') : '';
            $out[] = ['filename' => $name, 'content_type' => $type !== '' ? $type : 'application/octet-stream', 'content' => base64_encode((string) file_get_contents($path))];
        }
        return $out;
    }

    /** @param array<string, mixed> $body */
    private static function post(array $body): void
    {
        $base = self::env('GHOSTPARSE_API_URL');
        $base = $base !== '' && preg_match('#^https://[A-Za-z0-9.-]+(?::\d+)?/?$#', $base) ? rtrim($base, '/') : 'https://ghostparse.com';
        $response = wp_remote_post($base . '/v1/emails', [
            'timeout' => 20,
            'redirection' => 0,
            'headers' => [
                'Authorization' => 'Bearer ' . self::env('GHOSTPARSE_API_KEY'),
                'Content-Type' => 'application/json',
                'Accept' => 'application/json',
                'User-Agent' => 'ManageHost-WordPress/' . self::VERSION,
            ],
            'body' => wp_json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
        ]);
        if (is_wp_error($response)) {
            throw new \RuntimeException('GhostParse: ' . $response->get_error_message());
        }
        $status = (int) wp_remote_retrieve_response_code($response);
        if ($status < 200 || $status >= 300) {
            $data = json_decode((string) wp_remote_retrieve_body($response), true);
            $message = is_array($data) ? (string) ($data['message'] ?? $data['error'] ?? '') : '';
            throw new \RuntimeException('GhostParse: ' . ($message !== '' ? $message : "HTTP {$status}"));
        }
    }
}

ManageHost_WordPress::boot();
