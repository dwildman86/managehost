<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\Csrf;

/** HTML-escape a value for output in templates. */
function e(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function config(string $key, mixed $default = null): mixed
{
    return Config::get($key, $default);
}

function csrf_field(): string
{
    return '<input type="hidden" name="_csrf" value="' . e(Csrf::token()) . '">';
}

function url(string $path = '/'): string
{
    return '/' . ltrim($path, '/');
}

function random_password(int $length = 24): string
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.';
    $max = strlen($alphabet) - 1;
    $out = '';
    for ($i = 0; $i < $length; $i++) {
        $out .= $alphabet[random_int(0, $max)];
    }
    return $out;
}

function time_ago(?string $datetime): string
{
    if ($datetime === null || $datetime === '') {
        return '—';
    }
    $diff = time() - strtotime($datetime);
    return match (true) {
        $diff < 60 => 'just now',
        $diff < 3600 => intdiv($diff, 60) . 'm ago',
        $diff < 86400 => intdiv($diff, 3600) . 'h ago',
        default => intdiv($diff, 86400) . 'd ago',
    };
}

/**
 * The browser check's fields and status line, for a form marked with human_check_attrs().
 * @param array{salt: string, bits: int}|null $check
 */
function human_check_field(?array $check, array $errors = []): string
{
    if ($check === null) {
        return '';
    }
    return '<input type="hidden" name="hc_salt" value="' . e($check['salt']) . '">'
        . '<input type="hidden" name="hc_nonce" value="">'
        . '<p class="human-check" data-human-check-status data-state="working" role="status" aria-live="polite">Checking your browser…</p>'
        . '<noscript><p class="field-error">Turn on JavaScript to continue: it runs a quick check that you\'re not a bot.</p></noscript>'
        . field_error($errors, 'human');
}

/** @param array{salt: string, bits: int}|null $check */
function human_check_attrs(?array $check): string
{
    if ($check === null) {
        return '';
    }
    return ' data-human-check data-salt="' . e($check['salt']) . '" data-bits="' . (int) $check['bits'] . '" data-worker="/assets/human-check-worker.js?v=' . e(MH_VERSION) . '"';
}

/** `disabled` for a form's buttons while the browser check runs (the script turns them on). */
function human_check_wait(?array $check): string
{
    return $check === null ? '' : ' disabled';
}
