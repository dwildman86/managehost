<?php
declare(strict_types=1);

namespace ManageHost\Core;

use ManageHost\Billing\Billing;
use ManageHost\Desk\HostedDesk;
use ManageHost\Email\EmailAccounts;
use ManageHost\Email\GhostParseClient;
use ManageHost\Provisioning\AppPresets;

/**
 * Where things are in the panel (since v0.71.0): the sidebar in named
 * groups, the same list for the ⌘K search, the phone tab bar, and a site's
 * pages in five sections (Overview, Deploy, Observe, Protect, Configure).
 */
final class Navigation
{
    /**
     * The sidebar: [group title ('' for the top), [[href, label, icon], …]], empty groups left out.
     * @param array<string, mixed> $user
     * @return list<array{0: string, 1: list<array{0: string, 1: string, 2: string}>}>
     */
    public static function groups(array $user, ?array $features = null): array
    {
        $admin = ($user['role'] ?? '') === 'admin';
        $f = $features ?? self::features();
        $groups = [
            ['', [
                ['/', 'Dashboard', 'dashboard'],
                ['/jobs', 'Activity', 'activity'],
                $admin ? ['/alerts', 'Alerts', 'bell'] : null,
                $admin ? ['/hud', 'Heads-up display', 'zap'] : null,
            ]],
            ['Hosting', [
                ['/sites', 'Sites', 'globe'],
                ['/databases', 'Databases', 'database'],
                ['/dns', 'DNS & Cloudflare', 'cloud'],
                ['/usage', 'Usage', 'chart'],
                $admin ? ['/backups', 'Backups', 'download'] : null,
            ]],
            ['Email', [
                $f['email'] ? ['/email', 'Email', 'inbox'] : null,
                $f['desk'] ? ['/desk', 'Desk', 'mail'] : null,
                $admin && $f['email_ops'] ? ['/admin/email', 'Email ops', 'settings'] : null,
            ]],
            ['Security', $admin ? [
                ['/security/map', 'Live threat map', 'globe'],
                ['/security/edge', 'Edge security', 'activity'],
                ['/firewall', 'Firewall', 'lock'],
                ['/security', 'Security checkup', 'shield'],
                ['/security/logs', 'Log review', 'list'],
            ] : []],
            ['Business', [
                $admin ? ['/customers', 'Customers', 'users'] : null,
                !$admin && $f['billing'] ? ['/billing', 'Billing', 'list'] : null,
                ['/reports', 'Reports', 'chart'],
            ]],
            ['Platform', $admin ? [
                ['/servers', 'Servers', 'server'],
                ['/edge', 'Edge servers', 'shield'],
                ['/capacity', 'Capacity', 'chart'],
                ['/db-clusters', 'Database HA', 'database'],
                ['/users', 'Team', 'user'],
                ['/settings', 'Settings', 'settings'],
                ['/audit', 'Audit log', 'list'],
            ] : []],
        ];
        $out = [];
        foreach ($groups as [$title, $items]) {
            $items = array_values(array_filter($items));
            if ($items !== []) {
                $out[] = [$title, $items];
            }
        }
        return $out;
    }

    /** @return array{email: bool, desk: bool, email_ops: bool, billing: bool} */
    public static function features(): array
    {
        return [
            'email' => EmailAccounts::visible(),
            'desk' => HostedDesk::enabled(),
            'email_ops' => GhostParseClient::configured(),
            'billing' => Billing::enabled(),
        ];
    }

    /**
     * The entry for this page: the longest href that matches, so /security/edge
     * doesn't also light up Security checkup.
     * @param list<array{0: string, 1: list<array{0: string, 1: string, 2: string}>}> $groups
     */
    public static function active(array $groups, string $path): string
    {
        $best = '';
        foreach ($groups as [, $items]) {
            foreach ($items as [$href]) {
                $hit = $href === '/' ? $path === '/' : ($path === $href || str_starts_with($path, rtrim($href, '/') . '/'));
                if ($hit && strlen($href) > strlen($best)) {
                    $best = $href;
                }
            }
        }
        return $best;
    }

    /**
     * The phone tab bar: four places and More (which opens the sidebar).
     * @param array<string, mixed> $user
     * @return list<array{0: string, 1: string, 2: string}>
     */
    public static function tabs(array $user, ?array $features = null): array
    {
        $f = $features ?? self::features();
        $admin = ($user['role'] ?? '') === 'admin';
        return [
            ['/', 'Home', 'dashboard'],
            ['/sites', 'Sites', 'globe'],
            $admin ? ['/security/edge', 'Security', 'shield'] : ['/reports', 'Reports', 'chart'],
            $f['email'] ? ['/email', 'Email', 'inbox'] : ($f['desk'] ? ['/desk', 'Desk', 'mail'] : ['/jobs', 'Activity', 'activity']),
        ];
    }

    /** A site's pages: key => [section, label, path after /sites/{id}, icon]. */
    private const SITE_PAGES = [
        'overview' => ['overview', 'Overview', '', 'globe'],
        'deploy' => ['deploy', 'Deployments', '/deploy', 'git'],
        'environment' => ['deploy', 'Environment', '/environment', 'key'],
        'console' => ['deploy', 'Console', '/console', 'terminal'],
        'metrics' => ['observe', 'Metrics', '/metrics', 'chart'],
        'errors' => ['observe', 'Errors', '/errors', 'bug'],
        'traces' => ['observe', 'Traces', '/traces', 'trace'],
        'logs' => ['observe', 'Logs', '/logs', 'file'],
        'checkout' => ['observe', 'Checkout', '/checkout', 'lock'],
        'edge' => ['protect', 'Edge', '/edge', 'globe'],
        'waf' => ['protect', 'Firewall', '/waf', 'shield'],
        'packages' => ['protect', 'Packages', '/packages', 'package'],
        'incident' => ['protect', 'Incident', '/incident', 'lock'],
        'app' => ['configure', 'Application', '/app', 'layers'],
        'wordpress' => ['configure', 'WordPress', '/wordpress', 'wordpress'],
        'hostnames' => ['configure', 'Domains', '/hostnames', 'globe'],
        'desk-cloud' => ['configure', 'Desk cloud', '/desk-cloud', 'layers'],
    ];

    public const SECTIONS = ['overview' => 'Overview', 'deploy' => 'Deploy', 'observe' => 'Observe', 'protect' => 'Protect', 'configure' => 'Configure'];

    /**
     * A site's sections, each with the pages this person may see on this site.
     * @param array<string, mixed> $site
     * @return array<string, array{label: string, pages: array<string, array{0: string, 1: string, 2: string}>}> section => pages key => [href, label, icon]
     */
    public static function siteSections(array $site, bool $admin): array
    {
        $base = '/sites/' . (int) $site['id'];
        $hide = [];
        if (!AppPresets::isWordPress($site) && (!empty($site['deploy_repo']) || AppPresets::of($site) !== null)) {
            $hide[] = 'wordpress'; // offered on sites that can become WordPress sites
        }
        if (!$admin) {
            array_push($hide, 'console', 'incident', 'desk-cloud', 'hostnames', 'edge');
        } elseif (AppPresets::of($site) !== AppPresets::DESK_CLOUD) {
            $hide[] = 'desk-cloud'; // every site has Domains (extra domains); Desk cloud's lists organisations' own too
        }
        $out = [];
        foreach (self::SECTIONS as $key => $label) {
            $out[$key] = ['label' => $label, 'pages' => []];
        }
        foreach (self::SITE_PAGES as $key => [$section, $label, $path, $icon]) {
            if (!in_array($key, $hide, true)) {
                $out[$section]['pages'][$key] = [$base . $path, $label, $icon];
            }
        }
        return array_filter($out, static fn ($s) => $s['pages'] !== []);
    }

    /** The section a site page belongs to. */
    public static function sectionOf(string $page): string
    {
        return self::SITE_PAGES[$page][0] ?? 'overview';
    }
}
