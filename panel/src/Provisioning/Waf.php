<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/**
 * The web application firewall: ModSecurity v3 in nginx running the OWASP
 * Core Rule Set (CRS).
 *
 * The rule set is parsed once, at the http level, with the engine off
 * (/etc/managehost-waf/main.conf, written by the installer). Each site whose
 * WAF is on gets `modsecurity on` and a small rules file of its own in its
 * server block. nginx places a server's own rules ahead of the inherited
 * ones, so the site's phase-1 actions run before the CRS initialises and
 * can set what the CRS reads from transaction variables: paranoia level,
 * blocking threshold, allowed methods. Rule exclusions are runtime `ctl:`
 * actions, scoped to a path or a single field where asked. 300 sites cost
 * about 10 MB per nginx worker, because the parsed CRS rules are shared.
 *
 * Everything written into a rules file is validated here again, whatever the
 * panel already checked: the file is configuration, and a stray quote would
 * be an injection into it.
 */
final class Waf
{
    public const MODES = ['off', 'detect', 'block'];
    /** Methods allowed through (the CRS default refuses PUT, PATCH and DELETE, which APIs use). */
    public const ALLOWED_METHODS = 'GET HEAD POST OPTIONS PUT PATCH DELETE';
    /** CRS's anomaly-score-exceeded rules: their presence means the request scored over the threshold. */
    public const BLOCKING_RULES = ['949110', '959100'];
    /** ModSecurity's own body checks that deny outright (unparseable bodies, too many arguments, etc.). */
    public const ENGINE_RULES = ['200002', '200003', '200004', '200007'];

    public static function sitesDir(): string
    {
        return rtrim((string) Config::get('paths.waf_sites', '/etc/managehost-waf/sites'), '/');
    }

    public static function siteFile(string $domain): string
    {
        return self::sitesDir() . "/{$domain}.conf";
    }

    public static function auditLog(): string
    {
        return (string) Config::get('paths.waf_audit', '/var/log/managehost-waf/audit.log');
    }

    /** ModSecurity is installed, loads in this nginx and the platform rule set is wired in at the http level. */
    public static function available(): bool
    {
        if (!Config::get('waf.enabled', true)) {
            return false;
        }
        $http = (string) @file_get_contents((string) Config::get('paths.waf_http', '/etc/nginx/managehost/waf-http.conf'));
        return preg_match('/^\s*modsecurity_rules_file\s/m', $http) === 1;
    }

    /** "942100" or "941000-941999" (CRS and ModSecurity rule ids are 1-7 digits). */
    public static function validRuleIds(string $ids): bool
    {
        if (!preg_match('/^(\d{1,7})(?:-(\d{1,7}))?$/D', $ids, $m)) {
            return false;
        }
        return !isset($m[2]) || (int) $m[2] > (int) $m[1];
    }

    /**
     * A Core Rule Set tag such as attack-sqli or attack-xss: every rule in that
     * family. Unlike a range, a tag can be switched off for single fields
     * (ModSecurity ignores ranges in ctl:ruleRemoveTargetById).
     */
    public static function validTag(string $tag): bool
    {
        return preg_match('/^attack-[a-z]+(?:-[a-z]+){0,3}$/D', $tag) === 1 && strlen($tag) <= 40;
    }

    /** What an exclusion switches off: a rule id, a range of ids or a CRS tag. */
    public static function validRules(string $rules): bool
    {
        return self::validRuleIds($rules) || self::validTag($rules);
    }

    /**
     * One or more fields (up to 8), separated by spaces or commas, or null when any is invalid.
     * @return list<string>|null
     */
    public static function targets(string $targets): ?array
    {
        $list = array_values(array_unique(preg_split('/[\s,]+/', trim($targets), -1, PREG_SPLIT_NO_EMPTY) ?: []));
        if ($list === [] || count($list) > 8) {
            return null;
        }
        foreach ($list as $t) {
            if (!self::validTarget($t)) {
                return null;
            }
        }
        return $list;
    }

    public static function validPath(string $path): bool
    {
        return strlen($path) <= 255 && preg_match('#^/[A-Za-z0-9._~/%@+,;=:-]*$#D', $path) === 1;
    }

    /** A request field: ARGS:name, REQUEST_COOKIES:name, REQUEST_HEADERS:name, or a whole collection. */
    public static function validTarget(string $target): bool
    {
        return strlen($target) <= 128
            && preg_match('/^(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|XML)(:[A-Za-z0-9_.\[\]-]{1,100})?$/D', $target) === 1;
    }

    /**
     * The site's rules file, or null when its WAF is off.
     *
     * @param array<string, mixed> $site
     * @param list<array<string, mixed>> $exclusions
     */
    public static function render(array $site, array $exclusions): ?string
    {
        $mode = (string) ($site['waf_mode'] ?? 'detect');
        if (!in_array($mode, self::MODES, true)) {
            throw new ProvisioningException("Unknown WAF mode {$mode}");
        }
        if ($mode === 'off') {
            return null;
        }
        $paranoia = max(1, min(4, (int) ($site['waf_paranoia'] ?? 1)));
        $threshold = max(1, min(1000, (int) ($site['waf_threshold'] ?? 5)));

        $out = [
            '# Managed by ManageHost — changes will be overwritten.',
            "# WAF for {$site['domain']}: " . ($mode === 'block' ? 'blocking' : 'detecting only (nothing is blocked)'),
            'SecRuleEngine ' . ($mode === 'block' ? 'On' : 'DetectionOnly'),
            'SecAction "id:10001,phase:1,pass,nolog,t:none,'
                . "setvar:tx.paranoia_level={$paranoia},setvar:tx.executing_paranoia_level={$paranoia},"
                . "setvar:tx.inbound_anomaly_score_threshold={$threshold},setvar:tx.outbound_anomaly_score_threshold=4,"
                . "setvar:'tx.allowed_methods=" . self::ALLOWED_METHODS . "'\"",
        ];
        $id = 11000;
        foreach ($exclusions as $ex) {
            $ids = (string) $ex['rule_ids'];
            $path = (string) ($ex['path_prefix'] ?? '');
            $targets = trim((string) ($ex['target'] ?? ''));
            $fields = $targets !== '' ? self::targets($targets) : [];
            if (!self::validRules($ids) || ($path !== '' && !self::validPath($path)) || $fields === null) {
                throw new ProvisioningException("Refusing to write an invalid WAF exclusion (#{$ex['id']})");
            }
            if ($fields && str_contains($ids, '-') && !self::validTag($ids)) {
                throw new ProvisioningException("A field-level WAF exclusion needs a single rule id or a tag (#{$ex['id']})");
            }
            $by = self::validTag($ids) ? 'Tag' : 'Id';
            $ctl = $fields
                ? implode(',', array_map(static fn (string $f) => "ctl:ruleRemoveTargetBy{$by}={$ids};{$f}", $fields))
                : "ctl:ruleRemoveBy{$by}={$ids}";
            $id++;
            $out[] = "# exclusion #{$ex['id']}";
            $out[] = $path !== ''
                ? "SecRule REQUEST_FILENAME \"@beginsWith {$path}\" \"id:{$id},phase:1,pass,nolog,t:none,{$ctl}\""
                : "SecAction \"id:{$id},phase:1,pass,nolog,t:none,{$ctl}\"";
            if ($id >= 11999) {
                break;
            }
        }
        return implode("\n", $out) . "\n";
    }
}
