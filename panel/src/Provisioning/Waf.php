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

    /**
     * What an exclusion switches off: a rule id, a range of ids or a CRS tag, or
     * up to 8 of them separated by commas (942100,942190 or attack-xss,attack-sqli).
     */
    public static function validRules(string $rules): bool
    {
        return self::ruleItems($rules) !== null;
    }

    /** @return list<string>|null the rule ids, ranges and tags in $rules, or null when any is invalid */
    public static function ruleItems(string $rules): ?array
    {
        if (strlen($rules) > 255) {
            return null;
        }
        $items = explode(',', $rules);
        if (count($items) > 8 || count(array_unique($items)) !== count($items)) {
            return null;
        }
        foreach ($items as $i) {
            if (!self::validRuleIds($i) && !self::validTag($i)) {
                return null;
            }
        }
        return $items;
    }

    /** Whether $rules names a range, which ModSecurity ignores when switched off for single fields. */
    public static function hasRange(string $rules): bool
    {
        foreach (self::ruleItems($rules) ?? [] as $i) {
            if (!self::validTag($i) && str_contains($i, '-')) {
                return true;
            }
        }
        return false;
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

    /**
     * A path the exclusion is limited to, optionally for some values of one query
     * parameter: /api/upload, or /api.php?a=send,draft for apps that route every
     * call through one script (the parameter must then appear exactly once).
     */
    public static function validPath(string $path): bool
    {
        // Reject path traversal attempts
        if (str_contains($path, '..')) {
            return false;
        }
        return strlen($path) <= 255 && self::pathParts($path) !== null;
    }

    /** @return array{0: string, 1: ?string, 2: list<string>}|null the path, the query parameter and its values */
    public static function pathParts(string $path): ?array
    {
        [$base, $query] = array_pad(explode('?', $path, 2), 2, null);
        if (preg_match('#^/[A-Za-z0-9._~/%@+,;=:-]*$#D', $base) !== 1) {
            return null;
        }
        if ($query === null) {
            return [$base, null, []];
        }
        if (preg_match('#^([A-Za-z_][A-Za-z0-9_]{0,31})=([A-Za-z0-9/_.-]{1,64}(?:,[A-Za-z0-9/_.-]{1,64}){0,19})$#D', $query, $m) !== 1) {
            return null;
        }
        return [$base, $m[1], array_values(array_unique(explode(',', $m[2])))];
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
        if (AppPresets::isWordPress($site)) {
            // The Core Rule Set's own WordPress exclusions (REQUEST-903.9002): passwords at wp-login.php,
            // posts and settings saved from wp-admin, the editor's autosave and similar.
            $out[] = 'SecAction "id:10002,phase:1,pass,nolog,t:none,setvar:tx.crs_exclusions_wordpress=1"';
        }
        $id = 11000;
        foreach ($exclusions as $ex) {
            $ids = (string) $ex['rule_ids'];
            $path = (string) ($ex['path_prefix'] ?? '');
            $targets = trim((string) ($ex['target'] ?? ''));
            $fields = $targets !== '' ? self::targets($targets) : [];
            $items = self::ruleItems($ids);
            $parts = $path !== '' ? self::pathParts($path) : ['', null, []];
            if ($items === null || $parts === null || strlen($path) > 255 || $fields === null) {
                throw new ProvisioningException("Refusing to write an invalid WAF exclusion (#{$ex['id']})");
            }
            if ($fields && self::hasRange($ids)) {
                throw new ProvisioningException("A field-level WAF exclusion needs single rule ids or tags (#{$ex['id']})");
            }
            $ctls = [];
            foreach ($items as $item) {
                $by = self::validTag($item) ? 'Tag' : 'Id';
                foreach ($fields ?: [null] as $f) {
                    $ctls[] = $f !== null ? "ctl:ruleRemoveTargetBy{$by}={$item};{$f}" : "ctl:ruleRemoveBy{$by}={$item}";
                }
            }
            $ctl = implode(',', $ctls);
            [$base, $param, $values] = $parts;
            $id++;
            $out[] = "# exclusion #{$ex['id']}";
            if ($path === '') {
                $out[] = "SecAction \"id:{$id},phase:1,pass,nolog,t:none,{$ctl}\"";
            } elseif ($param === null) {
                $out[] = "SecRule REQUEST_FILENAME \"@beginsWith {$base}\" \"id:{$id},phase:1,pass,nolog,t:none,{$ctl}\"";
            } else {
                // Only when the parameter appears once: PHP reads the last of several, so a second copy could pick the
                // relaxed checks for one action and run another.
                $rx = implode('|', array_map(static fn (string $v) => str_replace('.', '[.]', $v), $values));
                $out[] = "SecRule REQUEST_FILENAME \"@beginsWith {$base}\" \"id:{$id},phase:1,pass,nolog,t:none,chain\"";
                $out[] = "    SecRule &ARGS_GET:{$param} \"@eq 1\" \"chain\"";
                $out[] = "    SecRule ARGS_GET:{$param} \"@rx ^(?:{$rx})\$\" \"t:none,{$ctl}\"";
            }
            if ($id >= 11999) {
                break;
            }
        }
        return implode("\n", $out) . "\n";
    }

    /**
     * Render a preview of the ModSecurity exclusion directive for UI display.
     * This is for visualization only - actual rendering happens in render().
     *
     * @param list<string> $rules Rule IDs, ranges, or tags
     * @param string $path Path prefix (optional)
     * @param string $field Field target (optional)
     * @return string Formatted ModSecurity directive preview
     */
    public static function renderExclusionPreview(array $rules, string $path = '', string $field = ''): string
    {
        // Validate inputs
        $rules = array_values(array_unique(array_filter($rules, 'strlen')));
        if (empty($rules)) {
            return '# No rules selected';
        }

        // Validate rule format
        $validRules = [];
        foreach ($rules as $rule) {
            if (self::validRuleIds($rule) || self::validTag($rule)) {
                $validRules[] = $rule;
            }
        }

        if (empty($validRules)) {
            return '# Invalid rule IDs or tags';
        }

        // Validate path
        if ($path !== '' && !self::validPath($path)) {
            return '# Invalid path format';
        }

        // Validate field
        if ($field !== '' && !self::validTarget($field)) {
            return '# Invalid field format';
        }

        // Build ctl commands
        $ctls = [];
        foreach ($validRules as $item) {
            $by = self::validTag($item) ? 'Tag' : 'Id';
            if ($field !== '') {
                $fields = self::targets($field) ?: [];
                foreach ($fields as $f) {
                    $ctls[] = "ctl:ruleRemoveTargetBy{$by}={$item};{$f}";
                }
            } else {
                $ctls[] = "ctl:ruleRemoveBy{$by}={$item}";
            }
        }

        $ctl = implode(',', $ctls);
        $ruleList = implode(',', $validRules);

        // Build preview
        $preview = [];
        $preview[] = "# WAF Exclusion Preview";
        $preview[] = "# Rules: {$ruleList}";
        if ($path !== '') {
            $preview[] = "# Path: {$path}";
        }
        if ($field !== '') {
            $preview[] = "# Field: {$field}";
        }
        $preview[] = "";

        if ($path === '') {
            $preview[] = "SecAction \"id:11001,phase:1,pass,nolog,t:none,{$ctl}\"";
        } else {
            [$base, $param, $values] = self::pathParts($path) ?? ['', null, []];
            if ($param === null) {
                $preview[] = "SecRule REQUEST_FILENAME \"@beginsWith {$base}\"";
                $preview[] = "    \"id:11001,phase:1,pass,nolog,t:none,{$ctl}\"";
            } else {
                $rx = implode('|', array_map(static fn (string $v) => str_replace('.', '[.]', $v), $values));
                $preview[] = "SecRule REQUEST_FILENAME \"@beginsWith {$base}\"";
                $preview[] = "    \"id:11001,phase:1,pass,nolog,t:none,chain\"";
                $preview[] = "    SecRule &ARGS_GET:{$param} \"@eq 1\" \"chain\"";
                $preview[] = "    SecRule ARGS_GET:{$param} \"@rx ^(?:{$rx})\$\" \"t:none,{$ctl}\"";
            }
        }

        return implode("\n", $preview);
    }
}
