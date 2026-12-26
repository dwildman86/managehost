<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/** A site's own rules on the WILDYE edge. */
final class EdgeRules
{
    public const MAX_PER_SITE = 100;
    public const ACTIONS = [
        'block' => 'Block',
        'challenge' => 'Browser check',
        'rate' => 'Rate limit',
        'allow' => 'Allow (skip the firewall)',
        'log' => 'Log only',
    ];
    private const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $in @return int the new rule's id */
    public function add(int $siteId, array $in, ?int $actor): int
    {
        $row = self::validate($in);
        if ((int) $this->db->scalar('SELECT COUNT(*) FROM edge_rules WHERE site_id = ?', [$siteId]) >= self::MAX_PER_SITE) {
            throw new ValidationException(['description' => 'A site can have up to ' . self::MAX_PER_SITE . ' rules.']);
        }
        $row['position'] = (int) $this->db->scalar('SELECT COALESCE(MAX(position), 0) + 1 FROM edge_rules WHERE site_id = ?', [$siteId]);
        return $this->db->insert('edge_rules', $row + ['site_id' => $siteId, 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s')]);
    }

    public function delete(int $siteId, int $ruleId): void
    {
        $this->db->query('DELETE FROM edge_rules WHERE id = ? AND site_id = ?', [$ruleId, $siteId]);
    }

    /** Move a rule up or down one place. */
    public function move(int $siteId, int $ruleId, int $by): void
    {
        $rules = $this->db->all('SELECT id FROM edge_rules WHERE site_id = ? ORDER BY position, id', [$siteId]);
        $ids = array_map(static fn ($r) => (int) $r['id'], $rules);
        $i = array_search($ruleId, $ids, true);
        $j = $i === false ? false : $i + ($by < 0 ? -1 : 1);
        if ($i === false || $j < 0 || $j >= count($ids)) {
            return;
        }
        [$ids[$i], $ids[$j]] = [$ids[$j], $ids[$i]];
        foreach ($ids as $pos => $id) {
            $this->db->update('edge_rules', ['position' => $pos + 1], 'id = ?', [$id]);
        }
    }

    /** @return list<array<string, mixed>> */
    public function forSite(int $siteId): array
    {
        return $this->db->all('SELECT * FROM edge_rules WHERE site_id = ? ORDER BY position, id', [$siteId]);
    }

    /**
     * @param array<string, mixed> $in
     * @return array<string, mixed>
     */
    public static function validate(array $in): array
    {
        $errors = [];
        $description = trim((string) ($in['description'] ?? ''));
        $action = (string) ($in['action'] ?? '');
        $paths = EdgeConfig::lines((string) ($in['paths'] ?? ''));
        $ips = EdgeConfig::lines((string) ($in['ips'] ?? ''));
        $methods = array_values(array_unique(preg_split('/[\s,]+/', strtoupper(trim((string) ($in['methods'] ?? ''))), -1, PREG_SPLIT_NO_EMPTY) ?: []));
        $ua = trim((string) ($in['user_agent'] ?? ''));
        if ($description === '' || mb_strlen($description) > 200) {
            $errors['description'] = 'Say what the rule is for (up to 200 characters).';
        }
        if (!isset(self::ACTIONS[$action])) {
            $errors['action'] = 'Choose what the rule does.';
        }
        foreach ($paths as $p) {
            if (!str_starts_with($p, '/') || strlen($p) > 200 || preg_match('/\s/', $p)) {
                $errors['paths'] = "\"{$p}\": paths start with / (for example /wp-login.php or /admin/).";
            }
        }
        if (count($paths) > 20) {
            $errors['paths'] = 'Up to 20 paths.';
        }
        foreach ($ips as $ip) {
            if (!EdgeConfig::cidr($ip)) {
                $errors['ips'] = "\"{$ip}\" isn't an address or range (for example 203.0.113.7 or 203.0.113.0/24).";
            }
        }
        if (count($ips) > 100) {
            $errors['ips'] = 'Up to 100 addresses or ranges.';
        }
        if (array_diff($methods, self::METHODS) !== []) {
            $errors['methods'] = 'Methods: ' . implode(', ', self::METHODS) . '.';
        }
        if ($ua !== '') {
            // The edge uses RE2 (Go): no look-arounds or back-references.
            if (strlen($ua) > 255 || @preg_match('~' . str_replace('~', '\~', $ua) . '~', '') === false || preg_match('/\(\?[=!<]|\\\\[1-9]/', $ua)) {
                $errors['user_agent'] = 'Not a regular expression the edge can use.';
            }
        }
        $conditions = $paths !== [] || $ips !== [] || $methods !== [] || $ua !== '';
        if (!$conditions && in_array($action, ['block', 'allow'], true)) {
            $errors['paths'] = 'Give at least one path, address, method or browser: a rule with none would ' . ($action === 'block' ? 'block' : 'allow') . ' every request.';
        }
        $rps = null;
        $burst = null;
        if ($action === 'rate') {
            $rps = (float) ($in['rate_rps'] ?? 0);
            $burst = (int) ($in['rate_burst'] ?? 0);
            if ($rps < 0.01 || $rps > 10000) {
                $errors['rate_rps'] = 'Between 0.01 and 10,000 requests a second per address (0.2 is one every 5 seconds).';
            }
            if ($burst < 0 || $burst > 10000) {
                $errors['rate_burst'] = 'Up to 10,000.';
            }
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        return [
            'description' => $description,
            'action' => $action,
            'paths' => implode("\n", $paths),
            'ips' => implode("\n", $ips),
            'methods' => implode(' ', $methods),
            'user_agent' => $ua,
            'rate_rps' => $rps,
            'rate_burst' => $burst ?: null,
        ];
    }
}
