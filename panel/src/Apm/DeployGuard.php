<?php
declare(strict_types=1);

namespace ManageHost\Apm;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Services\DeployService;
use ManageHost\Services\JobQueue;

/**
 * Watches each deploy for a while after it goes live and compares the site
 * with the hour before: server errors, new application errors, and response
 * times. If the release made things clearly worse it is rolled back to the
 * one before (sites set to "rollback") or flagged (sites set to "alert").
 *
 * It needs evidence, not a hunch: enough requests since the deploy, and a
 * change well past normal. A quiet site is never rolled back for one error.
 */
final class DeployGuard
{
    public const MODES = ['off', 'alert', 'rollback'];

    public function __construct(private readonly Database $db, private readonly ?JobQueue $jobs = null)
    {
    }

    public static function window(): int
    {
        return max(2, (int) Config::get('deploy_guard.minutes', 10)) * 60;
    }

    /** Called when a deploy goes live. */
    public function start(int $deploymentId, int $now): void
    {
        $d = $this->db->first('SELECT d.kind, s.deploy_guard FROM deployments d JOIN sites s ON s.id = d.site_id WHERE d.id = ?', [$deploymentId]);
        if ($d === null || $d['kind'] !== 'deploy' || $d['deploy_guard'] === 'off' || !Config::get('deploy_guard.enabled', true)) {
            return;
        }
        $this->db->update('deployments', ['guard_status' => 'watching', 'guard_until' => gmdate('Y-m-d H:i:s', $now + self::window()), 'guard_note' => null, 'guard_at' => null], 'id = ?', [$deploymentId]);
    }

    /** @return list<string> what happened, for the worker log */
    public function check(int $now): array
    {
        $out = [];
        foreach ($this->db->all(
            "SELECT d.*, s.domain, s.deploy_guard FROM deployments d JOIN sites s ON s.id = d.site_id
              WHERE d.guard_status = 'watching' ORDER BY d.id LIMIT 50",
        ) as $d) {
            $at = gmdate('Y-m-d H:i:s', $now);
            if ($d['status'] !== 'active') {
                // Replaced by a newer deploy or a manual rollback: nothing left to judge.
                $this->db->update('deployments', ['guard_status' => 'passed', 'guard_at' => $at, 'guard_note' => 'No longer the live release.'], 'id = ?', [$d['id']]);
                continue;
            }
            $verdict = $this->judge($d, $now);
            if ($verdict === null) {
                if ((string) $d['guard_until'] <= $at) {
                    $this->db->update('deployments', ['guard_status' => 'passed', 'guard_at' => $at, 'guard_note' => $this->summary($d, $now)], 'id = ?', [$d['id']]);
                    $out[] = "{$d['domain']}: release {$d['release_id']} looks healthy";
                }
                continue;
            }
            $out[] = $this->act($d, $verdict, $at);
        }
        return $out;
    }

    /**
     * Whether the live release made the site clearly worse, and why.
     * @param array<string, mixed> $d
     */
    public function judge(array $d, int $now): ?string
    {
        $live = strtotime((string) $d['finished_at'] . ' UTC');
        if ($live === false || $now - $live < 120) {
            return null; // give it two minutes of traffic first
        }
        $minRequests = max(1, (int) Config::get('deploy_guard.min_requests', 30));
        $before = $this->traffic((int) $d['site_id'], $live - 3600, $live);
        $after = $this->traffic((int) $d['site_id'], $live, $now);
        $reasons = [];

        if ($after['requests'] >= $minRequests) {
            $rateAfter = $after['s5xx'] / $after['requests'];
            $rateBefore = $before['requests'] > 0 ? $before['s5xx'] / $before['requests'] : 0.0;
            if ($rateAfter >= (float) Config::get('deploy_guard.error_rate', 0.05) && $rateAfter >= 3 * $rateBefore + 0.01) {
                $reasons[] = sprintf('%.1f%% of requests are failing with server errors (%s before)', $rateAfter * 100, $before['requests'] > 0 ? sprintf('%.1f%%', $rateBefore * 100) : 'none');
            }
            if ($before['p95'] !== null && $after['p95'] !== null && $before['requests'] >= $minRequests
                && $after['p95'] >= 2 * $before['p95'] && $after['p95'] - $before['p95'] >= (int) Config::get('deploy_guard.slower_ms', 500)) {
                $reasons[] = "the slowest requests take {$after['p95']} ms (95th percentile), against {$before['p95']} ms before";
            }
        }
        $new = $this->newErrors((int) $d['id']);
        if ($new['occurrences'] >= max(1, (int) Config::get('deploy_guard.new_errors', 10))) {
            $reasons[] = "{$new['occurrences']} new errors started with this release: {$new['top']}";
        }
        return $reasons === [] ? null : ucfirst(implode('; ', $reasons)) . '.';
    }

    /** @param array<string, mixed> $d */
    private function act(array $d, string $why, string $at): string
    {
        $note = $why;
        $status = 'regressed';
        if ($d['deploy_guard'] === 'rollback' && $this->jobs !== null) {
            $previous = $this->db->first(
                "SELECT id, release_id FROM deployments WHERE site_id = ? AND status = 'superseded' AND release_id <> ? AND id < ? ORDER BY finished_at DESC, id DESC LIMIT 1",
                [$d['site_id'], $d['release_id'], $d['id']],
            );
            if ($previous === null) {
                $note .= ' There is no earlier release to go back to.';
            } else {
                try {
                    $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$d['site_id']]);
                    $id = (new DeployService($this->db, $this->jobs))->rollback((array) $site, (int) $previous['id'], null);
                    $status = 'rolled_back';
                    $note .= " Rolled back to release {$previous['release_id']} (rollback #{$id}).";
                } catch (ValidationException $e) {
                    $note .= ' Could not roll back: ' . $e->getMessage();
                }
            }
        }
        $this->db->update('deployments', ['guard_status' => $status, 'guard_at' => $at, 'guard_note' => mb_substr($note, 0, 1000)], 'id = ?', [$d['id']]);
        return "{$d['domain']}: release {$d['release_id']} " . ($status === 'rolled_back' ? 'rolled back' : 'flagged') . ": {$note}";
    }

    /** @param array<string, mixed> $d */
    private function summary(array $d, int $now): string
    {
        $live = (int) strtotime((string) $d['finished_at'] . ' UTC');
        $t = $this->traffic((int) $d['site_id'], $live, $now);
        return 'Watched for ' . intdiv(max(0, $now - $live), 60) . ' minutes: ' . number_format($t['requests']) . ' requests, '
            . number_format($t['s5xx']) . ' server errors' . ($t['p95'] !== null ? ", 95th percentile {$t['p95']} ms" : '') . '.';
    }

    /** @return array{requests: int, s5xx: int, p95: ?int} all servers, from the per-minute figures */
    private function traffic(int $siteId, int $from, int $to): array
    {
        $r = $this->db->first(
            'SELECT COALESCE(SUM(requests), 0) AS requests, COALESCE(SUM(s5xx), 0) AS s5xx,
                    SUM(p95_ms * requests) AS p95w, SUM(CASE WHEN p95_ms IS NULL THEN 0 ELSE requests END) AS timed
               FROM site_metrics WHERE site_id = ? AND minute >= ? AND minute < ?',
            [$siteId, gmdate('Y-m-d H:i:00', $from), gmdate('Y-m-d H:i:00', $to)],
        ) ?? [];
        $timed = (int) ($r['timed'] ?? 0);
        return [
            'requests' => (int) ($r['requests'] ?? 0),
            's5xx' => (int) ($r['s5xx'] ?? 0),
            'p95' => $timed > 0 ? (int) round((float) $r['p95w'] / $timed) : null,
        ];
    }

    /** @return array{occurrences: int, top: string} fatal errors and errors first seen with this release */
    private function newErrors(int $deploymentId): array
    {
        try {
            $rows = $this->db->all(
                "SELECT message, occurrences FROM site_errors WHERE first_deployment_id = ? AND level IN ('fatal', 'error') AND status <> 'ignored' ORDER BY occurrences DESC LIMIT 20",
                [$deploymentId],
            );
        } catch (\PDOException) {
            return ['occurrences' => 0, 'top' => ''];
        }
        return [
            'occurrences' => array_sum(array_map(static fn ($r) => (int) $r['occurrences'], $rows)),
            'top' => $rows ? mb_strimwidth((string) $rows[0]['message'], 0, 160, '…') : '',
        ];
    }
}
