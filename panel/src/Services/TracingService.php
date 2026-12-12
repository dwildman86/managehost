<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/** Turning a site's tracing on or off and its sampling (docs/TRACING.md). */
final class TracingService
{
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * Save the settings. When what the app is given changes (on/off, its sampling), every server
     * rewrites the site's PHP pool, workers and scheduler with the new OTEL_* variables.
     * @param array<string, mixed> $site
     * @param array{enabled: bool, sample: int, keep: int, slow_ms: int} $in
     * @return bool whether the app's settings changed (and are being applied)
     */
    public function save(array $site, array $in, ?int $actor): bool
    {
        $errors = [];
        if ($in['sample'] < 1 || $in['sample'] > 100) {
            $errors['tracing_sample'] = 'Record between 1% and 100% of requests.';
        }
        if ($in['keep'] < 0 || $in['keep'] > 100) {
            $errors['tracing_keep'] = 'Keep between 0% and 100% of ordinary traces.';
        }
        if ($in['slow_ms'] < 50 || $in['slow_ms'] > 600_000) {
            $errors['tracing_slow_ms'] = 'The slow threshold is between 50 ms and 10 minutes.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $siteId = (int) $site['id'];
        $this->db->update('sites', [
            'tracing_enabled' => $in['enabled'] ? 1 : 0,
            'tracing_sample' => $in['sample'],
            'tracing_keep' => $in['keep'],
            'tracing_slow_ms' => $in['slow_ms'],
        ], 'id = ?', [$siteId]);
        $changed = (bool) $site['tracing_enabled'] !== $in['enabled'] || ($in['enabled'] && (int) $site['tracing_sample'] !== $in['sample']);
        if ($changed) {
            // The pool (site.vhost rewrites it when its config differs), then workers and the scheduler.
            (new Placements($this->db))->fanOut($this->jobs, $siteId, 'site.vhost', [], $actor);
            $this->jobs->dispatch('site.app_sync', ['site_id' => $siteId], $actor, $siteId);
        }
        return $changed;
    }
}
