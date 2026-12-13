<?php
/**
 * @var array $site @var array $filters @var int $page @var bool $more @var array $rows @var array $summary
 * @var list<string> $routes @var bool $pending @var bool $canEdit @var ?array $setupProblem @var array $user
 */
$id = (int) $site['id'];
$on = (bool) $site['tracing_enabled'];
$ms = static fn (int $v): string => $v >= 10000 ? number_format($v / 1000, 1) . ' s' : number_format($v) . ' ms';
$reasonBadge = static fn (string $r): string => match ($r) {
    'error' => status_badge('error', 'Error'),
    'slow' => status_badge('degraded', 'Slow'),
    default => status_badge('off', 'Sample'),
};
$kinds = ['request' => 'Requests', 'job' => 'Jobs', 'other' => 'Other'];
$query = static fn (array $change): string => '?' . http_build_query(array_filter(array_merge($filters, $change), static fn ($v) => $v !== '' && $v !== null && $v !== 1));
$maxMs = max(1, ...array_map(static fn ($r) => (int) $r['duration_ms'], $rows ?: [['duration_ms' => 1]]));
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Requests and jobs followed through your code, the database and the services it calls']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'traces']) ?>
<?php if ($setupProblem): ?>
  <div class="alert alert-warning"><strong>Traces can't be sent.</strong> <?= e($setupProblem['advice']) ?> <a class="link" href="/sites/<?= $id ?>/errors/<?= (int) $setupProblem['id'] ?>">See the error</a></div>
<?php endif; ?>

<?php if ($on || $summary['total'] > 0): ?>
<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">Traces kept</div><div class="stat-value"><?= number_format($summary['total']) ?></div><div class="stat-sub">in the range</div></div>
  <div class="stat-tile"><div class="stat-label">With an error</div><div class="stat-value"><?= number_format($summary['errors']) ?></div><div class="stat-sub">every one is kept</div></div>
  <div class="stat-tile"><div class="stat-label">Slow</div><div class="stat-value"><?= number_format($summary['slow']) ?></div><div class="stat-sub"><?= e($ms((int) $site['tracing_slow_ms'])) ?> or longer</div></div>
  <div class="stat-tile"><div class="stat-label">Last received</div><div class="stat-value small-value"><?= $summary['last_at'] ? e(time_ago((string) $summary['last_at'])) : '—' ?></div><div class="stat-sub"><?= $on ? 'tracing on' : 'tracing off' ?></div></div>
</div>

<form method="get" class="trace-filters card" aria-label="Filter traces">
  <label class="field"><span>Range</span>
    <select name="range"><?php foreach (['1h' => 'Last hour', '24h' => 'Last 24 hours', '7d' => 'Last 7 days'] as $k => $label): ?><option value="<?= $k ?>" <?= $filters['range'] === $k ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></label>
  <label class="field"><span>Show</span>
    <select name="only"><option value="">Everything kept</option><option value="errors" <?= $filters['only'] === 'errors' ? 'selected' : '' ?>>Errors</option><option value="slow" <?= $filters['only'] === 'slow' ? 'selected' : '' ?>>Slow</option></select></label>
  <label class="field"><span>Kind</span>
    <select name="kind"><option value="">All</option><?php foreach ($kinds as $k => $label): ?><option value="<?= $k ?>" <?= $filters['kind'] === $k ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></label>
  <label class="field"><span>Route</span>
    <select name="route"><option value="">All routes</option>
      <?php if ($filters['route'] !== '' && !in_array($filters['route'], $routes, true)): ?><option value="<?= e($filters['route']) ?>" selected><?= e($filters['route']) ?></option><?php endif; ?>
      <?php foreach ($routes as $r): ?><option value="<?= e($r) ?>" <?= $filters['route'] === $r ? 'selected' : '' ?>><?= e($r) ?></option><?php endforeach; ?></select></label>
  <label class="field grow"><span>Search</span><input type="search" name="q" value="<?= e($filters['q']) ?>" placeholder="Name, error or trace ID"></label>
  <button class="btn btn-sm">Filter</button>
</form>

<section class="card">
  <?php if ($rows === []): ?>
    <p class="muted"><?php if (!$on): ?>Tracing is off, so no new traces arrive.<?php elseif ($summary['last_at'] === null): ?>No traces yet. Once the app has the OpenTelemetry SDK installed (see below) and serves a request, its traces show here within a minute or two.<?php else: ?>No traces match these filters.<?php endif; ?></p>
  <?php else: ?>
  <div class="table-wrap"><table class="table traces">
    <thead><tr><th>Started</th><th>Trace</th><th>Duration</th><th class="right">Spans</th><th>Kept because</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $t): ?>
      <tr>
        <td class="nowrap small"><?= e(substr((string) $t['started_at'], 5, 14)) ?></td>
        <td>
          <a class="trace-name" href="/sites/<?= $id ?>/traces/<?= e((string) $t['trace_id']) ?>"><?= e(mb_strimwidth((string) $t['name'], 0, 120, '…')) ?></a>
          <div class="small muted">
            <?php if ($t['route'] !== null): ?><span class="route-method"><?= e((string) $t['method']) ?></span><code><?= e((string) $t['route']) ?></code><?php else: ?><?= e(ucfirst((string) $t['kind'])) ?><?php endif; ?>
            <?php if ($t['http_status'] !== null): ?> · <?= (int) $t['http_status'] ?><?php endif; ?>
            <?php if ($t['error_message'] !== null || $t['error_type'] !== null): ?> · <span class="text-danger"><?= e(mb_strimwidth(trim(($t['error_type'] ? $t['error_type'] . ': ' : '') . $t['error_message']), 0, 140, '…')) ?></span><?php endif; ?>
          </div>
        </td>
        <td class="nowrap">
          <svg class="dur-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="0" width="<?= max(1, round((int) $t['duration_ms'] / $maxMs * 100, 1)) ?>" height="6" rx="1" class="<?= (int) $t['error'] ? 'wf-err' : ($t['reason'] === 'slow' ? 'wf-slow' : 'wf-ok') ?>"/></svg>
          <span class="small"><?= e($ms((int) $t['duration_ms'])) ?></span>
        </td>
        <td class="right small"><?= number_format((int) $t['span_count']) ?></td>
        <td><?= $reasonBadge((string) $t['reason']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php if ($page > 1 || $more): ?>
    <div class="pager">
      <?php if ($page > 1): ?><a class="btn btn-sm" href="<?= e($query(['page' => $page - 1])) ?>">Newer</a><?php endif; ?>
      <?php if ($more): ?><a class="btn btn-sm" href="<?= e($query(['page' => $page + 1])) ?>">Older</a><?php endif; ?>
    </div>
  <?php endif; ?>
  <?php endif; ?>
  <p class="hint">Every trace with an error is kept, and every one taking <?= e($ms((int) $site['tracing_slow_ms'])) ?> or longer; <?= (int) $site['tracing_keep'] ?>% of the rest are kept as a sample of normal behaviour, up to <?= (int) \ManageHost\Core\Config::get('tracing.max_per_site_hour', 200) ?> an hour per server. Traces are kept for <?= (int) \ManageHost\Core\Config::get('tracing.retention_days', 7) ?> days. Times in UTC.</p>
</section>
<?php endif; ?>

<section class="card" id="settings">
  <header class="card-head"><h3><?= icon('trace') ?> OpenTelemetry tracing</h3><?= $on ? status_badge('active', 'On') : status_badge('off', 'Off') ?><?= $pending ? ' ' . status_badge('pending', 'Applying') : '' ?></header>
  <?php if (!$on): ?>
    <p>A trace follows one request (or queue job) through your code: every database query, cache call and outside API it made, how long each took, and where it failed. It shows <em>why</em> a page on the endpoints list is slow, not just that it is.</p>
  <?php endif; ?>
  <?php if ($canEdit): ?>
  <form method="post" action="/sites/<?= $id ?>/traces/settings" class="stack">
    <?= csrf_field() ?>
    <label class="check"><input type="checkbox" name="tracing_enabled" value="1" <?= $on ? 'checked' : '' ?>> <span><strong>Collect traces from this site</strong>: its PHP, queue workers and scheduler are given the OpenTelemetry settings below</span></label>
    <div class="grid-3 tight">
      <label class="field"><span>Record (% of requests)</span><input type="number" name="tracing_sample" min="1" max="100" value="<?= (int) $site['tracing_sample'] ?>"><small class="muted">Measured in the app. 100% unless the site is very busy.</small></label>
      <label class="field"><span>Keep (% of ordinary traces)</span><input type="number" name="tracing_keep" min="0" max="100" value="<?= (int) $site['tracing_keep'] ?>"><small class="muted">Errors and slow traces are always kept.</small></label>
      <label class="field"><span>Slow at (ms)</span><input type="number" name="tracing_slow_ms" min="50" max="600000" step="50" value="<?= (int) $site['tracing_slow_ms'] ?>"><small class="muted">Traces this long or longer are always kept.</small></label>
    </div>
    <div><button class="btn btn-primary btn-sm">Save</button></div>
  </form>
  <?php endif; ?>

  <details class="mt"<?= $on && $summary['last_at'] === null ? ' open' : '' ?>>
    <summary><strong>Setting up the app</strong></summary>
    <div class="stack mt">
      <p>Add the OpenTelemetry SDK, its exporter and the instrumentation for your framework with Composer, commit the lockfile and deploy. ManageHost sets everything else (where to send traces, the site's token, the service name and sampling) in the site's environment, so there's no code to write and nothing to configure. Keep <code>php-http/guzzle7-adapter</code> (or another PSR-18 HTTP client) in every recipe: the exporter sends traces with it, and without one the SDK logs a warning on every request.</p>
      <p class="small muted">Laravel</p>
      <pre class="log-pre small">composer require open-telemetry/sdk open-telemetry/exporter-otlp \
  open-telemetry/opentelemetry-auto-laravel open-telemetry/opentelemetry-auto-pdo \
  open-telemetry/opentelemetry-auto-guzzle php-http/guzzle7-adapter</pre>
      <p class="small muted">Symfony</p>
      <pre class="log-pre small">composer require open-telemetry/sdk open-telemetry/exporter-otlp \
  open-telemetry/opentelemetry-auto-symfony open-telemetry/opentelemetry-auto-pdo \
  open-telemetry/opentelemetry-auto-psr18 php-http/guzzle7-adapter</pre>
      <p class="small muted">WordPress, or any other PHP app</p>
      <pre class="log-pre small">composer require open-telemetry/sdk open-telemetry/exporter-otlp \
  open-telemetry/opentelemetry-auto-wordpress open-telemetry/opentelemetry-auto-pdo \
  php-http/guzzle7-adapter</pre>
      <p class="small">The instrumentation packages need PHP's <code>opentelemetry</code> extension, which ManageHost installs on every server for each PHP version that has it. Without it, the SDK still sends spans you create yourself with its API. Turning tracing on or off, or changing the share recorded, restarts the site's queue workers gracefully.</p>
    </div>
  </details>
</section>
