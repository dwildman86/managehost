<?php /** @var array $site @var string $range @var array $m @var array $endpoints @var array $slow @var array $user */
use ManageHost\Core\Chart;
$t = $m['totals'];
$ranges = ['1h' => 'Last hour', '24h' => '24 hours', '7d' => '7 days', '30d' => '30 days'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Traffic, response times and resources, every minute']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'metrics']) ?>

<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Time range">
    <?php foreach ($ranges as $k => $label): ?>
      <a href="?range=<?= $k ?>" class="seg-link<?= $k === $range ? ' is-on' : '' ?>"<?= $k === $range ? ' aria-current="true"' : '' ?>><span><?= e($label) ?></span></a>
    <?php endforeach; ?>
  </div>
  <span class="muted small">Times in UTC · all servers combined</span>
</div>

<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">Requests</div><div class="stat-value"><?= e(Chart::compact((float) $t['requests'])) ?></div><div class="stat-sub"><?= e($ranges[$range]) ?></div></div>
  <div class="stat-tile"><div class="stat-label">Server errors (5xx)</div><div class="stat-value"><?= $t['error_rate'] === null ? '—' : e(rtrim(rtrim(number_format($t['error_rate'], 2), '0'), '.')) . '%' ?></div><div class="stat-sub">of requests</div></div>
  <div class="stat-tile"><div class="stat-label">Slowest p95</div><div class="stat-value"><?= $t['p95'] === null ? '—' : e(number_format((int) $t['p95'])) . ' ms' ?></div><div class="stat-sub">worst interval</div></div>
  <div class="stat-tile"><div class="stat-label">Bandwidth</div><div class="stat-value"><?= e(format_bytes((int) $t['bytes'])) ?></div><div class="stat-sub">sent to Cloudflare</div></div>
  <div class="stat-tile"><div class="stat-label">Disk</div><div class="stat-value"><?= $t['disk_mb'] === null ? '—' : e(format_bytes((int) $t['disk_mb'] * 1048576)) ?></div><div class="stat-sub">files and releases</div></div>
</div>

<div class="charts-grid">
  <section class="card"><?= Chart::line($m['times'], [['name' => 'Requests', 'values' => $m['rpm']]], ['title' => 'Requests per minute', 'decimals' => 1]) ?></section>
  <section class="card"><?= Chart::line($m['times'], [['name' => 'p95', 'values' => $m['p95']], ['name' => 'p50', 'values' => $m['p50']]], ['title' => 'Response time', 'unit' => ' ms']) ?></section>
  <section class="card"><?= Chart::line($m['times'], [['name' => '5xx', 'values' => $m['s5xx']], ['name' => '4xx', 'values' => $m['s4xx']]], ['title' => 'Error responses']) ?></section>
  <section class="card"><?= Chart::line($m['times'], [['name' => 'CPU', 'values' => $m['cpu']]], ['title' => 'CPU (% of one core)', 'unit' => '%', 'decimals' => 1]) ?></section>
  <section class="card"><?= Chart::line($m['times'], [['name' => 'Memory', 'values' => $m['rss']]], ['title' => 'Memory in use', 'unit' => ' MB']) ?></section>
</div>
<p class="hint">Response times come from the web server (time to first byte at the origin, excluding Cloudflare). CPU and memory cover every process of the site: PHP, workers, scheduler and Redis.</p>

<?php
$ep = $endpoints;
$ms = static fn (?int $v): string => $v === null ? '—' : ($v >= 10000 ? number_format($v / 1000, 1) . ' s' : number_format($v) . ' ms');
$tracing = !empty($site['tracing_enabled']);
$route = static fn (array $r): string => '<span class="route-method">' . e($r['method']) . '</span><span class="route">' . e($r['route']) . '</span>'
    . ($tracing && $r['route'] !== \ManageHost\Apm\Routes::OTHER ? ' <a class="small link" href="/sites/' . (int) $site['id'] . '/traces?' . e(http_build_query(['route' => $r['route'], 'range' => '7d'])) . '">traces</a>' : '');
?>
<h3 class="mt" id="endpoints">Endpoints</h3>
<?php if ($ep['routes'] === 0): ?>
  <section class="card"><p class="muted">No requests grouped by route in this range yet. Routes are counted from the access log every minute: <code>/product/123</code> and <code>/product/456</code> are both <code>/product/{id}</code>.</p></section>
<?php else: ?>
<div class="endpoints">
  <section class="card">
    <h3>Slowest</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Route</th><th class="right">Requests</th><th class="right">p50</th><th class="right">p95</th><?php if ($ep['has_php_time']): ?><th class="right">In PHP</th><?php endif; ?><th class="right">Share of time</th></tr></thead>
      <tbody>
      <?php foreach ($ep['slowest'] as $r): ?>
        <tr><td><?= $route($r) ?></td><td class="right"><?= e(Chart::compact((float) $r['requests'])) ?></td><td class="right"><?= $ms($r['p50_ms']) ?></td><td class="right"><strong><?= $ms($r['p95_ms']) ?></strong></td><?php if ($ep['has_php_time']): ?><td class="right"><?= $ms($r['php_ms']) ?></td><?php endif; ?><td class="right"><?= e((string) $r['time_share']) ?>%</td></tr>
      <?php endforeach; ?>
      <?php if ($ep['slowest'] === []): ?><tr><td colspan="6" class="muted">No route has had <?= \ManageHost\Apm\Endpoints::MIN_FOR_SLOW ?> requests yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </section>
  <section class="card">
    <h3>Busiest</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Route</th><th class="right">Requests</th><th class="right">Average</th><th class="right">p95</th><th class="right">5xx</th></tr></thead>
      <tbody>
      <?php foreach ($ep['busiest'] as $r): ?>
        <tr><td><?= $route($r) ?></td><td class="right"><strong><?= e(Chart::compact((float) $r['requests'])) ?></strong></td><td class="right"><?= $ms($r['avg_ms']) ?></td><td class="right"><?= $ms($r['p95_ms']) ?></td><td class="right"><?= $r['s5xx'] > 0 ? e((string) $r['error_rate']) . '%' : '—' ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  </section>
  <section class="card">
    <h3>Most server errors</h3>
    <?php if ($ep['failing'] === []): ?>
      <p class="muted">No route answered with a server error (5xx) in this range.</p>
    <?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Route</th><th class="right">5xx</th><th class="right">Of its requests</th><th class="right">Requests</th></tr></thead>
      <tbody>
      <?php foreach ($ep['failing'] as $r): ?>
        <tr><td><?= $route($r) ?></td><td class="right"><strong><?= number_format($r['s5xx']) ?></strong></td><td class="right"><?= e((string) $r['error_rate']) ?>%</td><td class="right"><?= e(Chart::compact((float) $r['requests'])) ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
    <p class="small mt"><a href="/sites/<?= (int) $site['id'] ?>/errors">See the errors behind them</a></p>
    <?php endif; ?>
  </section>
</div>
<p class="hint">Routes group URLs by shape: numbers, IDs, hashes and slugs become <code>{id}</code>, <code>{uuid}</code>, <code>{hash}</code> and <code>{slug}</code>, query strings are left out, and static files are grouped by type. p50 and p95 are estimated from a histogram, so they're accurate to the band they fall in. <?= $ep['has_php_time'] ? '"In PHP" is how long PHP took to answer, on average; the rest of a request\'s time is the web server sending the response. A route slow in PHP but light on CPU is usually waiting: on the database, an outside API, or a free PHP worker.' : 'Time spent in PHP shows here once the servers are updated (it needs the newer log format).' ?></p>
<?php endif; ?>

<h3 class="mt" id="slow-queries">Slow database queries</h3>
<?php if ($slow === []): ?>
  <section class="card"><p class="muted">No query took over a second in this range.</p></section>
<?php else: ?>
  <section class="card">
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Query</th><th class="right">Calls</th><th class="right">Average</th><th class="right">Slowest</th><th class="right">Rows read per call</th><th class="right">Total time</th></tr></thead>
      <tbody>
      <?php foreach ($slow as $q): ?>
        <tr>
          <td><code class="query"><?= e(mb_strimwidth((string) $q['query'], 0, 300, '…')) ?></code><?php if ($q['hint']): ?><div class="small muted"><?= e($q['hint']) ?></div><?php endif; ?></td>
          <td class="right"><?= number_format((int) $q['calls']) ?></td>
          <td class="right"><?= $ms((int) $q['avg_ms']) ?></td>
          <td class="right"><?= $ms((int) $q['max_ms']) ?></td>
          <td class="right"><?= e(Chart::compact((float) $q['examined_per_call'])) ?></td>
          <td class="right"><strong><?= $ms((int) $q['total_ms']) ?></strong></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  </section>
<?php endif; ?>
<p class="hint">Queries that took over a second, from the database server's slow query log, grouped by shape: every value is replaced by <code>?</code>, so no data is stored. Ordered by the total time they cost.</p>
