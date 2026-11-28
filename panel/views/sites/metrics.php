<?php /** @var array $site @var string $range @var array $m @var array $user */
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
