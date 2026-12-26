<?php
/** @var array $node @var array $report @var array $series @var array $totals @var string $range @var ?string $build @var ?array $replacement @var ?array $replacing @var bool $canReplace */
use ManageHost\Core\Chart;
use ManageHost\Edge\EdgeNodes;

$sys = is_array($report['system'] ?? null) ? $report['system'] : null;
$perf = is_array($report['perf'] ?? null) ? $report['perf'] : null;
$online = EdgeNodes::online($node);
$ranges = ['1h' => 'Hour', '24h' => '24 hours', '7d' => '7 days'];
$pct = static fn ($used, $total): string => $total > 0 ? number_format(100 * $used / $total, 0) . '%' : '—';
$uptime = static function (int $s): string {
    $d = intdiv($s, 86400);
    $h = intdiv($s % 86400, 3600);
    return $d > 0 ? "{$d}d {$h}h" : $h . 'h ' . intdiv($s % 3600, 60) . 'm';
};
$version = (string) ($node['version'] ?? '');
$current = $build !== null && $version !== '' && (str_starts_with($build, $version) || str_starts_with($version, $build));
?>
<section class="hero">
  <div>
    <h2><?= icon('server') ?> <?= e($node['name']) ?></h2>
    <p class="muted"><?= $node['ipv4'] !== '' ? '<code>' . e($node['ipv4']) . '</code>' : 'not built yet' ?><?= $node['ipv6'] ? ' · <code>' . e($node['ipv6']) . '</code>' : '' ?>
      <?= $node['provider'] === 'katapult' ? ' · Katapult' . ($node['data_center'] ? ' ' . e((string) $node['data_center']) : '') : '' ?>
      · <?= $node['status'] === 'active' ? status_badge($online ? 'active' : 'error', $online ? 'In service' : 'In service, not heard from') : ($node['status'] === 'paused' ? status_badge('off', 'Out of service') : status_badge($online ? 'pending' : 'off', $online ? 'Connected, not in service' : ucfirst((string) $node['status']))) ?>
      · last heard <?= $node['last_seen_at'] ? e(time_ago($node['last_seen_at'])) : 'never' ?>
      · <a class="link" href="/edge">All edge servers</a></p>
  </div>
</section>

<?php if ($replacing): ?>
  <div class="alert" data-autorefresh="15000">Being replaced by <a class="link" href="/edge/servers/<?= (int) $replacing['id'] ?>"><?= e($replacing['name']) ?></a>: <?= e((string) $replacing['provider_message']) ?>. This one keeps serving until the new one is in service, then leaves DNS and is deleted 15 minutes later.</div>
<?php elseif ($replacement): ?>
  <div class="alert">Replacing <?= e($replacement['name']) ?>, which leaves DNS once this one is in service.</div>
<?php endif; ?>

<section class="stats">
  <div class="stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">CPU</span><strong><?= $sys ? e(number_format((float) $sys['cpu_percent'], 0)) . '%' : '—' ?></strong><small><?= $sys ? 'load ' . e(number_format((float) $sys['load1'], 2)) . ' · ' . (int) $sys['cpus'] . ' cores' : 'not reported' ?></small></div>
  <div class="stat"><span class="stat-icon"><?= icon('database') ?></span><span class="stat-label">Memory</span><strong><?= $sys ? $pct($sys['mem_total'] - $sys['mem_available'], $sys['mem_total']) : '—' ?></strong><small><?= $sys ? e(format_bytes((int) $sys['mem_total'])) . ' in all' : '' ?></small></div>
  <div class="stat"><span class="stat-icon"><?= icon('server') ?></span><span class="stat-label">Disk</span><strong><?= $sys ? $pct($sys['disk_total'] - $sys['disk_free'], $sys['disk_total']) : '—' ?></strong><small><?= $sys ? e(format_bytes((int) $sys['disk_free'])) . ' free' : '' ?></small></div>
  <div class="stat"><span class="stat-icon"><?= icon('globe') ?></span><span class="stat-label">Origins answer in</span><strong><?= $perf && $perf['responses'] > 0 ? e(number_format((float) $perf['p50_ms'], 0)) . ' ms' : '—' ?></strong><small><?= $perf && $perf['responses'] > 0 ? 'p95 ' . e(number_format((float) $perf['p95_ms'], 0)) . ' ms, last 30 s' : 'no traffic in the last 30 s' ?></small></div>
  <div class="stat"><span class="stat-icon"><?= icon('shield') ?></span><span class="stat-label">Requests · <?= e($ranges[$range]) ?></span><strong><?= e(Chart::compact((float) $totals['requests'])) ?></strong><small><?= e(Chart::compact((float) $totals['stopped'])) ?> stopped · <?= e(Chart::compact((float) $totals['errors'])) ?> origin errors</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('refresh') ?></span><span class="stat-label">Up for</span><strong class="small-strong"><?= $sys ? e($uptime((int) $sys['uptime_seconds'])) : '—' ?></strong><small><?= $sys ? e((string) $sys['os']) : '' ?></small></div>
</section>
<?php if (!$sys): ?>
  <p class="muted small">This edge's build doesn't report its health yet. Replace it with a fresh build (below) to see CPU, memory, disk, network and pending updates here.</p>
<?php endif; ?>

<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Time range">
    <?php foreach ($ranges as $k => $label): ?>
      <a href="?range=<?= $k ?>" class="seg-link<?= $k === $range ? ' is-on' : '' ?>"<?= $k === $range ? ' aria-current="true"' : '' ?>><span><?= e($label) ?></span></a>
    <?php endforeach; ?>
  </div>
</div>
<div class="grid-2">
  <section class="card"><?= Chart::line($series['times'], [['name' => 'Requests/s', 'values' => $series['rps']], ['name' => 'Stopped/s', 'values' => $series['stopped']]], ['title' => 'Requests per second', 'decimals' => 1]) ?></section>
  <section class="card"><?= Chart::line($series['times'], [['name' => 'p50', 'values' => $series['p50']], ['name' => 'p95', 'values' => $series['p95']]], ['title' => 'Origin response time', 'unit' => ' ms']) ?></section>
  <section class="card"><?= Chart::line($series['times'], [['name' => 'CPU', 'values' => $series['cpu']], ['name' => 'Memory', 'values' => $series['mem']]], ['title' => 'CPU and memory', 'unit' => '%']) ?></section>
  <section class="card"><?= Chart::line($series['times'], [['name' => 'In', 'values' => $series['rx']], ['name' => 'Out', 'values' => $series['tx']]], ['title' => 'Network', 'unit' => ' Mbit/s', 'decimals' => 1]) ?></section>
</div>

<section class="card mt">
  <header class="card-head"><h3><?= icon('download') ?> Updates</h3></header>
  <div class="table-wrap"><table class="table"><tbody>
    <tr><th>WILDYE Firewall</th>
      <td><code><?= e($version ?: 'unknown') ?></code>
        <?php if ($build === null): ?><span class="muted small">· no build on the control server to compare with</span>
        <?php elseif ($current): ?> <?= status_badge('active', 'Up to date') ?>
        <?php else: ?> <?= status_badge('pending', 'Update available') ?> <span class="muted small">newest build <code><?= e($build) ?></code>. Edges take a new build by being replaced.</span><?php endif; ?></td></tr>
    <tr><th>Operating system</th><td><?= $sys ? e((string) $sys['os']) . ' · kernel <code>' . e((string) $sys['kernel']) . '</code>' : '<span class="muted">not reported</span>' ?></td></tr>
    <tr><th>Packages</th><td><?php if (!$sys): ?><span class="muted">not reported</span>
      <?php elseif ((int) $sys['updates'] < 0): ?><span class="muted">checking (each hour)</span>
      <?php elseif ((int) $sys['updates'] === 0): ?><?= status_badge('active', 'Up to date') ?>
      <?php else: ?><?= status_badge((int) $sys['security_updates'] > 0 ? 'error' : 'pending', (int) $sys['updates'] . ' waiting' . ((int) $sys['security_updates'] > 0 ? ', ' . (int) $sys['security_updates'] . ' security' : '')) ?>
        <?php if (!empty($sys['update_packages'])): ?><details><summary class="small muted">Packages</summary><small class="mono"><?= e(implode(', ', (array) $sys['update_packages'])) ?></small></details><?php endif; ?>
      <?php endif; ?>
      <?php if ($sys): ?><div class="small muted">Security fixes install by themselves each day. Checked <?= !empty($sys['updates_checked']) ? e(time_ago(str_replace(['T', 'Z'], [' ', ''], (string) $sys['updates_checked']))) : 'not yet' ?>.</div><?php endif; ?></td></tr>
    <tr><th>Restart</th><td><?= $sys ? ($sys['reboot_required'] ? status_badge('pending', 'Needed') . ' <span class="muted small">an update (often the kernel) takes effect after a restart. Replacing the edge does it without a gap.</span>' : status_badge('active', 'Not needed')) : '<span class="muted">not reported</span>' ?></td></tr>
  </tbody></table></div>
  <?php if ($canReplace): ?>
    <form method="post" action="/edge/servers/<?= (int) $node['id'] ?>/replace" class="pad" data-confirm="Replace <?= e($node['name']) ?> with a fresh build? A new edge is built in <?= e((string) $node['data_center']) ?> with the newest firewall and an up-to-date system. Once it's in service, <?= e($node['name']) ?> leaves DNS, and its server is deleted 15 minutes later. Sites keep being served throughout."><?= csrf_field() ?>
      <button class="btn btn-sm"><?= icon('refresh') ?> Replace with a fresh build</button>
      <span class="muted small">Takes about 5 minutes. One edge is replaced at a time.</span>
    </form>
  <?php endif; ?>
</section>
