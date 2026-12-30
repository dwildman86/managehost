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

<section class="card mt" id="agent">
  <header class="card-head"><h3><?= icon('server') ?> ManageHost agent</h3>
    <?php if ($agent && $agent['status'] === 'active'): ?><?= status_badge('active', 'Reporting') ?><?php elseif ($agent && $agent['provider_state'] === 'enrolling'): ?><?= status_badge('pending', 'Waiting to be installed') ?><?php elseif ($agent): ?><?= status_badge('failed', ucfirst((string) $agent['status'])) ?><?php else: ?><?= status_badge('neutral', 'Not installed') ?><?php endif; ?>
  </header>
  <?php if ($agent && $agent['status'] !== 'pending'):
      $es = json_decode((string) ($agent['edge_status'] ?? ''), true) ?: [];
      $auto = (array) ($es['auto_updates'] ?? []); ?>
    <dl class="kv">
      <dt>Server</dt><dd><a href="/servers/<?= (int) $agent['id'] ?>"><?= e((string) $agent['name']) ?></a> · agent <?= e((string) ($agent['agent_version'] ?? '?')) ?> · last heard <?= e(time_ago($agent['last_seen_at'])) ?></dd>
      <dt>Security updates</dt><dd><?= isset($auto['on']) ? ($auto['on'] ? status_badge('active', 'Install by themselves') : status_badge('failed', 'Off')) : '' ?>
        <?= !empty($auto['last_run']) ? '<small class="muted">last run ' . e(time_ago($auto['last_run'])) . '</small>' : '' ?>
        <small class="muted block"><?= (int) $agent['security_updates'] ?> security / <?= (int) $agent['pending_updates'] ?> updates waiting<?= (int) $agent['reboot_required'] ? ' · <strong>restart needed</strong> (use Restart under Updates: it goes out of DNS first)' : '' ?></small></dd>
      <dt>Services</dt><dd><?php foreach ((array) ($es['services'] ?? []) as $unit => $state): ?><span class="badge <?= $state === 'active' ? 'badge-success' : 'badge-danger' ?>"><?= e((string) $unit) ?></span> <?php endforeach; ?></dd>
    </dl>
    <p class="hint">Logs, OS updates (Servers → <?= e((string) $agent['name']) ?>) and administrators' logins come through the agent. It never restarts the edge program by itself.</p>
  <?php else: ?>
    <p>The agent adds this edge to Servers: health, its logs, OS updates from the panel, administrators' logins, and a check that security updates install by themselves. It's added in place: the edge keeps serving, nothing is rebuilt.</p>
    <p>On the control server, as root, run:</p>
    <pre class="code">sudo mh edge agent <?= e((string) $node['name']) ?></pre>
    <p class="hint">It prints one command to run on this edge. That command works once, only from this edge's address, for 24 hours<?= $agent && $agent['enrol_expires_at'] ? ' (this one until ' . e((string) $agent['enrol_expires_at']) . ' UTC)' : '' ?>.</p>
  <?php endif; ?>
</section>

<section class="card mt">
  <header class="card-head"><h3><?= icon('download') ?> Updates</h3></header>
  <div class="table-wrap"><table class="table"><tbody>
    <tr><th>WILDYE Firewall</th>
      <td><code><?= e($version ?: 'unknown') ?></code>
        <?php if ($build === null): ?><span class="muted small">· no build on the control server to compare with</span>
        <?php elseif ($current): ?> <?= status_badge('active', 'Up to date') ?>
        <?php else: ?> <?= status_badge('pending', 'Update available') ?> <span class="muted small">newest build <code><?= e($build) ?></code>. <?= $updateBlocked === null ? 'Update it in place below.' : 'Edges on this build take a new one by being replaced once.' ?></span><?php endif; ?></td></tr>
    <tr><th>Operating system</th><td><?= $sys ? e((string) $sys['os']) . ' · kernel <code>' . e((string) $sys['kernel']) . '</code>' : '<span class="muted">not reported</span>' ?></td></tr>
    <tr><th>Packages</th><td><?php if (!$sys): ?><span class="muted">not reported</span>
      <?php elseif ((int) $sys['updates'] < 0): ?><span class="muted">checking (each hour)</span>
      <?php elseif ((int) $sys['updates'] === 0): ?><?= status_badge('active', 'Up to date') ?>
      <?php else: ?><?= status_badge((int) $sys['security_updates'] > 0 ? 'error' : 'pending', (int) $sys['updates'] . ' waiting' . ((int) $sys['security_updates'] > 0 ? ', ' . (int) $sys['security_updates'] . ' security' : '')) ?>
        <?php if (!empty($sys['update_packages'])): ?><details><summary class="small muted">Packages</summary><small class="mono"><?= e(implode(', ', (array) $sys['update_packages'])) ?></small></details><?php endif; ?>
      <?php endif; ?>
      <?php if ($sys): ?><div class="small muted">Security fixes install by themselves each day. Checked <?= !empty($sys['updates_checked']) ? e(time_ago(str_replace(['T', 'Z'], [' ', ''], (string) $sys['updates_checked']))) : 'not yet' ?>.</div><?php endif; ?></td></tr>
    <tr><th>Restart</th><td><?= $sys ? ($sys['reboot_required'] ? status_badge('pending', 'Needed') . ' <span class="muted small">an update (often the kernel) takes effect after a restart. Restarting it below takes it out of DNS first, so there\'s no gap.</span>' : status_badge('active', 'Not needed')) : '<span class="muted">not reported</span>' ?></td></tr>
    <?php if (!empty($node['update_state']) || !empty($node['update_message'])): ?>
    <tr><th>Update in place</th><td>
      <?= match ((string) $node['update_state']) {
          'queued' => status_badge('pending', 'Waiting its turn'),
          'draining' => status_badge('pending', 'Out of DNS'),
          'updating' => status_badge('pending', 'Updating'),
          'checking' => status_badge('pending', 'Checking'),
          'failed' => status_badge('error', 'Failed'),
          default => status_badge('active', 'Done'),
      } ?>
      <span class="small"><?= e((string) $node['update_message']) ?></span>
      <?php if (empty($node['update_state']) && !empty($node['update_done_at'])): ?><span class="muted small">· <?= e(time_ago((string) $node['update_done_at'])) ?></span><?php endif; ?>
      <?php if (in_array($node['update_state'], ['queued', 'failed'], true)): ?>
        <form method="post" action="/edge/servers/<?= (int) $node['id'] ?>/update/cancel" class="inline"><?= csrf_field() ?><button class="btn btn-sm btn-ghost"><?= $node['update_state'] === 'failed' ? 'Clear' : 'Cancel' ?></button></form>
      <?php endif; ?>
    </td></tr>
    <?php endif; ?>
  </tbody></table></div>
  <?php if ($updateBlocked === null): ?>
    <div class="pad row gap">
      <?php if (!$current && $build !== null): ?>
        <form method="post" action="/edge/servers/<?= (int) $node['id'] ?>/update" data-confirm="Update <?= e($node['name']) ?> to <?= e($build) ?> in place? It leaves DNS, waits <?= (int) ceil($updateSettings['drain_seconds'] / 60) ?> minutes for visitors to move to the other edges, installs the build (it checks our signature first, and goes back to the old build if the new one doesn't stay up), and comes back once sites answer through it. Its addresses don't change."><?= csrf_field() ?><input type="hidden" name="reboot" value="0">
          <button class="btn btn-sm btn-primary"><?= icon('download') ?> Update in place</button>
        </form>
      <?php endif; ?>
      <form method="post" action="/edge/servers/<?= (int) $node['id'] ?>/update" data-confirm="Restart <?= e($node['name']) ?><?= !$current && $build !== null ? ' (after installing ' . e($build) . ')' : '' ?>? It leaves DNS first and comes back once sites answer through it. Its addresses don't change."><?= csrf_field() ?><input type="hidden" name="reboot" value="1">
        <button class="btn btn-sm"><?= icon('refresh') ?> <?= !$current && $build !== null ? 'Update and restart' : 'Restart the server' ?></button>
      </form>
      <span class="muted small">One edge at a time, and only while another serves. About <?= (int) ceil($updateSettings['drain_seconds'] / 60) + 2 ?> minutes.<?= $updateSettings['auto'] ? ' Automatic updates are on: edges take new builds and restarts by themselves.' : '' ?></span>
    </div>
  <?php elseif (!in_array($node['update_state'], \ManageHost\Edge\EdgeUpdates::ACTIVE, true) && $node['status'] === 'active'): ?>
    <p class="pad muted small"><?= e($updateBlocked) ?></p>
  <?php endif; ?>
  <?php if ($canReplace): ?>
    <form method="post" action="/edge/servers/<?= (int) $node['id'] ?>/replace" class="pad" data-confirm="Replace <?= e($node['name']) ?> with a fresh build? A new edge is built in <?= e((string) $node['data_center']) ?> with the newest firewall and an up-to-date system. Once it's in service, <?= e($node['name']) ?> leaves DNS, and its server is deleted 15 minutes later. Sites keep being served throughout."><?= csrf_field() ?>
      <button class="btn btn-sm"><?= icon('refresh') ?> Replace with a fresh build</button>
      <span class="muted small">Takes about 5 minutes. One edge is replaced at a time.</span>
    </form>
  <?php endif; ?>
</section>
