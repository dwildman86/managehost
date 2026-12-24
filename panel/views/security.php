<?php /** @var array $sections @var array $counts */
$badge = [
    'fail' => ['badge-danger', 'Fix now'],
    'warn' => ['badge-warning', 'Worth fixing'],
    'info' => ['badge-info', 'Consider'],
    'ok' => ['badge-success', 'Good'],
];
?>
<section class="hero">
  <div>
    <h2>Security checkup</h2>
    <p class="muted">The platform's hygiene, worked out from what the panel knows and what each server reports. Fix the red items first. Servers report their own settings with their update check, every six hours. <a class="link" href="/security/edge">Edge security</a> · <a class="link" href="/security/events">Security events</a></p>
  </div>
</section>

<section class="stats">
  <div class="stat"><span class="stat-icon"><?= icon('shield') ?></span><span class="stat-label">Fix now</span><strong><?= (int) $counts['fail'] ?></strong><small>serious gaps</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">Worth fixing</span><strong><?= (int) $counts['warn'] ?></strong><small>weaker than it should be</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('list') ?></span><span class="stat-label">Consider</span><strong><?= (int) $counts['info'] ?></strong><small>extra hardening</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('lock') ?></span><span class="stat-label">Good</span><strong><?= (int) $counts['ok'] ?></strong><small>checks passed</small></div>
</section>

<?php foreach ($sections as $section): ?>
<section class="card mt">
  <header class="card-head"><h3><?= e($section['title']) ?></h3></header>
  <ul class="list checkup">
  <?php
    $order = ['fail' => 0, 'warn' => 1, 'info' => 2, 'ok' => 3];
    $checks = $section['checks'];
    usort($checks, static fn ($a, $b) => $order[$a['status']] <=> $order[$b['status']]);
    foreach ($checks as $c): [$class, $label] = $badge[$c['status']];
  ?>
    <li class="list-row checkup-row" data-check="<?= e($c['key']) ?>">
      <span class="badge <?= $class ?> nowrap"><?= e($label) ?></span>
      <div class="grow">
        <strong><?= $c['link'] ? '<a class="link" href="' . e($c['link']) . '">' . e($c['title']) . '</a>' : e($c['title']) ?></strong>
        <?php if ($c['detail'] !== ''): ?><small class="muted"><?= e($c['detail']) ?></small><?php endif; ?>
        <?php if ($c['items']): ?>
          <small class="checkup-items"><?= e(implode(' · ', array_slice($c['items'], 0, 25))) ?><?= count($c['items']) > 25 ? e(' · and ' . (count($c['items']) - 25) . ' more') : '' ?></small>
        <?php endif; ?>
      </div>
    </li>
  <?php endforeach; ?>
  </ul>
</section>
<?php endforeach; ?>

<?php
$sevBadge = static function (int $n, string $sev): string {
    $class = ['critical' => 'badge-danger', 'high' => 'badge-danger', 'medium' => 'badge-warning', 'low' => 'badge-info'][$sev];
    return $n > 0 ? '<span class="badge ' . $class . '">' . $n . ' ' . $sev . '</span>' : '';
};
?>
<section class="card flush mt" id="scans">
  <div class="toolbar pad">
    <div class="grow">
      <h3>Vulnerability scans</h3>
      <small class="muted">Each server's packages against Ubuntu's security notices, each site's Composer dependencies against the advisory database, and every server's open ports and TLS seen from the control server. Runs every <?= (int) config('security.vuln_scan_days', 30) ?> days; PCI DSS asks for at least every three months, and a rescan after fixing anything critical or high.</small>
    </div>
    <form method="post" action="/security/scans" data-confirm="Scan every server now? It runs in the background at low priority."><?= csrf_field() ?><button class="btn btn-primary"><?= icon('shield') ?> Scan now</button></form>
  </div>
  <div class="table-wrap">
  <table class="table">
    <thead><tr><th>Scan</th><th>Started</th><th>Trigger</th><th>Status</th><th>Findings</th></tr></thead>
    <tbody>
    <?php foreach ($scans as $s): ?>
      <tr>
        <td><a class="link" href="/security/scans/<?= (int) $s['id'] ?>">#<?= (int) $s['id'] ?></a></td>
        <td class="small" title="<?= e($s['started_at']) ?> UTC"><?= e(time_ago($s['started_at'])) ?></td>
        <td><span class="chip"><?= e($s['trigger_type']) ?></span></td>
        <td><?= status_badge($s['status']) ?><?= $s['error'] ? '<small class="text-warning block truncate" title="' . e($s['error']) . '">' . e($s['error']) . '</small>' : '' ?></td>
        <td><?php if ($s['status'] === 'done'): $any = (int) $s['critical'] + (int) $s['high'] + (int) $s['medium'] + (int) $s['low']; ?>
          <?= $any ? $sevBadge((int) $s['critical'], 'critical') . ' ' . $sevBadge((int) $s['high'], 'high') . ' ' . $sevBadge((int) $s['medium'], 'medium') . ' ' . $sevBadge((int) $s['low'], 'low') : '<span class="badge badge-success">clean</span>' ?>
        <?php else: ?><span class="muted">—</span><?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$scans): ?><tr><td colspan="5" class="center muted">No scans yet.</td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
</section>

<?php $cisScans = $cis['scans'] ?? []; $cisHosts = $cis['hosts'] ?? []; ?>
<section class="card flush mt" id="cis">
  <div class="toolbar pad">
    <div class="grow">
      <h3>CIS benchmark</h3>
      <small class="muted">Each server against the <?= e(\ManageHost\Security\CisScan::BENCHMARK) ?>. Read-only: it measures and changes nothing. Runs every <?= (int) config('security.cis_scan_days', 7) ?> days; a rule that starts failing shows in the log review.</small>
    </div>
    <form method="post" action="/security/cis" data-confirm="Measure every server against the CIS benchmark now? It runs at idle priority and changes nothing."><?= csrf_field() ?><button class="btn btn-primary"><?= icon('shield') ?> Scan now</button></form>
  </div>
  <div class="table-wrap">
  <table class="table">
    <thead><tr><th>Server</th><th>Score</th><th>Failing</th><th>Since the scan before</th><th>Measured</th></tr></thead>
    <tbody>
    <?php foreach ($cisHosts as $h): ?>
      <tr>
        <td><?= e($h['name']) ?><?= $h['os'] ? '<small class="muted block">' . e($h['os']) . '</small>' : '' ?></td>
        <?php if ($h['status'] === 'done'): ?>
          <td><strong><?= $h['score'] !== null ? e(rtrim(rtrim(number_format((float) $h['score'], 1), '0'), '.')) . '%' : '–' ?></strong><small class="muted block"><?= (int) $h['passed'] ?> of <?= (int) $h['passed'] + (int) $h['failed'] ?> pass</small></td>
          <td><?= (int) $h['failed'] ?></td>
          <td class="small"><?php if ($h['new_failures'] === null): ?><span class="muted">baseline</span><?php else: ?>
            <?= (int) $h['new_failures'] ? '<span class="badge badge-warning">' . (int) $h['new_failures'] . ' new</span> ' : '' ?><?= (int) $h['fixed'] ? '<span class="badge badge-success">' . (int) $h['fixed'] . ' fixed</span>' : '' ?><?= !(int) $h['new_failures'] && !(int) $h['fixed'] ? '<span class="muted">no change</span>' : '' ?>
          <?php endif; ?></td>
        <?php else: ?>
          <td colspan="3"><?= status_badge($h['status']) ?><?= $h['detail'] ? '<small class="text-warning block truncate" title="' . e($h['detail']) . '">' . e($h['detail']) . '</small>' : '' ?></td>
        <?php endif; ?>
        <td class="small"><a class="link" href="/security/cis/<?= (int) $h['scan_id'] ?>">#<?= (int) $h['scan_id'] ?></a> <span class="muted" title="<?= e((string) $h['finished_at']) ?> UTC"><?= $h['finished_at'] ? e(time_ago($h['finished_at'])) : '' ?></span></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$cisHosts): ?><tr><td colspan="5" class="center muted">Not measured yet. Scan now for the baseline.</td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
  <?php if ($cisScans): ?>
  <div class="toolbar pad"><small class="muted">Scans: <?php foreach ($cisScans as $c): ?><a class="link" href="/security/cis/<?= (int) $c['id'] ?>">#<?= (int) $c['id'] ?></a> <?= e(time_ago($c['started_at'])) ?><?= $c['status'] === 'running' ? ' (running)' : '' ?>&nbsp; <?php endforeach; ?></small></div>
  <?php endif; ?>
</section>
