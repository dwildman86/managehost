<?php /** @var array $report @var array $r @var bool $admin */
use ManageHost\Core\Chart;
use ManageHost\Reports\ValueReport;
$t = $r['totals'];
$stopped = (int) $t['edge_blocked'] + (int) $t['edge_challenged'] + (int) $t['waf_blocked'];
$brand = (string) config('app.name', 'ManageHost');
?>
<div class="toolbar no-print">
  <a class="link" href="/reports"><?= icon('list') ?> All reports</a>
  <button class="btn" type="button" data-print><?= icon('download') ?> Print or save as PDF</button>
</div>

<article class="report">
  <header class="report-head">
    <div class="muted small"><?= e($brand) ?> · monthly report</div>
    <h2>Your sites in <?= e($r['label']) ?></h2>
    <div class="muted"><?= e($r['account']['name']) ?> · <?= (int) $t['sites'] ?> <?= (int) $t['sites'] === 1 ? 'site' : 'sites' ?></div>
  </header>

  <div class="stat-tiles">
    <div class="stat-tile"><div class="stat-label">Threats stopped</div><div class="stat-value"><?= e(Chart::compact((float) $stopped)) ?></div><div class="stat-sub">before reaching your sites</div></div>
    <div class="stat-tile"><div class="stat-label">Requests served</div><div class="stat-value"><?= e(Chart::compact((float) $t['requests'])) ?></div><div class="stat-sub"><?= $t['p50_ms'] !== null ? 'typically in ' . number_format((int) $t['p50_ms']) . ' ms' : 'across your sites' ?></div></div>
    <div class="stat-tile"><div class="stat-label">Backups</div><div class="stat-value"><?= number_format((int) $t['backups']) ?></div><div class="stat-sub"><?= (int) $t['backups_failed'] ? number_format((int) $t['backups_failed']) . ' needed a retry' : 'encrypted, off-server' ?></div></div>
    <?php if ((int) $t['packages'] > 0): ?>
    <div class="stat-tile"><div class="stat-label">Updates installed</div><div class="stat-value"><?= number_format((int) $t['packages']) ?></div><div class="stat-sub">on the servers</div></div>
    <?php else: ?>
    <div class="stat-tile"><div class="stat-label">Sites protected</div><div class="stat-value"><?= (int) $t['sites'] ?></div><div class="stat-sub">around the clock</div></div>
    <?php endif; ?>
  </div>

  <?php if ($r['highlights'] !== []): ?>
  <section class="card">
    <header class="card-head"><h3>This month</h3></header>
    <ul class="report-list"><?php foreach ($r['highlights'] as $line): ?><li><?= e($line) ?></li><?php endforeach; ?></ul>
  </section>
  <?php endif; ?>

  <?php foreach ($r['sites'] as $s): ?>
  <section class="card mt report-site">
    <header class="card-head"><h3><?= icon('globe') ?> <?= e($s['domain']) ?><?php if ($s['staging']): ?> <span class="badge badge-neutral">staging</span><?php endif; ?></h3></header>
    <ul class="report-list"><?php foreach (ValueReport::siteLines($s) as $line): ?><li><?= e($line) ?></li><?php endforeach; ?></ul>
    <details class="report-protections" open>
      <summary class="small muted">Always on for this site</summary>
      <ul class="report-list small"><?php foreach ($s['protections'] as $p): ?><li><?= e($p) ?></li><?php endforeach; ?></ul>
    </details>
  </section>
  <?php endforeach; ?>

  <section class="card mt">
    <header class="card-head"><h3>Across the platform</h3></header>
    <ul class="report-list">
      <?php if ((int) $t['blocklist'] > 0): ?><li><?= number_format((int) $t['blocklist']) ?> known attacking addresses are blocked on every site at once.</li><?php endif; ?>
      <?php if ((int) $t['patch_runs'] > 0): ?><li>The servers running your sites were updated <?= (int) $t['patch_runs'] ?> <?= (int) $t['patch_runs'] === 1 ? 'time' : 'times' ?>, one at a time so the sites stayed up.</li><?php endif; ?>
      <?php if ((int) $t['vuln_scans'] > 0): ?><li><?= (int) $t['vuln_scans'] ?> full vulnerability <?= (int) $t['vuln_scans'] === 1 ? 'scan' : 'scans' ?> of the servers and sites.</li><?php endif; ?>
      <li>Files, logins and running programs are watched around the clock; anything unusual reaches an engineer straight away.</li>
    </ul>
  </section>

  <p class="hint">Made <?= e($report['created_at']) ?> UTC. Cloudflare samples the events of busy sites, so attack figures are estimates. You can forward this report to anyone it concerns.</p>
</article>
