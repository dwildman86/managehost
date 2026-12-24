<?php /** @var array $scan @var array $hosts @var array $rules */
use ManageHost\Security\CisScan;
$sevClass = ['high' => 'badge-danger', 'medium' => 'badge-warning', 'low' => 'badge-info', 'unknown' => 'badge-neutral'];
$pct = static fn ($v) => $v === null ? '–' : rtrim(rtrim(number_format((float) $v, 1), '0'), '.') . '%';
$byPhase = [];
foreach ($rules as $r) {
    $byPhase[$r['phase']][] = $r;
}
?>
<section class="hero">
  <div>
    <h2>CIS benchmark scan #<?= (int) $scan['id'] ?></h2>
    <p class="muted"><?= e(CisScan::BENCHMARK) ?>. Started <?= e($scan['started_at']) ?> UTC<?= $scan['started_by'] ? ' by ' . e($scan['started_by']) : ' (' . e($scan['trigger_type']) . ')' ?><?= $scan['finished_at'] ? ', finished ' . e($scan['finished_at']) . ' UTC' : '' ?>. <a class="link" href="/security#cis">All servers</a></p>
  </div>
  <?php if ($rules): ?><a class="btn" href="/security/cis/<?= (int) $scan['id'] ?>/csv"><?= icon('download') ?> Working list (CSV)</a><?php endif; ?>
</section>

<?php if ($scan['status'] === 'running'): ?>
  <div class="alert alert-info">Still running. Each server measures itself at idle priority, about a minute each. Reload in a few minutes.</div>
<?php elseif ($scan['error']): ?>
  <div class="alert alert-warning">Not every server could be measured: <?= e($scan['error']) ?></div>
<?php endif; ?>

<section class="card flush">
  <div class="table-wrap">
  <table class="table">
    <thead><tr><th>Server</th><th>Score</th><th>Pass</th><th>Fail</th><th>Since the scan before</th><th>Notes</th></tr></thead>
    <tbody>
    <?php foreach ($hosts as $h): ?>
      <tr>
        <td><?= e($h['name']) ?><?= $h['os'] ? '<small class="muted block">' . e($h['os']) . '</small>' : '' ?></td>
        <?php if ($h['status'] === 'done'): ?>
          <td><strong><?= e($pct($h['score'])) ?></strong></td>
          <td><?= (int) $h['passed'] ?></td>
          <td><?= (int) $h['failed'] ?><?= (int) $h['other'] ? '<small class="muted block">' . (int) $h['other'] . ' not checked</small>' : '' ?></td>
          <td class="small"><?php if ($h['new_failures'] === null): ?><span class="muted">baseline</span><?php else: ?><?= (int) $h['new_failures'] ?> new, <?= (int) $h['fixed'] ?> fixed<?php endif; ?></td>
        <?php else: ?>
          <td colspan="4"><?= status_badge($h['status']) ?></td>
        <?php endif; ?>
        <td class="small muted"><?= e((string) $h['detail']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  </div>
</section>

<?php if ($rules): ?>
<section class="card flush mt">
  <div class="toolbar pad">
    <div class="grow"><h3>Working list</h3><small class="muted">Each failing rule once, with the servers it fails on and the phase of the hardening plan that fixes it. Rules marked as expected exceptions are recorded with their reason rather than changed; those marked "check or decide first" need a look before anything is changed.</small></div>
    <input type="search" class="search" placeholder="Filter rules…" data-filter="#cis-table">
  </div>
  <div class="table-wrap">
  <table class="table" id="cis-table">
    <thead><tr><th>Section</th><th>Rule</th><th>Servers</th><th>Phase</th></tr></thead>
    <tbody>
    <?php foreach ($byPhase as $phase => $list): ?>
      <?php foreach ($list as $r): ?>
      <tr>
        <td class="mono small nowrap"><?= e($r['cis_ref'] ?? '–') ?></td>
        <td><?= e($r['title']) ?> <span class="badge <?= $sevClass[$r['severity']] ?? 'badge-neutral' ?>"><?= e($r['severity']) ?></span><?= $r['result'] !== 'fail' ? ' <span class="chip">' . e($r['result']) . '</span>' : '' ?>
          <small class="muted block mono"><?= e($r['rule']) ?></small>
          <?= $r['exception'] ? '<small class="block muted">Expected exception: ' . e($r['exception']) . '</small>' : '' ?>
          <?= $r['decision'] ? '<small class="block text-warning">Check or decide first: ' . e($r['decision']) . '</small>' : '' ?></td>
        <td class="small"><?= e(implode(', ', $r['servers'])) ?></td>
        <td class="small nowrap"><?= e(CisScan::PHASES[$phase]) ?></td>
      </tr>
      <?php endforeach; ?>
    <?php endforeach; ?>
    </tbody>
  </table>
  </div>
</section>
<?php elseif ($scan['status'] === 'done'): ?>
  <p class="muted mt">No failing rules.</p>
<?php endif; ?>
