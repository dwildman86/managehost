<?php /** @var array $scan @var array $findings @var array $hosts @var int $fixed @var ?int $previous */
$sevClass = ['critical' => 'badge-danger', 'high' => 'badge-danger', 'medium' => 'badge-warning', 'low' => 'badge-info'];
$kinds = ['package' => 'Package', 'dependency' => 'Dependency', 'network' => 'Network'];
?>
<section class="hero">
  <div>
    <h2>Vulnerability scan #<?= (int) $scan['id'] ?></h2>
    <p class="muted">Started <?= e($scan['started_at']) ?> UTC<?= $scan['started_by'] ? ' by ' . e($scan['started_by']) : ' (' . e($scan['trigger_type']) . ')' ?><?= $scan['finished_at'] ? ', finished ' . e($scan['finished_at']) . ' UTC' : '' ?>. <a class="link" href="/security#scans">All scans</a></p>
  </div>
</section>

<?php if ($scan['status'] === 'running'): ?>
  <div class="alert alert-info">Still running. Each server checks its packages and sites, then the control server scans the network. Reload in a few minutes.</div>
<?php elseif ($scan['error']): ?>
  <div class="alert alert-warning">Not everything could be scanned: <?= e($scan['error']) ?></div>
<?php endif; ?>

<section class="stats">
<?php foreach (['critical' => 'fix now', 'high' => 'fix, then rescan', 'medium' => 'fix in normal work', 'low' => 'when convenient'] as $sev => $hint): ?>
  <div class="stat"><span class="stat-icon"><?= icon('shield') ?></span><span class="stat-label"><?= ucfirst($sev) ?></span><strong><?= (int) $scan[$sev] ?></strong><small><?= $hint ?></small></div>
<?php endforeach; ?>
</section>
<?php if ($previous !== null && $scan['status'] === 'done'): ?>
  <p class="muted small"><?= $fixed ?> finding(s) from <a class="link" href="/security/scans/<?= (int) $previous ?>">scan #<?= (int) $previous ?></a> are gone in this one.</p>
<?php endif; ?>

<section class="card flush mt">
  <div class="toolbar pad"><input type="search" class="search" placeholder="Filter findings…" data-filter="#findings-table"></div>
  <div class="table-wrap">
  <table class="table" id="findings-table">
    <thead><tr><th>Severity</th><th>Where</th><th>Finding</th><th>Fix</th></tr></thead>
    <tbody>
    <?php foreach ($findings as $f): ?>
      <tr>
        <td class="nowrap"><span class="badge <?= $sevClass[$f['severity']] ?>"><?= e($f['severity']) ?></span><?= $f['cvss'] !== null ? '<small class="muted block">CVSS ' . e($f['cvss']) . '</small>' : '' ?></td>
        <td class="small"><?= e($f['server_name']) ?><?= $f['domain'] ? '<small class="muted block">' . e($f['domain']) . '</small>' : '' ?><small class="muted block"><?= e($kinds[$f['kind']]) ?></small></td>
        <td><strong class="mono small"><?= e($f['ref']) ?></strong> <?= e($f['title']) ?><?php if ($f['detail']): ?><details><summary class="small muted">Details</summary><small class="muted"><?= e($f['detail']) ?></small></details><?php endif; ?></td>
        <td class="small"><?= e($f['fix'] ?? '') ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$findings): ?><tr><td colspan="4" class="center muted"><?= $scan['status'] === 'done' ? 'Nothing found.' : 'No findings yet.' ?></td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
</section>

<section class="card mt">
  <header class="card-head"><h3>Servers</h3></header>
  <ul class="list">
  <?php foreach ($hosts as $h): ?>
    <li class="list-row"><?= status_badge($h['status']) ?><div class="grow"><strong><?= e($h['name']) ?></strong><?php if ($h['detail']): ?><small class="muted"><?= e($h['detail']) ?></small><?php endif; ?></div></li>
  <?php endforeach; ?>
  </ul>
</section>
