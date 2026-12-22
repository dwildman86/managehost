<?php
/** @var array $report */
$t = $report['thresholds'] ?? ['bounce' => 0.05, 'complaint' => 0.003];
$pct = static fn (float $x): string => rtrim(rtrim(number_format($x * 100, 2), '0'), '.') . '%';
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/deliverability']) ?>
<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Sending, last 30 days</h3></header>
  <p class="small muted">Mailbox providers start refusing everyone's mail when bounces pass <?= $pct((float) $t['bounce']) ?> or complaints pass <?= $pct((float) $t['complaint']) ?>. Accounts over either are paused automatically.</p>
  <dl class="kv"><dt>Sent</dt><dd><?= number_format((int) ($report['total']['sent'] ?? 0)) ?></dd><dt>Bounces</dt><dd><?= number_format((int) ($report['total']['bounces'] ?? 0)) ?></dd><dt>Complaints</dt><dd><?= number_format((int) ($report['total']['complaints'] ?? 0)) ?></dd></dl>
</section>
<section class="card flush">
  <header class="card-head pad"><h3>By account</h3></header>
  <?php if (empty($report['accounts'])): ?><div class="empty small"><p>Nothing sent.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Account</th><th>Sent</th><th>Bounces</th><th>Complaints</th><th></th></tr></thead>
    <tbody><?php foreach ($report['accounts'] as $a): ?>
      <tr><td><a class="link" href="/admin/email/accounts/<?= e($a['id']) ?>"><?= e($a['name']) ?></a></td><td><?= number_format((int) $a['sent']) ?></td>
        <td><?= (int) $a['bounces'] ?> <small class="muted"><?= $pct((float) $a['bounce_rate']) ?></small></td><td><?= (int) $a['complaints'] ?> <small class="muted"><?= $pct((float) $a['complaint_rate']) ?></small></td>
        <td><?= !empty($a['warning']) ? status_badge('suspended', 'Over the line') : '' ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
<section class="card flush">
  <header class="card-head pad"><h3>Receiving: webhook deliveries</h3></header>
  <?php if (empty($report['inbound'])): ?><div class="empty small"><p>Nothing received.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Account</th><th>Delivered</th><th>Failing</th><th>Refused</th></tr></thead>
    <tbody><?php foreach ($report['inbound'] as $a): ?>
      <tr><td><a class="link" href="/admin/email/accounts/<?= e($a['id']) ?>"><?= e($a['name']) ?></a></td><td><?= number_format((int) $a['delivered']) ?></td><td><?= (int) $a['failed'] ? status_badge('failed', (string) (int) $a['failed']) : '0' ?></td><td><?= number_format((int) $a['refused']) ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
