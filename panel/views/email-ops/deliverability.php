<?php
/** @var array $report */
$t = $report['thresholds'] ?? ['bounce' => 0.05, 'complaint' => 0.003];
$pct = static fn (float $x): string => rtrim(rtrim(number_format($x * 100, 2), '0'), '.') . '%';
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/deliverability']) ?>
<?php
$days = (int) ($report['window_days'] ?? 7);
$pause = $report['pause'] ?? null;
$paused = array_values(array_filter($report['accounts'] ?? [], static fn ($a) => !empty($a['sending_paused_at'])));
?>
<?php foreach ($paused as $p): ?>
<div class="alert alert-warning"><strong>Sending paused for <?= e($p['name']) ?></strong><?= !empty($p['sending_paused_reason']) ? ': ' . e((string) $p['sending_paused_reason']) : '' ?>. Receiving carries on.
  <form method="post" action="/admin/email/accounts/<?= e($p['id']) ?>/sending" class="inline-form"><?= csrf_field() ?><input type="hidden" name="paused" value="0"><button class="btn btn-sm">Resume sending</button></form>
  <a class="link" href="/admin/email/accounts/<?= e($p['id']) ?>">Open the account</a></div>
<?php endforeach; ?>
<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Sending, last <?= $days ?> days</h3></header>
  <?php if ($pause): ?>
  <p class="small muted">An account's sending is paused automatically when, over <?= (int) $pause['window_days'] ?> days, bounces reach <?= $pct((float) $pause['bounce']) ?> (at least <?= (int) $pause['min_bounces'] ?>) or complaints reach <?= $pct((float) $pause['complaint']) ?> (at least <?= (int) $pause['min_complaints'] ?>), or when <?= (int) $pause['refused_per_day'] ?> emails in a day are refused by our scanning as spam, phishing or malware. Refused emails are never sent. Mailbox providers start refusing everyone's mail past <?= $pct((float) $t['bounce']) ?> bounces or <?= $pct((float) $t['complaint']) ?> complaints.</p>
  <?php else: ?>
  <p class="small muted">Mailbox providers start refusing everyone's mail when bounces pass <?= $pct((float) $t['bounce']) ?> or complaints pass <?= $pct((float) $t['complaint']) ?>.</p>
  <?php endif; ?>
  <dl class="kv"><dt>Sent</dt><dd><?= number_format((int) ($report['total']['sent'] ?? 0)) ?></dd><dt>Bounces</dt><dd><?= number_format((int) ($report['total']['bounces'] ?? 0)) ?></dd><dt>Complaints</dt><dd><?= number_format((int) ($report['total']['complaints'] ?? 0)) ?></dd><?php if (isset($report['total']['refused'])): ?><dt>Refused before sending</dt><dd><?= number_format((int) $report['total']['refused']) ?></dd><?php endif; ?></dl>
</section>
<section class="card flush">
  <header class="card-head pad"><h3>By account</h3></header>
  <?php if (empty($report['accounts'])): ?><div class="empty small"><p>Nothing sent.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Account</th><th>Sent</th><th>Bounces</th><th>Complaints</th><th>Refused</th><th></th></tr></thead>
    <tbody><?php foreach ($report['accounts'] as $a): ?>
      <tr><td><a class="link" href="/admin/email/accounts/<?= e($a['id']) ?>"><?= e($a['name']) ?></a></td><td><?= number_format((int) $a['sent']) ?></td>
        <td><?= (int) $a['bounces'] ?> <small class="muted"><?= $pct((float) $a['bounce_rate']) ?></small></td><td><?= (int) $a['complaints'] ?> <small class="muted"><?= $pct((float) $a['complaint_rate']) ?></small></td>
        <td><?= (int) ($a['refused'] ?? 0) ?></td>
        <td><?= !empty($a['sending_paused_at']) ? status_badge('suspended', 'Sending paused') : (!empty($a['warning']) ? status_badge('suspended', 'Over the line') : '') ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
<?php if (isset($report['refused'])): ?>
<section class="card flush">
  <header class="card-head pad"><h3>Refused before sending</h3></header>
  <p class="small muted pad">Emails our scanning stopped, with the scanner's reasons. The content isn't kept. If these are your own normal emails, the reasons show what to fix (a missing header, a link on a blocklist, a spammy phrase) before you resume.</p>
  <?php if (empty($report['refused'])): ?><div class="empty small"><p>Nothing refused in the last <?= $days ?> days.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>When</th><th>Account</th><th>From domain</th><th>Why</th><th>Scanner's reasons</th></tr></thead>
    <tbody><?php foreach ($report['refused'] as $r): ?>
      <tr><td><?= e(substr(str_replace('T', ' ', (string) $r['at']), 0, 16)) ?></td>
        <td><a class="link" href="/admin/email/accounts/<?= e($r['account_id']) ?>"><?= e((string) ($r['name'] ?? $r['account_id'])) ?></a></td>
        <td><?= e((string) ($r['from_domain'] ?? '')) ?></td>
        <td><?= e(ucfirst((string) $r['kind'])) ?><?= $r['score'] !== null ? ' <small class="muted">score ' . e((string) $r['score']) . '</small>' : '' ?></td>
        <td><small><?= e(implode(', ', array_merge((array) ($r['virus'] ?? []), (array) ($r['symbols'] ?? [])))) ?></small></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
<?php endif; ?>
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
