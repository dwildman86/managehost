<?php
/** @var array $protection @var array $threats @var array $firewall */
$p = $protection;
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/protection']) ?>
<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('shield') ?> Mail blocked, last <?= (int) ($p['days'] ?? 30) ?> days</h3></header>
    <dl class="kv">
      <dt>Delivered</dt><dd><?= number_format((int) ($p['delivered'] ?? 0)) ?></dd>
      <dt>Blocked</dt><dd><?= number_format((int) ($p['blocked'] ?? 0)) ?> <small class="muted">(<?= round((float) ($p['block_rate'] ?? 0) * 100, 1) ?>%)</small></dd>
      <?php foreach ($p['groups'] ?? [] as $g): ?><dt><?= e((string) $g['label']) ?></dt><dd><?= number_format((int) $g['n']) ?></dd><?php endforeach; ?>
      <dt>Spam scanner</dt><dd><?= !empty($p['scanners']['spam']['answering']) ? status_badge('active', 'Answering') : status_badge(!empty($p['scanners']['spam']['configured']) ? 'failed' : 'off', !empty($p['scanners']['spam']['configured']) ? 'Not answering' : 'Not set up') ?></dd>
      <dt>Virus scanner</dt><dd><?= !empty($p['scanners']['virus']['answering']) ? status_badge('active', 'Answering') : status_badge(!empty($p['scanners']['virus']['configured']) ? 'failed' : 'off', !empty($p['scanners']['virus']['configured']) ? 'Not answering' : 'Not set up') ?></dd>
    </dl>
  </section>
  <section class="card">
    <header class="card-head"><h3><?= icon('lock') ?> Firewall</h3></header>
    <dl class="kv">
      <dt>fail2ban</dt><dd><?= !empty($firewall['installed']) ? status_badge('active', 'Running') : status_badge('off', 'Not installed') ?></dd>
      <dt>Banned now</dt><dd><?= count((array) ($firewall['banned_now'] ?? [])) ?></dd>
      <dt>Bans</dt><dd><?= (int) ($firewall['bans_24h'] ?? 0) ?> today, <?= (int) ($firewall['bans_7d'] ?? 0) ?> this week</dd>
      <dt>Attacks Desks reported</dt><dd><?= (int) ($threats['events']['last_24h'] ?? 0) ?> today, <?= (int) ($threats['events']['last_7d'] ?? 0) ?> this week, <?= (int) ($threats['events']['last_30d'] ?? 0) ?> this month</dd>
    </dl>
  </section>
</div>
<?php if (!empty($threats['top'])): ?>
<section class="card flush">
  <header class="card-head pad"><h3>Most active attackers seen by Desks, last 7 days</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Address</th><th>Events</th><th>What</th><th>Desks reporting</th></tr></thead>
    <tbody><?php foreach (array_slice($threats['top'], 0, 20) as $x): ?>
      <tr><td class="mono small"><?= e((string) ($x['ip'] ?? '')) ?></td><td><?= (int) ($x['events'] ?? 0) ?></td><td class="small"><?= e(implode(', ', (array) ($x['kinds'] ?? []))) ?></td><td><?= (int) ($x['installs'] ?? 0) ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
</section>
<?php endif; ?>
