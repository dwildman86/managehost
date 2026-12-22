<?php
/** @var bool $configured @var array $overview @var array $signups @var int $linked @var array $old @var array $errors */
?>
<?php if (!$configured): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('inbox') ?> Email ops</h3></header>
    <p class="muted">Not connected to GhostParse yet. Set <code>MANAGEHOST_SECRET</code> on GhostParse (32+ characters; optionally <code>MANAGEHOST_ALLOWED_IPS</code> to this server's address), and the same value as <code>mail.ghostparse.panel_secret</code> in <code>/etc/managehost/secrets.php</code>. See docs/EMAIL.md.</p>
  </section>
<?php return; endif; ?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email']) ?>
<?= field_error($errors, 'ops') ?>
<?php
$health = $overview['health'] ?? [];
$a = $overview['accounts'] ?? [];
$traffic = $overview['traffic'] ?? [];
$attention = array_values(array_filter($overview['attention'] ?? [], fn ($x) => (int) ($x['count'] ?? 0) > 0));
$tone = ['operational' => 'active', 'degraded' => 'degraded', 'partial_outage' => 'suspended', 'major_outage' => 'failed', 'maintenance' => 'pending'];
?>
<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('activity') ?> Platform</h3><?= status_badge($tone[$health['status'] ?? ''] ?? 'off', ucfirst(str_replace('_', ' ', (string) ($health['status'] ?? 'unknown')))) ?></header>
    <dl class="kv">
      <?php foreach ($health['components'] ?? [] as $c): ?>
        <dt><?= e($c['name']) ?></dt><dd><?= status_badge($tone[$c['status']] ?? 'off', ucfirst(str_replace('_', ' ', (string) $c['status']))) ?><?= !empty($c['detail']) ? ' <small class="muted">' . e((string) $c['detail']) . '</small>' : '' ?></dd>
      <?php endforeach; ?>
      <dt>Errors</dt><dd><a class="link" href="/admin/email/errors"><?= (int) ($overview['errors']['open'] ?? 0) ?> open</a>, <?= (int) ($overview['errors']['last_24h'] ?? 0) ?> in the last day</dd>
    </dl>
  </section>
  <section class="card">
    <header class="card-head"><h3><?= icon('users') ?> Accounts</h3><a class="btn btn-sm" href="/admin/email/accounts">All accounts</a></header>
    <dl class="kv">
      <dt>Accounts</dt><dd><?= (int) ($a['total'] ?? 0) ?> <small class="muted">(<?= (int) ($a['sub_accounts'] ?? 0) ?> sub-accounts, <?= (int) ($a['suspended'] ?? 0) ?> suspended)</small></dd>
      <dt>New</dt><dd><?= (int) ($a['new_7d'] ?? 0) ?> this week, <?= (int) ($a['new_30d'] ?? 0) ?> this month</dd>
      <dt>Linked to customers</dt><dd><?= $linked ?></dd>
      <dt>Sign-ups</dt><dd><?= !empty($signups['open']) ? status_badge('active', 'Open') : status_badge('off', 'Paused') ?>
        <form method="post" action="/admin/email/signups" style="display:inline"><?= csrf_field() ?><input type="hidden" name="open" value="<?= !empty($signups['open']) ? '0' : '1' ?>">
          <button class="btn btn-sm btn-ghost"><?= !empty($signups['open']) ? 'Pause' : 'Open' ?></button></form>
        <small class="muted block">New customers sign up through ManageHost now; GhostParse's own sign-up only lets spam in.</small></dd>
    </dl>
  </section>
</div>

<?php if ($attention): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('zap') ?> Needs attention</h3></header>
  <ul class="list">
    <?php foreach ($attention as $x): ?><li class="list-row"><span class="grow"><?= e($x['label']) ?></span><strong><?= (int) $x['count'] ?></strong></li><?php endforeach; ?>
  </ul>
</section>
<?php endif; ?>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('chart') ?> Last 14 days</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Day</th><th>Received</th><th>Sent</th><th>Webhook failures</th><th>Refused</th></tr></thead>
    <tbody>
    <?php foreach (array_reverse($traffic) as $t): ?>
      <tr><td class="nowrap"><?= e(date('D j M', strtotime((string) $t['day']))) ?></td><td><?= number_format((int) $t['received']) ?></td><td><?= number_format((int) $t['sent']) ?></td>
        <td><?= (int) $t['failed'] ? status_badge('failed', number_format((int) $t['failed'])) : '0' ?></td><td><?= number_format((int) $t['refused']) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
