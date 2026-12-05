<?php /** @var array $customer @var array $sites @var array $databases @var array $zones @var array $activity */ ?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= e(strtoupper(mb_substr($customer['company'] ?: $customer['name'], 0, 1))) ?></span>
    <div>
      <h2><?= e($customer['company'] ?: $customer['name']) ?> <?= $customer['is_active'] ? '' : status_badge('suspended', 'Inactive') ?></h2>
      <p class="muted"><?= $customer['company'] ? e($customer['name']) . ' · ' : '' ?><a class="link" href="mailto:<?= e($customer['email']) ?>"><?= e($customer['email']) ?></a><?= $customer['phone'] ? ' · ' . e($customer['phone']) : '' ?></p>
    </div>
  </div>
  <div class="site-actions">
    <a class="btn" href="/users/<?= (int) $customer['id'] ?>">Edit</a>
    <a class="btn btn-primary" href="/sites/new?customer=<?= (int) $customer['id'] ?>"><?= icon('plus') ?> New site</a>
  </div>
</section>

<div class="grid-3">
  <section class="card">
    <header class="card-head"><h3><?= icon('user') ?> Account</h3></header>
    <dl class="kv">
      <dt>Panel access</dt><dd><?= $customer['portal_access'] ? status_badge('active', $customer['view_only'] ? 'Can sign in · view only' : 'Can sign in') : 'Managed only' ?></dd>
      <dt>Customer since</dt><dd><?= e(date('M j, Y', strtotime($customer['created_at']))) ?></dd>
      <?php if ($customer['portal_access']): ?>
        <dt>Last sign-in</dt><dd><?= e(time_ago($customer['last_login_at'])) ?></dd>
        <dt>Self-service limits</dt><dd><?= (int) $customer['max_sites'] ?> sites · <?= (int) $customer['max_databases'] ?> DBs</dd>
      <?php endif; ?>
    </dl>
  </section>
  <section class="card span-2">
    <header class="card-head"><h3><?= icon('list') ?> Notes</h3></header>
    <?php if ($customer['notes']): ?><p class="notes"><?= nl2br(e($customer['notes'])) ?></p><?php else: ?><p class="muted">No notes. <a class="link" href="/users/<?= (int) $customer['id'] ?>">Add some</a>.</p><?php endif; ?>
  </section>
</div>

<?= \ManageHost\Core\View::capture('customers/billing-card', ['customer' => $customer, 'billing' => $billing]) ?>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('globe') ?> Sites</h3></header>
  <?php if (!$sites): ?>
    <div class="empty small"><p>No sites for this customer yet.</p><a class="btn btn-primary" href="/sites/new?customer=<?= (int) $customer['id'] ?>"><?= icon('plus') ?> Create their first site</a></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Domain</th><th>PHP</th><th>Access</th><th>Status</th></tr></thead>
    <tbody>
    <?php foreach ($sites as $s): ?>
      <tr data-href="/sites/<?= (int) $s['id'] ?>">
        <td><a class="row-link" href="/sites/<?= (int) $s['id'] ?>"><span class="favicon"><?= e(strtoupper($s['domain'][0])) ?></span><strong><?= e($s['domain']) ?></strong></a></td>
        <td><span class="chip">PHP <?= e($s['php_version']) ?></span></td>
        <td class="small"><?= ['disabled' => '<span class="muted">—</span>', 'sftp' => 'SFTP', 'ssh' => 'SFTP + shell'][$s['ssh_mode']] ?? '' ?></td>
        <td><?= status_badge($s['status']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('database') ?> Databases</h3><a class="link" href="/databases">Manage</a></header>
    <?php if (!$databases): ?><p class="muted">None.</p><?php else: ?>
      <ul class="list"><?php foreach ($databases as $d): ?>
        <li class="list-row"><span class="grow mono"><?= e($d['name']) ?><small class="muted"><?= $d['domain'] ? e($d['domain']) : 'not linked to a site' ?></small></span><?= status_badge($d['status']) ?></li>
      <?php endforeach; ?></ul>
    <?php endif; ?>
  </section>
  <section class="card">
    <header class="card-head"><h3><?= icon('cloud') ?> DNS zones</h3></header>
    <?php if (!$zones): ?><p class="muted">None.</p><?php else: ?>
      <ul class="list"><?php foreach ($zones as $z): ?>
        <li><a class="list-row" href="/dns/<?= (int) $z['id'] ?>"><span class="grow"><?= e($z['name']) ?></span><?= status_badge($z['status']) ?></a></li>
      <?php endforeach; ?></ul>
    <?php endif; ?>
  </section>
</div>

<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Recent activity</h3></header>
  <?= \ManageHost\Core\View::capture('partials/jobs-table', ['jobs' => $activity]) ?>
</section>
