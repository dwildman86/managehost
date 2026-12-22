<?php /** @var array $customer @var array $sites @var array $databases @var array $zones @var array $activity @var array $members */ ?>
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

<section class="card" id="people">
  <header class="card-head"><h3><?= icon('users') ?> People who can sign in</h3></header>
  <p class="hint">Each person has their own email, password and two-factor, and works on this customer's sites, databases and DNS. Removing someone signs them out straight away.</p>
  <ul class="list mt">
    <?php if ($customer['portal_access']): ?>
      <li class="list-row"><div class="grow"><strong><?= e($customer['name']) ?></strong> <span class="chip">main contact</span><small class="muted"><?= e($customer['email']) ?> · <?= $customer['view_only'] ? 'view only' : 'can make changes' ?> · last sign-in <?= e(time_ago($customer['last_login_at'])) ?></small></div><a class="btn btn-sm" href="/users/<?= (int) $customer['id'] ?>">Edit</a></li>
    <?php endif; ?>
    <?php foreach ($members as $m): ?>
      <li class="list-row" data-member="<?= (int) $m['id'] ?>">
        <div class="grow">
          <strong><?= e($m['name']) ?></strong><?= $m['is_active'] ? '' : ' ' . status_badge('suspended', 'Inactive') ?>
          <small class="muted"><?= e($m['email']) ?> · <?= $m['view_only'] ? 'view only' : 'can make changes' ?> · <?= ($m['has_totp'] || (int) $m['passkey_count'] > 0) ? 'two-factor on' : 'no two-factor yet' ?> · last sign-in <?= e(time_ago($m['last_login_at'])) ?></small>
        </div>
        <a class="btn btn-sm" href="/users/<?= (int) $m['id'] ?>">Edit</a>
        <form method="post" action="/customers/<?= (int) $customer['id'] ?>/members/<?= (int) $m['id'] ?>/remove" data-confirm="Remove <?= e($m['name']) ?>? They will be signed out and can no longer sign in."><?= csrf_field() ?><button class="btn btn-sm btn-danger">Remove</button></form>
      </li>
    <?php endforeach; ?>
    <?php if (!$members && !$customer['portal_access']): ?><li class="list-row muted">Nobody at this customer can sign in yet.</li><?php endif; ?>
  </ul>
  <details class="mt">
    <summary class="btn btn-sm"><?= icon('plus') ?> Add a person</summary>
    <form method="post" action="/customers/<?= (int) $customer['id'] ?>/members" class="stack mt">
      <?= csrf_field() ?>
      <div class="row-2">
        <label class="field"><span>Name</span><input name="name" required maxlength="120" value="<?= e($old['name'] ?? '') ?>"><?= field_error($errors, 'name') ?></label>
        <label class="field"><span>Email</span><input type="email" name="email" required value="<?= e($old['email'] ?? '') ?>"><?= field_error($errors, 'email') ?></label>
      </div>
      <label class="field"><span>Password <small class="muted">(at least 12 characters; they can change it)</small></span><input type="password" name="password" minlength="12" required autocomplete="new-password"><?= field_error($errors, 'password') ?></label>
      <label class="check"><input type="checkbox" name="view_only" value="1"><span>View only: they can look but change nothing</span></label>
      <input type="hidden" name="is_active" value="1">
      <div class="actions"><button class="btn btn-primary"><?= icon('plus') ?> Add person</button></div>
    </form>
  </details>
</section>

<?= \ManageHost\Core\View::capture('customers/billing-card', ['customer' => $customer, 'billing' => $billing]) ?>
<?php if (isset($desks)): ?>
<section class="card" id="desk">
  <header class="card-head"><h3><?= icon('mail') ?> Desk</h3><a class="btn btn-sm" href="/desk?customer=<?= (int) $customer['id'] ?>#new"><?= icon('plus', 14) ?> Add a Desk</a></header>
  <?php if (!$desks): ?>
    <p class="muted small">No hosted Desk.</p>
  <?php else: ?>
    <ul class="list"><?php foreach ($desks as $d): ?>
      <li class="list-row"><a class="link grow" href="/desk/<?= e($d['slug']) ?>"><?= e($d['name']) ?></a>
        <span class="small muted"><?= e(\ManageHost\Billing\Catalogue::DESK_PLANS[$d['plan']]['name'] ?? $d['plan']) ?> · <?= (int) $d['seats'] ?> people</span>
        <?= status_badge($d['status'] !== 'ready' ? ($d['status'] === 'failed' ? 'failed' : 'provisioning') : (['active' => 'active', 'closed' => 'off'][$d['state']] ?? 'suspended'), $d['status'] !== 'ready' ? ucfirst((string) $d['status']) : ucfirst(str_replace('_', ' ', (string) $d['state']))) ?></li>
    <?php endforeach; ?></ul>
  <?php endif; ?>
</section>
<?php endif; ?>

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
