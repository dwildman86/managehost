<?php /** @var array $customers @var array $errors @var array $old @var int $waitingSignups */ ?>
<?php if (!empty($waitingSignups)): ?>
<section class="card"><p><?= status_badge('pending', $waitingSignups . ' waiting') ?> <a class="link" href="/customers/signups"><?= $waitingSignups === 1 ? 'A sign-up is' : $waitingSignups . ' sign-ups are' ?> waiting for review</a>.</p></section>
<?php endif; ?>
<div class="grid-side">
  <section class="card flush">
    <div class="toolbar pad"><input type="search" class="search" placeholder="Filter customers…" data-filter="#customers-table"></div>
    <div class="table-wrap mt">
    <table class="table" id="customers-table">
      <thead><tr><th>Customer</th><th>Contact</th><th>Sites</th><th>Databases</th><th>Portal</th></tr></thead>
      <tbody>
      <?php foreach ($customers as $c): ?>
        <tr data-href="/customers/<?= (int) $c['id'] ?>" class="<?= $c['is_active'] ? '' : 'dimmed' ?>">
          <td><a href="/customers/<?= (int) $c['id'] ?>" class="row-link"><span class="favicon"><?= e(strtoupper(mb_substr($c['company'] ?: $c['name'], 0, 1))) ?></span><span><strong><?= e($c['company'] ?: $c['name']) ?></strong><?php if ($c['company']): ?><small class="muted block"><?= e($c['name']) ?></small><?php endif; ?></span></a></td>
          <td class="small"><?= e($c['email']) ?><?= $c['phone'] ? '<small class="muted block">' . e($c['phone']) . '</small>' : '' ?></td>
          <td><?= (int) $c['site_count'] ?></td>
          <td><?= (int) $c['db_count'] ?></td>
          <td><?= $c['portal_access'] ? status_badge('active', $c['view_only'] ? 'Can sign in · view only' : 'Can sign in') : '<span class="muted small">Managed only</span>' ?><?= $c['is_active'] ? '' : ' ' . status_badge('suspended', 'Inactive') ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$customers): ?><tr><td colspan="5" class="center muted">No customers yet. Add one to start building their sites.</td></tr><?php endif; ?>
      </tbody>
    </table>
    </div>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('plus') ?> New customer</h3></header>
    <form method="post" action="/users" class="stack">
      <?= csrf_field() ?>
      <input type="hidden" name="role" value="customer">
      <label class="field"><span>Company <small class="muted">(optional)</small></span><input name="company" value="<?= e($old['company'] ?? '') ?>" maxlength="190"></label>
      <label class="field"><span>Contact name</span><input name="name" value="<?= e($old['name'] ?? '') ?>" required><?= field_error($errors, 'name') ?></label>
      <label class="field"><span>Email</span><input type="email" name="email" value="<?= e($old['email'] ?? '') ?>" required><?= field_error($errors, 'email') ?></label>
      <label class="field"><span>Phone <small class="muted">(optional)</small></span><input name="phone" value="<?= e($old['phone'] ?? '') ?>" maxlength="50"></label>
      <label class="field"><span>Notes <small class="muted">(internal)</small></span><textarea name="notes" rows="3" class="plain"><?= e($old['notes'] ?? '') ?></textarea></label>
      <details class="portal-toggle">
        <summary class="link small">Give this customer panel access (optional)</summary>
        <div class="stack mt">
          <label class="check"><input type="checkbox" name="portal_access" value="1" <?= !empty($old['portal_access']) ? 'checked' : '' ?>><span>Can sign in to manage their own sites</span></label>
          <label class="check"><input type="checkbox" name="view_only" value="1" <?= !empty($old['view_only']) ? 'checked' : '' ?>><span>View only (see everything, change nothing)</span></label>
          <label class="field"><span>Password</span><input type="password" name="password" minlength="12" autocomplete="new-password"><?= field_error($errors, 'password') ?></label>
          <div class="row-2">
            <label class="field"><span>Max sites</span><input type="number" name="max_sites" min="0" value="<?= e($old['max_sites'] ?? '5') ?>"></label>
            <label class="field"><span>Max databases</span><input type="number" name="max_databases" min="0" value="<?= e($old['max_databases'] ?? '10') ?>"></label>
          </div>
          <p class="hint">Limits only apply when the customer acts for themselves; admins are never blocked by them.</p>
        </div>
      </details>
      <button class="btn btn-primary"><?= icon('plus') ?> Add customer</button>
    </form>
  </section>
</div>
