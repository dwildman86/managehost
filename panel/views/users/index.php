<?php /** @var array $users @var array $errors @var array $old */ ?>
<div class="grid-side">
  <section class="card flush">
    <div class="table-wrap">
    <table class="table">
      <thead><tr><th>Name</th><th>Role</th><th>Sites</th><th>Databases</th><th>2FA</th><th>Last login</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($users as $u): ?>
        <tr class="<?= $u['is_active'] ? '' : 'dimmed' ?>">
          <td><strong><?= e($u['name']) ?></strong><small class="muted block"><?= e($u['email']) ?></small></td>
          <td><span class="chip <?= $u['role'] === 'admin' ? 'chip-ok' : '' ?>"><?= e($u['role']) ?></span><?= $u['is_active'] ? '' : ' <span class="badge badge-warning">disabled</span>' ?></td>
          <td><?= (int) $u['site_count'] ?> <span class="muted">/ <?= (int) $u['max_sites'] ?></span></td>
          <td><?= (int) $u['db_count'] ?> <span class="muted">/ <?= (int) $u['max_databases'] ?></span></td>
          <td><?= $u['totp_secret'] ? icon('shield', 16) : '<span class="muted">—</span>' ?></td>
          <td class="muted small"><?= e(time_ago($u['last_login_at'])) ?></td>
          <td class="right"><a class="btn btn-sm" href="/users/<?= (int) $u['id'] ?>">Edit</a></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    </div>
  </section>
  <section class="card">
    <header class="card-head"><h3>New account</h3></header>
    <form method="post" action="/users" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Name</span><input name="name" value="<?= e($old['name'] ?? '') ?>" required><?= field_error($errors, 'name') ?></label>
      <label class="field"><span>Email</span><input type="email" name="email" value="<?= e($old['email'] ?? '') ?>" required><?= field_error($errors, 'email') ?></label>
      <label class="field"><span>Password</span><input type="password" name="password" minlength="12" autocomplete="new-password" required><?= field_error($errors, 'password') ?></label>
      <label class="field"><span>Role</span><select name="role"><option value="customer">Customer</option><option value="admin">Administrator</option></select></label>
      <div class="row-2">
        <label class="field"><span>Max sites</span><input type="number" name="max_sites" min="0" value="<?= e($old['max_sites'] ?? '5') ?>"></label>
        <label class="field"><span>Max databases</span><input type="number" name="max_databases" min="0" value="<?= e($old['max_databases'] ?? '10') ?>"></label>
      </div>
      <button class="btn btn-primary"><?= icon('plus') ?> Create account</button>
    </form>
  </section>
</div>
