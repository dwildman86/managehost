<?php /** @var array $users @var array $errors @var array $old */ ?>
<div class="grid-side">
  <section class="card flush">
    <div class="table-wrap">
    <table class="table">
      <thead><tr><th>Administrator</th><th>2FA</th><th>Last sign-in</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($users as $u): ?>
        <tr class="<?= $u['is_active'] ? '' : 'dimmed' ?>">
          <td><strong><?= e($u['name']) ?></strong><small class="muted block"><?= e($u['email']) ?></small></td>
          <td><?= $u['totp_secret'] ? status_badge('active', 'On') : status_badge('suspended', 'Off') ?></td>
          <td class="muted small"><?= e(time_ago($u['last_login_at'])) ?><?= $u['is_active'] ? '' : ' · disabled' ?></td>
          <td class="right"><a class="btn btn-sm" href="/users/<?= (int) $u['id'] ?>">Edit</a></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    </div>
    <p class="hint pad-x">Administrators have full control of every customer, site and server setting. Keep two-factor authentication on for all of them.</p>
  </section>
  <section class="card">
    <header class="card-head"><h3>New administrator</h3></header>
    <form method="post" action="/users" class="stack">
      <?= csrf_field() ?>
      <input type="hidden" name="role" value="admin">
      <label class="field"><span>Name</span><input name="name" value="<?= e($old['name'] ?? '') ?>" required><?= field_error($errors, 'name') ?></label>
      <label class="field"><span>Email</span><input type="email" name="email" value="<?= e($old['email'] ?? '') ?>" required><?= field_error($errors, 'email') ?></label>
      <label class="field"><span>Password</span><input type="password" name="password" minlength="12" autocomplete="new-password" required><?= field_error($errors, 'password') ?></label>
      <button class="btn btn-primary"><?= icon('plus') ?> Add administrator</button>
    </form>
  </section>
</div>
