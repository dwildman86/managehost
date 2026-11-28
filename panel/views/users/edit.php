<?php /** @var array $account @var array $errors */ ?>
<div class="narrow">
<section class="card">
  <form method="post" action="/users/<?= (int) $account['id'] ?>" class="stack">
    <?= csrf_field() ?>
    <label class="field"><span>Name</span><input name="name" value="<?= e($account['name']) ?>" required><?= field_error($errors, 'name') ?></label>
    <label class="field"><span>Email</span><input type="email" name="email" value="<?= e($account['email']) ?>" required><?= field_error($errors, 'email') ?></label>
    <label class="field"><span>New password <small class="muted">(leave blank to keep)</small></span><input type="password" name="password" minlength="12" autocomplete="new-password"><?= field_error($errors, 'password') ?></label>
    <label class="field"><span>Role</span>
      <select name="role"><option value="customer" <?= $account['role'] === 'customer' ? 'selected' : '' ?>>Customer</option><option value="admin" <?= $account['role'] === 'admin' ? 'selected' : '' ?>>Administrator</option></select>
      <?= field_error($errors, 'role') ?>
    </label>
    <div class="row-2">
      <label class="field"><span>Max sites</span><input type="number" name="max_sites" min="0" value="<?= (int) $account['max_sites'] ?>"></label>
      <label class="field"><span>Max databases</span><input type="number" name="max_databases" min="0" value="<?= (int) $account['max_databases'] ?>"></label>
    </div>
    <label class="check"><input type="checkbox" name="is_active" value="1" <?= $account['is_active'] ? 'checked' : '' ?>><span>Account is active</span></label>
    <?php if ($account['totp_secret']): ?>
      <label class="check"><input type="checkbox" name="reset_2fa" value="1"><span>Reset two-factor authentication</span></label>
    <?php endif; ?>
    <div class="actions"><a class="btn" href="/users">Cancel</a><button class="btn btn-primary">Save</button></div>
  </form>
</section>
</div>
