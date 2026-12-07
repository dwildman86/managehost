<?php /** @var array $account @var array $errors @var array $user */
$isCustomer = $account['role'] === 'customer';
$isMember = $account['role'] === 'member';
$back = $isMember ? '/customers/' . (int) $account['account_id'] . '#people' : ($isCustomer ? '/customers/' . (int) $account['id'] : '/users');
?>
<div class="narrow">
<section class="card">
  <form method="post" action="/users/<?= (int) $account['id'] ?>" class="stack">
    <?= csrf_field() ?>
    <?php if ($isCustomer): ?>
      <label class="field"><span>Company</span><input name="company" value="<?= e($account['company'] ?? '') ?>" maxlength="190"></label>
    <?php endif; ?>
    <label class="field"><span><?= $isCustomer ? 'Contact name' : 'Name' ?></span><input name="name" value="<?= e($account['name']) ?>" required><?= field_error($errors, 'name') ?></label>
    <label class="field"><span>Email</span><input type="email" name="email" value="<?= e($account['email']) ?>" required><?= field_error($errors, 'email') ?></label>
    <?php if ($isCustomer): ?>
      <label class="field"><span>Phone</span><input name="phone" value="<?= e($account['phone'] ?? '') ?>" maxlength="50"></label>
      <label class="field"><span>Notes <small class="muted">(internal, never shown to the customer)</small></span><textarea name="notes" rows="4" class="plain"><?= e($account['notes'] ?? '') ?></textarea></label>
      <label class="check"><input type="checkbox" name="portal_access" value="1" <?= $account['portal_access'] ? 'checked' : '' ?>><span>Can sign in to the panel and manage their own sites</span></label>
      <label class="check"><input type="checkbox" name="view_only" value="1" <?= $account['view_only'] ? 'checked' : '' ?>><span>View only: they can see their sites, DNS, backups, logs and firewall activity but change nothing (their own password and two-factor excepted)</span></label>
      <div class="row-2">
        <label class="field"><span>Max sites (self-service)</span><input type="number" name="max_sites" min="0" value="<?= (int) $account['max_sites'] ?>"></label>
        <label class="field"><span>Max databases (self-service)</span><input type="number" name="max_databases" min="0" value="<?= (int) $account['max_databases'] ?>"></label>
      </div>
    <?php else: ?>
      <input type="hidden" name="max_sites" value="<?= (int) $account['max_sites'] ?>"><input type="hidden" name="max_databases" value="<?= (int) $account['max_databases'] ?>">
    <?php endif; ?>
    <?php if ($isMember): ?>
      <label class="check"><input type="checkbox" name="view_only" value="1" <?= $account['view_only'] ? 'checked' : '' ?>><span>View only: they can look but change nothing (their own password and two-factor excepted)</span></label>
    <?php endif; ?>
    <label class="field"><span><?= $isCustomer || $isMember ? 'Panel password' : 'New password' ?> <small class="muted">(leave blank to keep)</small></span><input type="password" name="password" minlength="12" autocomplete="new-password"><?= field_error($errors, 'password') ?></label>
    <?php if ($isMember): ?>
      <input type="hidden" name="role" value="member">
    <?php else: ?>
    <label class="field"><span>Role</span>
      <select name="role"><option value="customer" <?= $isCustomer ? 'selected' : '' ?>>Customer</option><option value="admin" <?= !$isCustomer ? 'selected' : '' ?>>Administrator</option></select>
      <?= field_error($errors, 'role') ?>
    </label>
    <?php endif; ?>
    <label class="check"><input type="checkbox" name="is_active" value="1" <?= $account['is_active'] ? 'checked' : '' ?>><span>Active</span></label>
    <?php if ($account['totp_secret'] || (int) \ManageHost\Core\Database::connection()->scalar('SELECT COUNT(*) FROM passkeys WHERE user_id = ?', [$account['id']])): ?>
      <label class="check"><input type="checkbox" name="reset_2fa" value="1"><span>Reset two-factor authentication (removes the authenticator app and all passkeys)</span></label>
    <?php endif; ?>
    <div class="actions"><a class="btn" href="<?= e($back) ?>">Cancel</a><button class="btn btn-primary">Save</button></div>
  </form>
</section>
</div>
