<?php /** @var array $users @var array $errors @var array $old */ ?>
<div class="grid-side">
  <section class="card flush">
    <div class="table-wrap">
    <table class="table">
      <thead><tr><th>Administrator</th><th>Second factor</th><th>Last sign-in</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($users as $u): ?>
        <tr class="<?= $u['is_active'] ? '' : 'dimmed' ?>">
          <td><strong><?= e($u['name']) ?></strong><small class="muted block"><?= e($u['email']) ?></small></td>
          <td><?php $f = array_filter([(int) $u['passkey_count'] ? (int) $u['passkey_count'] . ' passkey' . ((int) $u['passkey_count'] > 1 ? 's' : '') : null, $u['totp_secret'] ? 'authenticator app' : null]); ?>
            <?= $f ? status_badge('active', ucfirst(implode(' + ', $f))) : status_badge('suspended', 'Not set up yet') ?></td>
          <td class="muted small"><?= e(time_ago($u['last_login_at'])) ?><?= $u['is_active'] ? '' : ' · disabled' ?></td>
          <td class="right"><a class="btn btn-sm" href="/users/<?= (int) $u['id'] ?>">Edit</a></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    </div>
    <p class="hint pad-x">Administrators have full control of every customer, site and server setting, so each must set up a passkey or an authenticator app before they can use the panel. Locked out? <code>sudo mh reset-2fa &lt;email&gt;</code> on the server.</p>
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
