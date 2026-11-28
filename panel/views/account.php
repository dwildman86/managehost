<?php /** @var array $user @var ?string $totpSecret @var ?string $totpUri @var array $errors */ ?>
<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('lock') ?> Change password</h3></header>
    <form method="post" action="/account/password" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Current password</span><input type="password" name="current_password" autocomplete="current-password" required><?= field_error($errors, 'current_password') ?></label>
      <label class="field"><span>New password</span><input type="password" name="password" minlength="12" autocomplete="new-password" required><?= field_error($errors, 'password') ?></label>
      <label class="field"><span>Confirm new password</span><input type="password" name="password_confirmation" minlength="12" autocomplete="new-password" required></label>
      <button class="btn btn-primary">Update password</button>
    </form>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('shield') ?> Two-factor authentication</h3><?= $user['has_2fa'] ? '<span class="badge badge-success">on</span>' : '<span class="badge badge-warning">off</span>' ?></header>
    <?php if ($user['has_2fa']): ?>
      <p class="muted">Sign-ins require a code from your authenticator app.</p>
      <form method="post" action="/account/2fa/disable" class="stack">
        <?= csrf_field() ?>
        <label class="field"><span>Confirm with your password</span><input type="password" name="current_password" required><?= field_error($errors, 'disable_password') ?></label>
        <button class="btn btn-danger">Turn off 2FA</button>
      </form>
    <?php else: ?>
      <ol class="steps">
        <li>Scan this QR code with your authenticator app (1Password, Authy, Google Authenticator…):
          <div class="qr-wrap"><?= \ManageHost\Core\QrCode::encode((string) $totpUri)->toSvg(4, 'Two-factor setup QR code') ?></div>
          <span class="muted small">Can't scan? Enter this setup key instead:</span>
          <code class="copyable secret block-code" data-copy="<?= e($totpSecret) ?>"><?= e(trim(chunk_split((string) $totpSecret, 4, ' '))) ?></code>
          <details><summary class="link small">Show setup URI</summary><code class="copyable small break" data-copy="<?= e($totpUri) ?>"><?= e($totpUri) ?></code></details>
        </li>
        <li>Enter the 6-digit code it shows:</li>
      </ol>
      <form method="post" action="/account/2fa/enable" class="inline-form">
        <?= csrf_field() ?>
        <input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" placeholder="123456" class="code-input" autocomplete="one-time-code" required>
        <button class="btn btn-primary">Turn on 2FA</button>
      </form>
      <?= field_error($errors, 'code') ?>
    <?php endif; ?>
  </section>
</div>
