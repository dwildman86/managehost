<?php /** @var array $errors @var array $old */ ?>
<div class="biometric-unlock" data-biometric-unlock hidden>
  <h2 class="auth-title">Welcome back</h2>
  <button type="button" class="btn btn-primary btn-block btn-lg" data-passkey-login data-passkey-error="#passkey-error"><?= icon('key') ?> <span data-biometric-label>Unlock with a passkey</span></button>
  <button type="button" class="btn btn-ghost btn-block" data-show-password>Use my password instead</button>
</div>
<div data-password-login>
<h2 class="auth-title">Sign in to your panel</h2>
<form method="post" action="/login" class="stack"<?= human_check_attrs($human ?? null) ?>>
  <?= csrf_field() ?>
  <label class="field">
    <span>Email</span>
    <input type="email" name="email" value="<?= e($old['email'] ?? '') ?>" autocomplete="username webauthn" required autofocus>
  </label>
  <label class="field">
    <span>Password</span>
    <input type="password" name="password" autocomplete="current-password" required>
  </label>
  <?= field_error($errors, 'email') ?>
  <button class="btn btn-primary btn-block"<?= human_check_wait($human ?? null) ?>>Sign in</button>
  <?= human_check_field($human ?? null, $errors) ?>
</form>
<?php if (!empty($signup)): ?>
  <p class="hint center mt">New here? <a class="link" href="/signup">Create an account</a></p>
<?php endif; ?>
<div class="divider" data-passkey-only hidden><span>or</span></div>
<button type="button" class="btn btn-block" data-passkey-login data-passkey-only data-passkey-error="#passkey-error" hidden><?= icon('key') ?> <span data-biometric-label>Sign in with a passkey</span></button>
</div>
<p class="field-error" id="passkey-error" hidden></p>
