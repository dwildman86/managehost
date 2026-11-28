<?php /** @var array $errors */ ?>
<h2 class="auth-title">Two-factor authentication</h2>
<p class="muted">Enter the 6-digit code from your authenticator app.</p>
<form method="post" action="/login/2fa" class="stack">
  <?= csrf_field() ?>
  <label class="field">
    <span>Code</span>
    <input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" autocomplete="one-time-code" class="code-input" required autofocus>
  </label>
  <?= field_error($errors, 'code') ?>
  <button class="btn btn-primary btn-block">Verify</button>
</form>
<form method="post" action="/logout" class="center mt"><?= csrf_field() ?><button class="link-btn">Use a different account</button></form>
