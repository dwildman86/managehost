<?php /** @var array $errors @var bool $hasTotp @var bool $hasPasskey */ ?>
<h2 class="auth-title">Confirm it's you</h2>
<?php if ($hasPasskey): ?>
  <button type="button" class="btn btn-primary btn-block" data-passkey-login data-passkey-error="#passkey-error"><?= icon('key') ?> Use your passkey</button>
  <p class="field-error" id="passkey-error" hidden></p>
<?php endif; ?>
<?php if ($hasPasskey && $hasTotp): ?><div class="divider"><span>or</span></div><?php endif; ?>
<?php if ($hasTotp): ?>
<form method="post" action="/login/2fa" class="stack">
  <?= csrf_field() ?>
  <label class="field">
    <span>Code from your authenticator app</span>
    <input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" autocomplete="one-time-code" class="code-input" required <?= $hasPasskey ? '' : 'autofocus' ?>>
  </label>
  <?= field_error($errors, 'code') ?>
  <button class="btn <?= $hasPasskey ? '' : 'btn-primary' ?> btn-block">Verify code</button>
</form>
<?php endif; ?>
<form method="post" action="/logout" class="center mt"><?= csrf_field() ?><button class="link-btn">Use a different account</button></form>
