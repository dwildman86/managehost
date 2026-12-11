<?php /** @var array $errors @var bool $hasTotp @var bool $hasPasskey @var int $minutes @var string $cancel */ ?>
<section class="card narrow">
  <header class="card-head"><h3><?= icon('lock') ?> Confirm it's you</h3></header>
  <p class="muted small">This action can't easily be undone, so the panel checks it's really you first. You won't be asked again for <?= $minutes ?> minutes.</p>
  <?php if ($hasPasskey): ?>
    <button type="button" class="btn btn-primary btn-block" data-passkey-login="/confirm/passkey" data-passkey-error="#passkey-error"><?= icon('key') ?> Use your passkey</button>
    <p class="field-error" id="passkey-error" hidden></p>
  <?php endif; ?>
  <?php if ($hasPasskey && $hasTotp): ?><div class="divider"><span>or</span></div><?php endif; ?>
  <?php if ($hasTotp): ?>
  <form method="post" action="/confirm" class="stack">
    <?= csrf_field() ?>
    <label class="field">
      <span>Code from your authenticator app</span>
      <input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" autocomplete="one-time-code" class="code-input" required <?= $hasPasskey ? '' : 'autofocus' ?>>
    </label>
    <?= field_error($errors, 'code') ?>
    <button class="btn <?= $hasPasskey ? '' : 'btn-primary' ?> btn-block">Confirm</button>
  </form>
  <?php elseif (!$hasPasskey): ?>
  <form method="post" action="/confirm" class="stack">
    <?= csrf_field() ?>
    <label class="field">
      <span>Your password</span>
      <input type="password" name="password" autocomplete="current-password" required autofocus>
    </label>
    <?= field_error($errors, 'password') ?>
    <button class="btn btn-primary btn-block">Confirm</button>
  </form>
  <?php endif; ?>
  <p class="center mt"><a href="<?= e(str_starts_with($cancel, '/') && !str_starts_with($cancel, '//') ? $cancel : '/') ?>" class="small">Cancel</a></p>
</section>
