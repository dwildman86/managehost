<?php /** @var array $errors @var array $old */ ?>
<h2 class="auth-title">Sign in to your panel</h2>
<form method="post" action="/login" class="stack">
  <?= csrf_field() ?>
  <label class="field">
    <span>Email</span>
    <input type="email" name="email" value="<?= e($old['email'] ?? '') ?>" autocomplete="username" required autofocus>
  </label>
  <label class="field">
    <span>Password</span>
    <input type="password" name="password" autocomplete="current-password" required>
  </label>
  <?= field_error($errors, 'email') ?>
  <button class="btn btn-primary btn-block">Sign in</button>
</form>
