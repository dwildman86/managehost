<?php /** @var string $token @var string $email */ ?>
<?php if ($token === ''): ?>
  <h2 class="auth-title">This link has expired</h2>
  <p>It may already have been used, or be more than 24 hours old.</p>
  <p class="mt"><a class="btn btn-primary btn-block" href="/signup">Sign up again</a></p>
  <p class="hint center mt">Already confirmed? <a class="link" href="/login">Sign in</a></p>
<?php else: ?>
  <h2 class="auth-title">Confirm your email</h2>
  <p>Create your account for <strong><?= e($email) ?></strong>.</p>
  <form method="post" action="/signup/verify" class="stack mt">
    <?= csrf_field() ?>
    <input type="hidden" name="t" value="<?= e($token) ?>">
    <button class="btn btn-primary btn-block">Create my account</button>
  </form>
<?php endif; ?>
