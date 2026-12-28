<?php
/** @var array $errors @var array $old @var list<string> $plans @var string $plan @var string $terms */
use ManageHost\Billing\Catalogue;
$chosen = $old['plan'] ?? $plan;
?>
<h2 class="auth-title">Create your account</h2>
<form method="post" action="/signup" class="stack"<?= human_check_attrs($human ?? null) ?>>
  <?= csrf_field() ?>
  <fieldset class="bare-fieldset stack plan-choice">
    <legend class="sr-only">Plan</legend>
    <?php foreach ($plans as $p): ?>
      <label class="check plan-option">
        <input type="radio" name="plan" value="<?= e($p) ?>" <?= $chosen === $p ? 'checked' : '' ?> required>
        <span><strong><?= e(Catalogue::PLANS[$p]['name']) ?></strong> · <?= Catalogue::money(Catalogue::planAmount($p)) ?> a month + VAT</span>
      </label>
    <?php endforeach; ?>
    <?= field_error($errors, 'plan') ?>
  </fieldset>
  <label class="field">
    <span>Your name</span>
    <input type="text" name="name" value="<?= e($old['name'] ?? '') ?>" autocomplete="name" maxlength="120" required>
    <?= field_error($errors, 'name') ?>
  </label>
  <label class="field">
    <span>Company <small class="muted">(optional)</small></span>
    <input type="text" name="company" value="<?= e($old['company'] ?? '') ?>" autocomplete="organization" maxlength="190">
  </label>
  <label class="field">
    <span>Work email</span>
    <input type="email" name="email" value="<?= e($old['email'] ?? '') ?>" autocomplete="email" required>
    <?= field_error($errors, 'email') ?>
  </label>
  <label class="field">
    <span>Password</span>
    <input type="password" name="password" autocomplete="new-password" minlength="12" required>
    <small class="hint">At least 12 characters.</small>
    <?= field_error($errors, 'password') ?>
  </label>
  <div class="hp" aria-hidden="true"><label>Website <input type="text" name="website" tabindex="-1" autocomplete="off"></label></div>
  <label class="check">
    <input type="checkbox" name="terms" value="1" required>
    <span>I agree to the <?= $terms !== '' ? '<a class="link" href="' . e($terms) . '" target="_blank" rel="noopener">terms</a>' : 'terms' ?>, and this hosting is for business use. Plans are monthly; cancel by contacting us.</span>
  </label>
  <?= field_error($errors, 'terms') ?>
  <button class="btn btn-primary btn-block"<?= human_check_wait($human ?? null) ?>>Continue</button>
  <?= human_check_field($human ?? null, $errors) ?>
  <p class="hint">We'll email you a link to confirm your address. Then you set up payment by Direct Debit or card on Stripe's secure page. Your account opens as soon as the first payment clears: straight away by card, a few working days by Direct Debit.</p>
</form>
<p class="hint center mt">Already have an account? <a class="link" href="/login">Sign in</a></p>
