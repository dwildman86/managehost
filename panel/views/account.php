<?php /** @var array $user @var ?string $totpSecret @var ?string $totpUri @var array $errors @var array $passkeys @var bool $mustSetup @var bool $required */ ?>
<div id="security"></div>
<?php if ($mustSetup): ?>
  <div class="alert alert-warning"><strong>Set up a second factor to continue.</strong> Administrator accounts control every customer site and server setting, so they must have a passkey or an authenticator app. Add either one below.</div>
<?php elseif ($required): ?>
  <div class="alert alert-info small">Two-factor authentication is required for your account. You can use passkeys, an authenticator app, or both.</div>
<?php endif; ?>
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
    <header class="card-head"><h3><?= icon('shield') ?> Authenticator app</h3><?= $user['has_totp'] ? status_badge('active', 'On') : status_badge('neutral', 'Off') ?></header>
    <?php if ($user['has_totp']): ?>
      <p class="muted">Sign-ins can be confirmed with a 6-digit code from your authenticator app.</p>
      <form method="post" action="/account/2fa/disable" class="stack">
        <?= csrf_field() ?>
        <label class="field"><span>Confirm with your password to remove it</span><input type="password" name="current_password" required><?= field_error($errors, 'disable_password') ?></label>
        <button class="btn btn-danger">Remove authenticator app</button>
      </form>
    <?php else: ?>
      <ol class="steps">
        <li>Scan this QR code with your authenticator app (1Password, Authy, Google Authenticator…):
          <div class="qr-wrap"><?= \ManageHost\Core\QrCode::encode((string) $totpUri)->toSvg(4, 'Two-factor setup QR code') ?></div>
          <span class="muted small">Can't scan? Enter this setup key instead:</span>
          <code class="copyable secret block-code" data-copy="<?= e($totpSecret) ?>"><?= e(trim(chunk_split((string) $totpSecret, 4, ' '))) ?></code>
        </li>
        <li>Enter the 6-digit code it shows:</li>
      </ol>
      <form method="post" action="/account/2fa/enable" class="inline-form">
        <?= csrf_field() ?>
        <input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" placeholder="123456" class="code-input" autocomplete="one-time-code" required>
        <button class="btn btn-primary">Turn on</button>
      </form>
      <?= field_error($errors, 'code') ?>
    <?php endif; ?>
  </section>
</div>

<?php if (($user['role'] ?? '') === 'admin'): ?>
<section class="card" id="alerts">
  <header class="card-head"><h3><?= icon('activity') ?> Platform alerts</h3><?= (int) ($user['alert_emails'] ?? 1) ? status_badge('active', 'Emailed to you') : status_badge('neutral', 'Off') ?></header>
  <form method="post" action="/account/alerts" class="stack">
    <?= csrf_field() ?>
    <label class="check"><input type="checkbox" name="alert_emails" value="1" <?= (int) ($user['alert_emails'] ?? 1) ? 'checked' : '' ?>> <span>Email me when a server goes offline, a backup or job fails, a database fails over, and other problems (to <?= e($user['email']) ?>)</span></label>
    <div><button class="btn btn-sm">Save</button></div>
  </form>
  <p class="hint">Everything also shows on the <a class="link" href="/alerts">Alerts</a> page.</p>
</section>
<?php endif; ?>
<section class="card" id="passkeys">
  <header class="card-head"><h3><?= icon('key') ?> Passkeys</h3><span class="muted small"><?= count($passkeys) ?> / <?= \ManageHost\Controllers\PasskeyController::MAX_PER_USER ?></span></header>
  <p class="muted">Sign in with Face ID, Touch ID, Windows Hello, your phone or a security key. No password or code needed. Passkeys can't be phished: they only work on this panel's address.</p>
  <?php if ($passkeys): ?>
    <ul class="list">
      <?php foreach ($passkeys as $pk): ?>
        <li class="list-row">
          <span class="favicon"><?= icon('key', 15) ?></span>
          <span class="grow"><strong><?= e($pk['name']) ?></strong>
            <small class="muted">Added <?= e(date('M j, Y', strtotime($pk['created_at']))) ?> · last used <?= e(time_ago($pk['last_used_at'])) ?> · <?= $pk['backup_eligible'] ? 'synced across your devices' : 'this device only' ?></small></span>
          <form method="post" action="/account/passkeys/<?= (int) $pk['id'] ?>/delete" data-confirm="Remove the passkey “<?= e($pk['name']) ?>”?"><?= csrf_field() ?><button class="icon-btn danger" aria-label="Remove passkey"><?= icon('trash', 16) ?></button></form>
        </li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
  <div class="inline-form" data-passkey-register-form>
    <input id="passkey-name" placeholder="Name, e.g. “MacBook” or “YubiKey”" maxlength="100" value="">
    <button type="button" class="btn btn-primary" data-passkey-register data-passkey-error="#passkey-register-error"><?= icon('plus') ?> Add a passkey</button>
  </div>
  <p class="field-error" id="passkey-register-error" hidden></p>
  <p class="hint mt" data-passkey-unsupported hidden>This browser doesn't support passkeys. Use a current version of Safari, Chrome, Edge or Firefox.</p>
</section>

<section class="card" id="app">
  <header class="card-head"><h3><?= icon('zap') ?> Install the app</h3></header>
  <p class="muted">Add <?= e(config('app.name', 'ManageHost')) ?> to your home screen or dock. It opens in its own window and signs you in with Face ID, Touch ID, your fingerprint or Windows Hello once you've added a passkey on that device. Nothing about your sites is stored on the device.</p>
  <button type="button" class="btn btn-primary" data-install-app hidden><?= icon('plus') ?> Install</button>
  <p class="small muted" data-install-installed hidden>You're using the installed app.</p>
  <ul class="small muted install-steps" data-install-steps>
    <li><strong>iPhone and iPad:</strong> open this page in Safari, tap Share, then <em>Add to Home Screen</em>.</li>
    <li><strong>Android:</strong> in Chrome, open the ⋮ menu and tap <em>Install app</em>.</li>
    <li><strong>Mac:</strong> in Safari, choose File → <em>Add to Dock</em>; in Chrome or Edge, use the install icon in the address bar.</li>
    <li><strong>Windows:</strong> in Edge or Chrome, use the install icon in the address bar.</li>
  </ul>
</section>
