<?php /** @var array $user @var ?string $totpSecret @var ?string $totpUri @var array $errors @var array $passkeys @var bool $mustSetup @var bool $required @var array $devices @var string $thisDevice @var array $notices @var ?array $serverLogin */ ?>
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
<?php $levels = ['critical' => 'Critical only', 'warning' => 'Critical and warnings', 'info' => 'Everything']; ?>
<section class="card" id="notifications" data-push-card data-push-key="<?= e((string) ($vapidKey ?? '')) ?>">
  <header class="card-head"><h3><?= icon('bell') ?> Notifications on your devices</h3><?= $pushDevices !== [] ? status_badge('active', count($pushDevices) . ' device' . (count($pushDevices) === 1 ? '' : 's')) : status_badge('neutral', 'Off') ?></header>
  <p class="muted small">Alerts as notifications on your phone or computer, the moment they happen: a site under attack or Under Attack mode switched on, a server offline, a failed backup, a database failover, a security event, and sign-ins to your own account from a new device or country.</p>
  <?php if ($vapidKey === null): ?>
    <div class="alert alert-warning small">Notifications aren't ready yet: the control worker creates their signing key within a minute of the update. Reload this page shortly.</div>
  <?php else: ?>
    <div class="stack" data-push-here>
      <p class="small" data-push-status>Checking this device…</p>
      <div class="push-actions">
        <label class="small">Send this device
          <select name="level" data-push-level>
            <?php foreach ($levels as $v => $label): ?><option value="<?= $v ?>" <?= $v === 'warning' ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
          </select>
        </label>
        <button type="button" class="btn btn-primary btn-sm" data-push-on hidden>Turn on for this device</button>
        <button type="button" class="btn btn-sm" data-push-off hidden>Turn off for this device</button>
      </div>
      <p class="hint" data-push-ios hidden>On iPhone and iPad, add the panel to your Home Screen first (Share → Add to Home Screen, iOS 16.4 or later), open it from there and turn notifications on inside the app.</p>
      <p class="hint" data-push-blocked hidden>Notifications are blocked for this site in your browser or phone settings. Allow them there, then reload.</p>
      <p class="field-error" data-push-error hidden></p>
    </div>
  <?php endif; ?>
  <?php if ($pushDevices !== []): ?>
    <ul class="push-devices">
      <?php foreach ($pushDevices as $d): ?>
        <li data-push-endpoint="<?= e(hash('sha256', (string) $d['endpoint'])) ?>">
          <div class="push-device-head">
            <strong><?= e($d['label']) ?></strong> <span class="badge badge-neutral" data-push-this hidden>This device</span>
            <span class="small muted">Last delivered <?= $d['last_ok_at'] ? e(time_ago((string) $d['last_ok_at'])) : 'not yet' ?></span>
          </div>
          <?php if ($d['last_error']): ?><div class="small text-danger"><?= e($d['last_error']) ?></div><?php endif; ?>
          <div class="push-device-actions">
            <form method="post" action="/account/notifications/<?= (int) $d['id'] ?>/level">
              <?= csrf_field() ?>
              <select name="level" data-autosubmit aria-label="What <?= e($d['label']) ?> gets">
                <?php foreach ($levels as $v => $label): ?><option value="<?= $v ?>" <?= $d['min_severity'] === $v ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
              </select>
            </form>
            <form method="post" action="/account/notifications/<?= (int) $d['id'] ?>/test"><?= csrf_field() ?><button class="btn btn-sm">Test</button></form>
            <form method="post" action="/account/notifications/<?= (int) $d['id'] ?>/delete"><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Remove</button></form>
          </div>
        </li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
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

<?php if (!empty($serverLogin)):
    $sl = $serverLogin;
    $badge = static fn (string $st): string => match ($st) {
        'done' => status_badge('active', 'Up to date'),
        'failed' => status_badge('failed', 'Failed'),
        'none' => status_badge('neutral', 'Not sent yet'),
        default => status_badge('pending', 'Updating'),
    };
?>
<section class="card" id="server-login">
  <header class="card-head"><h3><?= icon('server') ?> Server login</h3><?= $sl['name'] ? status_badge('active', $sl['name']) : status_badge('neutral', 'None') ?></header>
  <p>Your own Linux account on every server (control, the web servers and the email server), for SSH. It signs in with your keys only and can use <code>sudo</code> without a password. New servers get it as they join. Saving or removing it asks you to confirm it's you.</p>
  <form method="post" action="/account/server-login" class="stack">
    <?= csrf_field() ?>
    <label class="field"><span>Username</span><input name="unix_user" value="<?= e((string) ($old['unix_user'] ?? $sl['name'] ?? '')) ?>" placeholder="e.g. derek" pattern="[a-z][a-z0-9_\-]{1,31}" maxlength="32" autocomplete="off" spellcheck="false" required><?= field_error($errors, 'unix_user') ?></label>
    <label class="field"><span>SSH public keys <small class="muted">(one per line: the contents of <code>~/.ssh/id_ed25519.pub</code>)</small></span>
      <textarea name="ssh_keys" rows="4" spellcheck="false" placeholder="ssh-ed25519 AAAA… you@laptop" required><?= e((string) ($old['ssh_keys'] ?? implode("\n", array_column($sl['keys'], 'public_key')))) ?></textarea><?= field_error($errors, 'ssh_keys') ?></label>
    <p class="hint">These keys replace the ones on the servers. Keys added by hand to <code>~/.ssh/authorized_keys</code> on a server are replaced too.</p>
    <div class="toolbar">
      <button class="btn btn-primary"><?= $sl['name'] ? 'Save and update every server' : 'Add to every server' ?></button>
    </div>
  </form>
  <?php if ($sl['name']): ?>
    <form method="post" action="/account/server-login/remove" class="mt" data-confirm="Remove your login (<?= e((string) $sl['name']) ?>) from every server? It's locked and its keys taken away; files in its home folder are kept. Make sure you have another way in before you do this."><?= csrf_field() ?><button class="btn btn-sm btn-danger">Remove from every server</button></form>
  <?php endif; ?>
  <?php if ($sl['keys']): ?>
    <ul class="list mt">
      <?php foreach ($sl['keys'] as $k): ?>
        <li class="list-row"><span class="favicon"><?= icon('key', 15) ?></span><span class="grow"><strong><?= e((string) $k['name']) ?></strong><small class="muted block"><code><?= e((string) $k['fingerprint']) ?></code></small></span></li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
  <?php if ($sl['servers']): ?>
    <div class="table-wrap mt">
      <table class="table">
        <thead><tr><th>Server</th><th>Last change</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($sl['servers'] as $s): ?>
          <tr><td><?= e($s['server']) ?></td><td><?= $badge($s['status']) ?><?= $s['error'] ? '<small class="field-error block">' . e(mb_substr((string) $s['error'], 0, 300)) . '</small>' : '' ?></td><td class="muted small"><?= $s['at'] ? e(time_ago($s['at'])) : '' ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  <?php endif; ?>
</section>
<?php endif; ?>

<section class="card" id="devices">
  <header class="card-head"><h3><?= icon('user') ?> Where you've signed in</h3>
    <form method="post" action="/account/sessions/end" data-confirm="Sign out every other browser? This one stays signed in."><?= csrf_field() ?><button class="btn btn-sm">Sign out everywhere else</button></form>
  </header>
  <p class="muted">A sign-in from a browser or country that isn't on this list is emailed to you, as is every change to your password, two-factor and passkeys<?= ($user['role'] ?? '') === 'customer' ? ', every export of your databases, and SSH keys added to your sites' : '' ?>.</p>
  <?php if ($devices): ?>
    <ul class="list">
      <?php foreach ($devices as $d): ?>
        <li class="list-row">
          <span class="favicon"><?= icon('globe', 15) ?></span>
          <span class="grow"><strong><?= e(\ManageHost\Security\SignIns::describe((string) $d['user_agent'])) ?></strong><?= hash_equals((string) $d['token_hash'], $thisDevice) ? ' ' . status_badge('active', 'This browser') : '' ?>
            <small class="muted">Last <?= e(time_ago($d['last_seen_at'])) ?> from <?= e((string) $d['last_ip']) ?><?= $d['country'] ? ' (' . e(\ManageHost\Security\SignIns::countryName((string) $d['country'])) . ')' : '' ?> · first <?= e(date('M j, Y', strtotime($d['first_seen_at']))) ?></small></span>
          <form method="post" action="/account/devices/<?= (int) $d['id'] ?>/delete" data-confirm="Forget this browser? Signing in from it again will be emailed as a new sign-in."><?= csrf_field() ?><button class="icon-btn" aria-label="Forget this browser" title="Forget"><?= icon('trash', 16) ?></button></form>
        </li>
      <?php endforeach; ?>
    </ul>
  <?php else: ?>
    <p class="small muted">Browsers are listed here from your next sign-in.</p>
  <?php endif; ?>
  <?php if ($notices): ?>
    <h4 class="mt">Recent emails about your account</h4>
    <ul class="list small">
      <?php foreach ($notices as $n): ?>
        <li class="list-row"><span class="grow"><strong><?= e($n['subject']) ?></strong> <small class="muted"><?= e(time_ago($n['created_at'])) ?><?= $n['ip'] ? ' · ' . e($n['ip']) : '' ?> · <?= e(['queued' => 'sending', 'sent' => 'emailed', 'failed' => 'not emailed', 'skipped' => 'not emailed'][$n['status']] ?? $n['status']) ?></small></span></li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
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
