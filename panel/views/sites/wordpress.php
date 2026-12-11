<?php /** @var array $site @var ?array $wp @var bool $isWordPress @var bool $managesCode @var ?string $otherPreset @var array $databases @var bool $busy @var array $history @var ?array $job @var ?array $secret @var array $roles @var bool $mailReady @var bool $prepared @var array $errors @var array $old */
$id = (int) $site['id'];
$action = "/sites/{$id}/wordpress/action";
$git = !empty($site['deploy_repo']);
$ready = $wp !== null && $wp['core_version'];
$off = $busy || $site['status'] !== 'active' ? 'disabled' : '';
$roleLabel = static fn (string $r): string => ucwords(str_replace('_', ' ', $r));
/** One small action button: a form posting op/action/fields. */
$button = static function (string $op, string $act, array $fields, string $label, string $confirm = '', string $class = 'btn btn-sm') use ($action, $off): string {
    $html = '<form method="post" action="' . e($action) . '" class="wp-inline"' . ($confirm !== '' ? ' data-confirm="' . e($confirm) . '"' : '') . '>' . csrf_field()
        . '<input type="hidden" name="op" value="' . e($op) . '"><input type="hidden" name="action" value="' . e($act) . '">';
    foreach ($fields as $k => $v) {
        $html .= '<input type="hidden" name="' . e($k) . '" value="' . e((string) $v) . '">';
    }
    return $html . '<button class="' . e($class) . '" ' . $off . '>' . e($label) . '</button></form>';
};
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'WordPress: plugins, themes, people and updates, managed safely from here']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'wordpress']) ?>

<?php if ($secret): ?>
<section class="card secret-card">
  <header class="card-head"><h3><?= icon('key') ?> WordPress administrator</h3></header>
  <p class="muted">Copy the password now: it isn't stored and won't be shown again. Sign in once WordPress has finished installing, then change it (or add a passkey plugin).</p>
  <dl class="kv kv-wide">
    <dt>Sign in at</dt><dd><code class="copyable" data-copy="<?= e($secret['url']) ?>"><?= e($secret['url']) ?></code></dd>
    <dt>Username</dt><dd><code class="copyable" data-copy="<?= e($secret['user']) ?>"><?= e($secret['user']) ?></code></dd>
    <dt>Password</dt><dd><code class="copyable secret" data-copy="<?= e($secret['password']) ?>"><?= e($secret['password']) ?></code></dd>
  </dl>
</section>
<?php endif; ?>

<?php if ($otherPreset !== null): ?>
<section class="card"><p class="muted">This site is set up for <?= e($otherPreset) ?>, not WordPress.</p></section>

<?php elseif (!$isWordPress || ($wp !== null && in_array($wp['status'], ['installing', 'adopting', 'error'], true) && !$ready)): ?>
<?php if ($wp !== null && in_array($wp['status'], ['installing', 'adopting'], true)): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('wordpress', 18) ?> <?= $wp['status'] === 'installing' ? 'Installing WordPress…' : 'Adopting WordPress…' ?></h3></header>
  <p class="muted">The database and the site's settings are set up first, then WordPress. Follow it below; this page doesn't need to stay open.</p>
</section>
<?php elseif ($wp !== null && $wp['status'] === 'error'): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('shield', 18) ?> That didn't finish</h3></header>
  <p><?= e((string) $wp['last_error']) ?></p>
  <p class="muted">Fix what it says and try again below.</p>
</section>
<?php endif; ?>
<?php if ($wp === null || $wp['status'] === 'error'): ?>
<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('plus', 18) ?> New WordPress site</h3></header>
    <form method="post" action="/sites/<?= $id ?>/wordpress/install" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Site name</span><input name="title" value="<?= e($old['title'] ?? '') ?>" maxlength="100" required><?= field_error($errors, 'title') ?></label>
      <div class="grid-2 tight">
        <label class="field"><span>Administrator username</span><input name="admin_user" value="<?= e($old['admin_user'] ?? '') ?>" maxlength="60" autocomplete="off" spellcheck="false" required><?= field_error($errors, 'admin_user') ?></label>
        <label class="field"><span>Administrator email</span><input name="admin_email" type="email" value="<?= e($old['admin_email'] ?? '') ?>" maxlength="100" required><?= field_error($errors, 'admin_email') ?></label>
      </div>
      <label class="field"><span>Language</span>
        <select name="locale"><?php foreach (['en_GB' => 'English (UK)', 'en_US' => 'English (US)', 'cy' => 'Cymraeg', 'fr_FR' => 'Français', 'de_DE' => 'Deutsch', 'es_ES' => 'Español', 'it_IT' => 'Italiano', 'nl_NL' => 'Nederlands', 'pl_PL' => 'Polski'] as $code => $name): ?>
          <option value="<?= e($code) ?>" <?= ($old['locale'] ?? 'en_GB') === $code ? 'selected' : '' ?>><?= e($name) ?></option>
        <?php endforeach; ?></select><?= field_error($errors, 'locale') ?>
      </label>
      <label class="check"><input type="checkbox" name="woocommerce" value="1" <?= !empty($old['woocommerce']) ? 'checked' : '' ?>> Add WooCommerce (an online shop)</label>
      <?= field_error($errors, 'wordpress') ?>
      <div><button class="btn btn-primary" <?= $off ?>><?= icon('wordpress', 16) ?> Install WordPress</button></div>
      <p class="hint">Creates a database and installs the latest WordPress in this site's empty <code>public</code> folder. Its settings live in the site's environment, never in a file visitors could reach.</p>
    </form>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('upload', 18) ?> Existing WordPress site</h3></header>
    <form method="post" action="/sites/<?= $id ?>/wordpress/adopt" class="stack">
      <?= csrf_field() ?>
      <ol class="steps muted">
        <li>Copy the site's files into <code>public</code> (SFTP), wp-config.php included.</li>
        <li>Import its database: Databases → Import.</li>
        <li>Choose that database here.</li>
      </ol>
      <label class="field"><span>Database</span>
        <select name="database_id" required>
          <option value="">Choose…</option>
          <?php foreach ($databases as $d): ?><option value="<?= (int) $d['id'] ?>" <?= (int) ($old['database_id'] ?? 0) === (int) $d['id'] ? 'selected' : '' ?>><?= e($d['name']) ?></option><?php endforeach; ?>
        </select><?= field_error($errors, 'database_id') ?>
      </label>
      <div class="grid-2 tight">
        <label class="field"><span>Table prefix</span><input name="table_prefix" value="<?= e($old['table_prefix'] ?? 'wp_') ?>" maxlength="32" spellcheck="false"><?= field_error($errors, 'table_prefix') ?></label>
        <label class="field"><span>Old address <small class="muted">(optional)</small></span><input name="old_url" value="<?= e($old['old_url'] ?? '') ?>" placeholder="https://www.example.com" spellcheck="false"><?= field_error($errors, 'old_url') ?></label>
      </div>
      <div><button class="btn btn-primary" <?= $off || !$databases ? 'disabled' : '' ?>><?= icon('wordpress', 16) ?> Adopt WordPress</button></div>
      <p class="hint">The site's own wp-config.php moves out of the web root (kept in <code>tmp/</code>), the database gets a new password, and the old address is replaced with <?= e($site['domain']) ?> everywhere in the database. Everyone is signed out once: the salts are new.</p>
    </form>
  </section>
</div>
<?php endif; ?>

<?php else: ?>
<?php /* ---------------------------------------------------------------- a WordPress site */ ?>
<?php if ($git && !$prepared): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('database', 18) ?> Database and settings</h3></header>
  <p class="muted">This site's WordPress comes from its repository. ManageHost can create its database and put WordPress's settings (database, salts, address) in the site's environment, where <?= \ManageHost\Provisioning\AppPresets::of($site) === \ManageHost\Provisioning\AppPresets::BEDROCK ? 'Bedrock reads them from .env' : 'the release\'s wp-config.php finds them' ?>.</p>
  <form method="post" action="/sites/<?= $id ?>/wordpress/prepare"><?= csrf_field() ?><button class="btn btn-primary" <?= $off ?>>Create database and settings</button><?= field_error($errors, 'wordpress') ?></form>
</section>
<?php endif; ?>

<section class="card">
  <header class="card-head">
    <h3><?= icon('wordpress', 18) ?> WordPress <?= $ready ? e($wp['core_version']) : '' ?></h3>
    <div class="wp-row">
      <?= $button('refresh', '', [], 'Refresh') ?>
      <?= $button('verify', '', [], 'Check files now') ?>
    </div>
  </header>
  <?= field_error($errors, 'wordpress') ?>
  <dl class="kv kv-wide">
    <dt>Version</dt>
    <dd>
      <?php if (!$ready): ?><span class="muted">Not checked yet<?= $git ? ': deploy the site, then Refresh' : '' ?>.</span>
      <?php elseif ($wp['core_update']): ?>
        <?= e($wp['core_version']) ?> · <strong><?= e($wp['core_update']) ?> is available</strong>
        <?php if ($managesCode): ?> <?= $button('core', 'update', [], 'Update WordPress', 'Update WordPress to ' . $wp['core_update'] . '? Take a backup first if it\'s a major version.', 'btn btn-sm btn-primary') ?><?php endif; ?>
      <?php else: ?><?= e($wp['core_version']) ?> · up to date<?php endif; ?>
    </dd>
    <dt>Files</dt>
    <dd>
      <?php if (($wp['integrity'] ?? 'unknown') === 'ok'): ?><span class="chip chip-ok">match wordpress.org</span>
      <?php elseif (($wp['integrity'] ?? 'unknown') === 'changed'): ?><span class="chip chip-danger">don't match</span>
      <?php else: ?><span class="muted">not checked yet</span><?php endif; ?>
      <?php if (!empty($wp['checked_at'])): ?> <small class="muted">checked <?= e(time_ago($wp['checked_at'])) ?> · every day</small><?php endif; ?>
      <?php if (!empty($wp['problems'])): ?>
        <ul class="small"><?php foreach (array_slice($wp['problems'], 0, 20) as $p): ?><li class="mono"><?= e($p) ?></li><?php endforeach; ?></ul>
        <p class="hint">Files that differ from wordpress.org can mean a break-in. Look at them (SFTP) before reinstalling: reinstalling a plugin replaces its files with clean copies.</p>
        <?php if ($managesCode): ?><?= $button('core', 'reinstall', [], 'Reinstall core files', 'Replace WordPress\'s core files with clean copies of version ' . $wp['core_version'] . '? Plugins, themes and uploads are left alone.', 'btn btn-sm') ?><?php endif; ?>
      <?php endif; ?>
    </dd>
    <dt>Email</dt>
    <dd><?= $mailReady ? 'Sent through GhostParse.' : '<strong>Not set up.</strong> Add <code>GHOSTPARSE_API_KEY</code> (as a secret) and <code>GHOSTPARSE_FROM</code> on the <a class="link" href="/sites/' . $id . '/environment">Environment tab</a>: WordPress sends through the GhostParse API, there\'s no SMTP.' ?></dd>
    <dt>Code</dt>
    <dd class="muted"><?= $managesCode
        ? 'Installed and updated here only: wp-admin can\'t add or edit plugins, themes or WordPress, and only the PHP files installed here can run.'
        : 'From the site\'s git repository' . (\ManageHost\Provisioning\AppPresets::of($site) === \ManageHost\Provisioning\AppPresets::BEDROCK ? ' (composer.json)' : '') . ': add and update plugins there, then deploy. Activating and people are managed here.' ?></dd>
  </dl>
  <?php if ($wp !== null && $wp['last_error']): ?><p class="field-error"><?= e((string) $wp['last_error']) ?></p><?php endif; ?>
  <?php if ($managedSalts): ?>
  <form method="post" action="/sites/<?= $id ?>/wordpress/salts" class="inline" data-confirm="Give WordPress new salts? Everyone signed in, administrators included, has to sign in again."><?= csrf_field() ?>
    <button class="btn btn-sm" <?= $off ?>><?= icon('key', 15) ?> New salts (sign everyone out)</button>
  </form>
  <?php endif; ?>
</section>


<?php if ($ready): ?>
<section class="card flush">
  <header class="card-head pad">
    <h3>Plugins</h3>
    <?php if ($managesCode && array_filter($wp['plugins'], static fn ($p) => ($p['update'] ?? '') === 'available')): ?><?= $button('plugin', 'update', ['slug' => '--all'], 'Update all', 'Update every plugin with an update available?') ?><?php endif; ?>
  </header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Plugin</th><th>Version</th><th>Status</th><th class="right">Actions</th></tr></thead>
    <tbody>
    <?php foreach ($wp['plugins'] as $p): $slug = (string) $p['name']; $status = (string) $p['status']; ?>
      <tr>
        <td><strong><?= e($p['title'] ?: $slug) ?></strong><br><small class="muted mono"><?= e($slug) ?></small></td>
        <td><?= e($p['version']) ?><?= ($p['update'] ?? '') === 'available' ? '<br><small><strong>' . e($p['update_version']) . ' available</strong></small>' : '' ?></td>
        <td><span class="chip<?= $status === 'active' ? ' chip-ok' : '' ?>"><?= e($status === 'must-use' ? 'always on' : $status) ?></span></td>
        <td class="right">
          <?php if (in_array($status, ['must-use', 'dropin'], true)): ?><span class="muted small">—</span>
          <?php else: ?>
            <?= $status === 'active' ? $button('plugin', 'deactivate', ['slug' => $slug], 'Deactivate') : $button('plugin', 'activate', ['slug' => $slug], 'Activate') ?>
            <?php if ($managesCode && ($p['update'] ?? '') === 'available'): ?><?= $button('plugin', 'update', ['slug' => $slug], 'Update', '', 'btn btn-sm btn-primary') ?><?php endif; ?>
            <?php if ($managesCode && $status !== 'active'): ?><?= $button('plugin', 'delete', ['slug' => $slug], 'Delete', "Delete the plugin {$slug} and its files?", 'btn btn-sm btn-danger') ?><?php endif; ?>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php if ($managesCode): ?>
  <form method="post" action="<?= e($action) ?>" class="wp-row pad">
    <?= csrf_field() ?><input type="hidden" name="op" value="plugin"><input type="hidden" name="action" value="install">
    <label class="field grow"><span>Add a plugin</span><input name="slug" placeholder="woocommerce, or https://…/plugin.zip" spellcheck="false" maxlength="600" required></label>
    <label class="check"><input type="checkbox" name="activate" value="1" checked> Activate</label>
    <button class="btn btn-primary" <?= $off ?>>Install</button>
  </form>
  <p class="hint pad">The name from the plugin's wordpress.org address (wordpress.org/plugins/<strong>name</strong>), or an https link to a .zip for premium plugins.</p>
  <?php endif; ?>
</section>

<section class="card flush">
  <header class="card-head pad">
    <h3>Themes</h3>
    <?php if ($managesCode && array_filter($wp['themes'], static fn ($t) => ($t['update'] ?? '') === 'available')): ?><?= $button('theme', 'update', ['slug' => '--all'], 'Update all', 'Update every theme with an update available?') ?><?php endif; ?>
  </header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Theme</th><th>Version</th><th>Status</th><th class="right">Actions</th></tr></thead>
    <tbody>
    <?php foreach ($wp['themes'] as $t): $slug = (string) $t['name']; $status = (string) $t['status']; ?>
      <tr>
        <td><strong><?= e($t['title'] ?: $slug) ?></strong><br><small class="muted mono"><?= e($slug) ?></small></td>
        <td><?= e($t['version']) ?><?= ($t['update'] ?? '') === 'available' ? '<br><small><strong>' . e($t['update_version']) . ' available</strong></small>' : '' ?></td>
        <td><span class="chip<?= $status === 'active' ? ' chip-ok' : '' ?>"><?= e($status) ?></span></td>
        <td class="right">
          <?php if ($status !== 'active'): ?><?= $button('theme', 'activate', ['slug' => $slug], 'Activate', "Switch the site's theme to {$slug}?") ?><?php endif; ?>
          <?php if ($managesCode && ($t['update'] ?? '') === 'available'): ?><?= $button('theme', 'update', ['slug' => $slug], 'Update', '', 'btn btn-sm btn-primary') ?><?php endif; ?>
          <?php if ($managesCode && $status === 'inactive'): ?><?= $button('theme', 'delete', ['slug' => $slug], 'Delete', "Delete the theme {$slug}?", 'btn btn-sm btn-danger') ?><?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php if ($managesCode): ?>
  <form method="post" action="<?= e($action) ?>" class="wp-row pad">
    <?= csrf_field() ?><input type="hidden" name="op" value="theme"><input type="hidden" name="action" value="install">
    <label class="field grow"><span>Add a theme</span><input name="slug" placeholder="astra, or https://…/theme.zip" spellcheck="false" maxlength="600" required></label>
    <label class="check"><input type="checkbox" name="activate" value="1"> Activate</label>
    <button class="btn btn-primary" <?= $off ?>>Install</button>
  </form>
  <?php endif; ?>
</section>

<section class="card flush">
  <header class="card-head pad"><h3>People</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>User</th><th>Role</th><th>Since</th><th class="right">Actions</th></tr></thead>
    <tbody>
    <?php foreach ($wp['users'] as $u): $uid = (int) $u['ID']; ?>
      <tr>
        <td><strong><?= e($u['user_login']) ?></strong><br><small class="muted"><?= e($u['user_email']) ?></small></td>
        <td>
          <form method="post" action="<?= e($action) ?>" class="wp-row">
            <?= csrf_field() ?><input type="hidden" name="op" value="user"><input type="hidden" name="action" value="role"><input type="hidden" name="user_id" value="<?= $uid ?>">
            <select name="role" aria-label="Role for <?= e($u['user_login']) ?>"><?php foreach ($roles as $r): ?><option value="<?= e($r) ?>" <?= in_array($r, explode(',', (string) $u['roles']), true) ? 'selected' : '' ?>><?= e($roleLabel($r)) ?></option><?php endforeach; ?></select>
            <button class="btn btn-sm" <?= $off ?>>Change</button>
          </form>
        </td>
        <td class="muted"><?= e(substr((string) $u['user_registered'], 0, 10)) ?></td>
        <td class="right">
          <?= $button('user', 'reset', ['user_id' => $uid], 'Send password reset', "Email {$u['user_email']} a link to set a new password?") ?>
          <?php $others = array_filter($wp['users'], static fn ($o) => (int) $o['ID'] !== $uid); if ($others): ?>
          <details class="wp-inline">
            <summary class="btn btn-sm btn-danger">Remove</summary>
            <form method="post" action="<?= e($action) ?>" class="stack mt" data-confirm="Remove <?= e($u['user_login']) ?> from WordPress?">
              <?= csrf_field() ?><input type="hidden" name="op" value="user"><input type="hidden" name="action" value="delete"><input type="hidden" name="user_id" value="<?= $uid ?>">
              <label class="field"><span>Give their posts to</span><select name="reassign"><?php foreach ($others as $o): ?><option value="<?= (int) $o['ID'] ?>"><?= e($o['user_login']) ?></option><?php endforeach; ?></select></label>
              <button class="btn btn-sm btn-danger" <?= $off ?>>Remove user</button>
            </form>
          </details>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <form method="post" action="<?= e($action) ?>" class="wp-row pad">
    <?= csrf_field() ?><input type="hidden" name="op" value="user"><input type="hidden" name="action" value="create">
    <label class="field"><span>Username</span><input name="login" maxlength="60" spellcheck="false" autocomplete="off" required></label>
    <label class="field grow"><span>Email</span><input name="email" type="email" maxlength="100" required></label>
    <label class="field"><span>Role</span><select name="role"><?php foreach ($roles as $r): ?><option value="<?= e($r) ?>" <?= $r === 'editor' ? 'selected' : '' ?>><?= e($roleLabel($r)) ?></option><?php endforeach; ?></select></label>
    <button class="btn btn-primary" <?= $off ?>>Add</button>
  </form>
  <p class="hint pad">New people get an email from WordPress with a link to set their own password<?= $mailReady ? '' : ' (once email is set up)' ?>. Shop roles appear when WooCommerce is active.</p>
</section>
<?php endif; ?>
<?php endif; ?>

<?php if ($job !== null): ?>
<section class="card" id="job">
  <header class="card-head"><h3>Progress</h3><span data-job-status><?= status_badge($job['status']) ?></span></header>
  <pre class="log" data-job-log="<?= (int) $job['id'] ?>" data-job-live="<?= in_array($job['status'], ['queued', 'running'], true) ? '1' : '0' ?>"><?= e($job['log'] ?: 'Waiting for the worker to pick this up…') ?></pre>
</section>
<?php endif; ?>

<?php if ($history !== []): ?>
<section class="card">
  <header class="card-head"><h3>Recent changes</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Change</th><th>By</th><th>When</th><th>Status</th></tr></thead>
    <tbody>
    <?php foreach ($history as $h): ?>
      <tr data-href="/sites/<?= $id ?>/wordpress?job=<?= (int) $h['id'] ?>#job">
        <td><a class="link" href="/sites/<?= $id ?>/wordpress?job=<?= (int) $h['id'] ?>#job"><?= e($h['summary']) ?></a></td>
        <td class="muted"><?= e($h['user_name'] ?? 'ManageHost') ?></td>
        <td title="<?= e($h['created_at']) ?> UTC"><?= e(time_ago($h['created_at'])) ?></td>
        <td><?= status_badge($h['status']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
<?php endif; ?>
