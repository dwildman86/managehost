<?php /** @var array $phpVersions @var array $customers @var int $preselect @var array $old @var array $errors @var array $user */
$selected = (int) ($old['user_id'] ?? $preselect);
?>
<div class="narrow">
<section class="card">
  <header class="card-head"><h3>Create a site</h3></header>
  <form method="post" action="/sites" class="stack">
    <?= csrf_field() ?>
    <label class="field">
      <span>Domain</span>
      <input name="domain" value="<?= e($old['domain'] ?? '') ?>" placeholder="example.com" autocomplete="off" spellcheck="false" required autofocus>
      <small class="hint">Use the bare domain or a subdomain (blog.example.com). If the zone isn't on Cloudflare yet, it is added to the platform account and you'll get nameservers to set at your registrar.</small>
      <?= field_error($errors, 'domain') ?>
    </label>
    <fieldset class="field">
      <span>Application</span>
      <div class="segmented">
        <label><input type="radio" name="app_type" value="website" <?= ($old['app_type'] ?? 'website') === 'website' ? 'checked' : '' ?>><span>Website</span></label>
        <label><input type="radio" name="app_type" value="wordpress" <?= ($old['app_type'] ?? '') === 'wordpress' ? 'checked' : '' ?>><span><?= icon('wordpress', 14) ?> WordPress</span></label>
        <label><input type="radio" name="app_type" value="api" <?= ($old['app_type'] ?? '') === 'api' ? 'checked' : '' ?>><span>API or app backend</span></label>
      </div>
      <small class="hint">Sets the Cloudflare protection for a new zone. APIs get no browser challenges (servers, mobile apps and webhooks can't solve them) and an API rate limit instead.</small>
      <?= field_error($errors, 'app_type') ?>
    </fieldset>
    <fieldset class="field wp-new">
      <span>WordPress</span>
      <div class="segmented">
        <label><input type="radio" name="wp_mode" value="new" <?= ($old['wp_mode'] ?? 'new') === 'new' ? 'checked' : '' ?>><span>Install a new WordPress</span></label>
        <label><input type="radio" name="wp_mode" value="existing" <?= ($old['wp_mode'] ?? '') === 'existing' ? 'checked' : '' ?>><span>Move an existing site in</span></label>
      </div>
      <div class="stack wp-new-fields">
        <label class="field"><span>Site name</span><input name="title" value="<?= e($old['title'] ?? '') ?>" maxlength="100"><?= field_error($errors, 'title') ?></label>
        <div class="grid-2 tight">
          <label class="field"><span>Administrator username</span><input name="admin_user" value="<?= e($old['admin_user'] ?? '') ?>" maxlength="60" autocomplete="off" spellcheck="false"><?= field_error($errors, 'admin_user') ?></label>
          <label class="field"><span>Administrator email</span><input name="admin_email" type="email" value="<?= e($old['admin_email'] ?? '') ?>" maxlength="100"><?= field_error($errors, 'admin_email') ?></label>
        </div>
        <label class="check"><input type="checkbox" name="woocommerce" value="1" <?= !empty($old['woocommerce']) ? 'checked' : '' ?>> Add WooCommerce (an online shop)</label>
        <small class="hint">WordPress is installed as soon as the site is ready. The administrator's password is shown once, on the next page.</small>
      </div>
      <small class="hint wp-existing-hint">The site is created empty, then its WordPress tab shows the steps: copy the files in, import the database, adopt.</small>
    </fieldset>
    <label class="check">
      <input type="checkbox" name="include_www" value="1" <?= ($old === [] || !empty($old['include_www'])) ? 'checked' : '' ?>>
      <span>Also serve <code>www.</code> (adds a proxied CNAME and includes it on the certificate)</span>
    </label>
    <fieldset class="stack tight bare-fieldset">
      <legend class="small muted">DNS</legend>
      <label class="check"><input type="radio" name="dns" value="platform" <?= ($old['dns'] ?? 'platform') !== 'own' ? 'checked' : '' ?>> <span><strong>We host the DNS</strong> (recommended): you point the domain's nameservers at us, and we keep its records right, including moving visitors to Cloudflare if our edge ever goes down.</span></label>
      <label class="check"><input type="radio" name="dns" value="own" <?= ($old['dns'] ?? '') === 'own' ? 'checked' : '' ?> <?= empty($edgeInService) ? 'disabled' : '' ?>> <span><strong>Keep my own DNS</strong>: you set A and AAAA records at your own provider to the WILDYE edge servers' addresses, shown once the site is created. The site is always on the WILDYE firewall.<?= empty($edgeInService) ? ' <em>(Needs an edge server in service.)</em>' : '' ?></span></label>
      <?= field_error($errors ?? [], 'dns') ?>
    </fieldset>
    <?php if (($user['role'] ?? '') === 'admin'): ?>
    <label class="check">
      <input type="checkbox" name="prepare_first" value="1" <?= !empty($old['prepare_first']) ? 'checked' : '' ?>>
      <span><strong>Prepare first</strong>: set the site up (SFTP, files, databases) without touching the domain's DNS. Press <em>Go live</em> on the site when it's ready. (Even without this, existing DNS records are never replaced without asking.)</span>
    </label>
    <?php endif; ?>
    <?php if (($user['role'] ?? '') === 'admin' && !empty($networkStorage)): ?>
    <label class="check">
      <input type="checkbox" name="network_files" value="1" <?= ($old === [] || !empty($old['network_files'])) ? 'checked' : '' ?>>
      <span>Keep the site's files on <strong>network storage</strong>: the whole <code>public/</code> folder, so files uploaded over SFTP are on the storage from the start. (Sites deployed from git keep code locally and put their shared paths there instead.)</span>
    </label>
    <?php endif; ?>
    <label class="field">
      <span>PHP version</span>
      <div class="segmented">
        <?php foreach ($phpVersions as $i => $v): ?>
          <label><input type="radio" name="php_version" value="<?= e($v) ?>" <?= (($old['php_version'] ?? $phpVersions[0]) === $v) ? 'checked' : '' ?>><span>PHP <?= e($v) ?></span></label>
        <?php endforeach; ?>
      </div>
      <?= field_error($errors, 'php_version') ?>
    </label>
    <?php if (($user['role'] ?? '') === 'admin'): ?>
    <label class="field">
      <span>Customer</span>
      <select name="user_id">
        <option value="<?= (int) $user['id'] ?>">Internal — no customer</option>
        <?php foreach ($customers as $c): ?>
          <option value="<?= (int) $c['id'] ?>" <?= $selected === (int) $c['id'] ? 'selected' : '' ?>><?= e($c['company'] ?: $c['name']) ?><?= $c['company'] ? ' (' . e($c['name']) . ')' : '' ?></option>
        <?php endforeach; ?>
      </select>
      <small class="hint">The site, its DNS zone and databases belong to this customer. <a class="link" href="/customers">Add a customer</a></small>
    </label>
    <?php endif; ?>

    <div class="callout">
      <strong>What happens next</strong>
      <ol class="steps">
        <li>A dedicated Linux user and PHP-FPM pool are created.</li>
        <li>Proxied DNS records are created in Cloudflare and the zone is set to <em>Full (strict)</em>.</li>
        <li>A 15-year Cloudflare Origin CA certificate is issued for the origin.</li>
        <li>Nginx is configured, tested and reloaded.</li>
      </ol>
    </div>
    <div class="actions">
      <a class="btn" href="/sites">Cancel</a>
      <button class="btn btn-primary"><?= icon('zap') ?> Create site</button>
    </div>
  </form>
</section>
</div>
