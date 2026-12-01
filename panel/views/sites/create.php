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
        <label><input type="radio" name="app_type" value="api" <?= ($old['app_type'] ?? '') === 'api' ? 'checked' : '' ?>><span>API or app backend</span></label>
      </div>
      <small class="hint">Sets the Cloudflare protection for a new zone. APIs get no browser challenges (servers, mobile apps and webhooks can't solve them) and an API rate limit instead.</small>
      <?= field_error($errors, 'app_type') ?>
    </fieldset>
    <label class="check">
      <input type="checkbox" name="include_www" value="1" <?= ($old === [] || !empty($old['include_www'])) ? 'checked' : '' ?>>
      <span>Also serve <code>www.</code> (adds a proxied CNAME and includes it on the certificate)</span>
    </label>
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
