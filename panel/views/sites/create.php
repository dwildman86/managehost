<?php /** @var array $phpVersions @var array $owners @var array $old @var array $errors */ ?>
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
    <label class="check">
      <input type="checkbox" name="include_www" value="1" <?= ($old === [] || !empty($old['include_www'])) ? 'checked' : '' ?>>
      <span>Also serve <code>www.</code> (adds a proxied CNAME and includes it on the certificate)</span>
    </label>
    <label class="field">
      <span>PHP version</span>
      <div class="segmented">
        <?php foreach ($phpVersions as $i => $v): ?>
          <label><input type="radio" name="php_version" value="<?= e($v) ?>" <?= (($old['php_version'] ?? $phpVersions[0]) === $v) ? 'checked' : '' ?>><span>PHP <?= e($v) ?></span></label>
        <?php endforeach; ?>
      </div>
      <?= field_error($errors, 'php_version') ?>
    </label>
    <?php if ($owners): ?>
    <label class="field">
      <span>Owner</span>
      <select name="user_id">
        <?php foreach ($owners as $o): ?>
          <option value="<?= (int) $o['id'] ?>" <?= (int) ($old['user_id'] ?? $user['id']) === (int) $o['id'] ? 'selected' : '' ?>><?= e($o['name']) ?> (<?= e($o['email']) ?>)</option>
        <?php endforeach; ?>
      </select>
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
