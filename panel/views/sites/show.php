<?php /** @var array $site @var ?array $zone @var array $nameServers @var array $databases @var array $jobs @var array $phpVersions @var string $home @var bool $busy @var array $user @var array $errors */
$isAdmin = $user['role'] === 'admin';
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= e(strtoupper($site['domain'][0])) ?></span>
    <div>
      <h2><?= e($site['domain']) ?> <?= status_badge($site['status']) ?></h2>
      <p class="muted">PHP <?= e($site['php_version']) ?> · <?= e($site['system_user']) ?><?= $isAdmin ? ' · ' . e($site['owner_email']) : '' ?></p>
    </div>
  </div>
  <div class="site-actions">
    <?php if ($site['status'] === 'active' || $site['status'] === 'suspended'): ?>
      <a class="btn" href="https://<?= e($site['domain']) ?>" target="_blank" rel="noopener"><?= icon('external') ?> Visit</a>
    <?php endif; ?>
    <?php if ($site['status'] === 'error'): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/action"><?= csrf_field() ?><input type="hidden" name="action" value="retry"><button class="btn btn-primary"><?= icon('refresh') ?> Retry provisioning</button></form>
    <?php endif; ?>
  </div>
</section>

<?php if ($site['status'] === 'error' && $site['status_message']): ?>
  <div class="alert alert-error"><strong>Provisioning failed:</strong> <?= e($site['status_message']) ?></div>
<?php endif; ?>
<?php if ($busy): ?>
  <div class="alert alert-info" data-autorefresh="4000">A change to this site is in progress. This page refreshes automatically.</div>
<?php endif; ?>
<?php if ($zone && $zone['status'] === 'pending' && $nameServers): ?>
  <div class="alert alert-warning">
    <strong>Point <?= e($zone['name']) ?> at Cloudflare.</strong> At your domain registrar, set the nameservers to:
    <span class="ns-list"><?php foreach ($nameServers as $ns): ?><code class="copyable" data-copy="<?= e($ns) ?>"><?= e($ns) ?></code><?php endforeach; ?></span>
    The site goes live once Cloudflare sees the change (usually minutes, up to 24 hours).
  </div>
<?php endif; ?>

<div class="grid-3">
  <section class="card">
    <header class="card-head"><h3><?= icon('server') ?> Hosting</h3></header>
    <dl class="kv">
      <dt>Document root</dt><dd><code class="copyable" data-copy="<?= e($home) ?>/public"><?= e($home) ?>/public</code></dd>
      <dt>Logs</dt><dd><code><?= e($home) ?>/logs</code></dd>
      <dt>Web server</dt><dd>Nginx → PHP-FPM (ondemand)</dd>
      <dt>Created</dt><dd><?= e(date('M j, Y', strtotime($site['created_at']))) ?></dd>
    </dl>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/php" class="inline-form">
      <?= csrf_field() ?>
      <select name="php_version" <?= $busy ? 'disabled' : '' ?>>
        <?php foreach ($phpVersions as $v): ?><option value="<?= e($v) ?>" <?= $v === $site['php_version'] ? 'selected' : '' ?>>PHP <?= e($v) ?></option><?php endforeach; ?>
      </select>
      <button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Switch</button>
    </form>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('lock') ?> SSL / TLS</h3></header>
    <dl class="kv">
      <dt>Edge</dt><dd>Cloudflare Universal SSL</dd>
      <dt>Mode</dt><dd><?= $zone ? '<span class="chip chip-ok">Full (strict)</span>' : '<span class="muted">set during provisioning</span>' ?></dd>
      <dt>Origin cert</dt><dd><?= $site['cf_cert_id'] ? 'Cloudflare Origin CA' : '<span class="muted">not issued</span>' ?></dd>
      <dt>Expires</dt><dd><?= $site['cert_expires_at'] ? e(date('M j, Y', strtotime($site['cert_expires_at']))) : '—' ?></dd>
      <dt>Origin pulls</dt><dd><?= ($zone['aop_enabled'] ?? 0) ? '<span class="chip chip-ok">Authenticated</span>' : '<span class="muted">off</span>' ?></dd>
    </dl>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/action" data-confirm="Issue a new Origin CA certificate and revoke the current one?">
      <?= csrf_field() ?><input type="hidden" name="action" value="reissue">
      <button class="btn btn-sm" <?= $busy || $site['status'] === 'pending' ? 'disabled' : '' ?>><?= icon('refresh') ?> Reissue certificate</button>
    </form>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('cloud') ?> Cloudflare</h3></header>
    <?php if ($zone): ?>
      <dl class="kv">
        <dt>Zone</dt><dd><?= e($zone['name']) ?></dd>
        <dt>Status</dt><dd><?= status_badge($zone['status']) ?></dd>
        <dt>Proxy</dt><dd><span class="chip chip-cf">Proxied</span></dd>
      </dl>
      <a class="btn btn-sm" href="/dns/<?= (int) $zone['id'] ?>">Manage DNS</a>
    <?php else: ?>
      <p class="muted">The zone is linked during provisioning.</p>
    <?php endif; ?>
  </section>
</div>

<section class="card">
  <header class="card-head"><h3><?= icon('database') ?> Databases</h3><a class="link" href="/databases">Manage</a></header>
  <?php if (!$databases): ?>
    <p class="muted">No databases are linked to this site. <a class="link" href="/databases">Create one</a>.</p>
  <?php else: ?>
    <ul class="list">
      <?php foreach ($databases as $d): ?>
        <li class="list-row"><span class="grow mono"><?= e($d['name']) ?></span><?= status_badge($d['status']) ?></li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Activity</h3></header>
  <?= \ManageHost\Core\View::capture('partials/jobs-table', ['jobs' => $jobs]) ?>
</section>

<section class="card danger-zone">
  <header class="card-head"><h3>Danger zone</h3></header>
  <div class="danger-row">
    <?php if ($isAdmin): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/action">
        <?= csrf_field() ?>
        <?php if ($site['status'] === 'suspended'): ?>
          <input type="hidden" name="action" value="unsuspend"><button class="btn" <?= $busy ? 'disabled' : '' ?>><?= icon('play') ?> Restore site</button>
        <?php else: ?>
          <input type="hidden" name="action" value="suspend"><button class="btn" <?= $busy || $site['status'] !== 'active' ? 'disabled' : '' ?>><?= icon('pause') ?> Suspend site</button>
        <?php endif; ?>
      </form>
    <?php endif; ?>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/delete" class="inline-form">
      <?= csrf_field() ?>
      <input name="confirm" placeholder="Type <?= e($site['domain']) ?> to confirm" autocomplete="off" required>
      <button class="btn btn-danger" <?= $site['status'] === 'deleting' ? 'disabled' : '' ?>><?= icon('trash') ?> Delete site</button>
    </form>
  </div>
  <p class="hint">Deleting removes the vhost, PHP pool, DNS records and Linux user, revokes the certificate and archives the files to the server's backup folder. Linked databases are kept.</p>
</section>
