<?php /** @var array $site @var ?array $secret @var array $vars @var ?array $parent @var array $stagings @var bool $pending @var array $user @var array $errors @var array $old */
$isAdmin = $user['role'] === 'admin';
$id = (int) $site['id'];
$isStaging = ($site['environment'] ?? 'production') === 'staging';
$subtitle = $isStaging && $parent ? 'Staging for <a class="link" href="/sites/' . (int) $parent['id'] . '/environment">' . e($parent['domain']) . '</a>' : 'Environment variables, secrets and staging';
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => $subtitle]) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'environment']) ?>

<?php if ($secret): ?>
<?= \ManageHost\Core\View::capture('partials/secret-card', ['secret' => $secret, 'note' => 'Copy it now.']) ?>
<?php endif; ?>
<?php if ($pending): ?><div class="alert alert-info" data-autorefresh="4000">Publishing to the servers…</div><?php endif; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('key') ?> Variables</h3><span class="muted small">written to <code>shared/.env</code></span></header>
  <?php if ($vars): $editable = array_filter($vars, static fn ($v) => !(int) $v['managed']); ?>
    <form method="post" action="/sites/<?= $id ?>/env/edit" class="env-edit">
      <?= csrf_field() ?>
      <?= field_error($errors, 'env_edit') ?>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Name</th><th>Value</th><th>Secret</th><th>Updated</th><th>Remove</th></tr></thead>
        <tbody>
        <?php foreach ($vars as $v): $vid = (int) $v['id']; $val = (string) $v['value']; ?>
          <?php if ((int) $v['managed']): ?>
            <tr class="dimmed">
              <td class="mono"><?= e($v['name']) ?> <span class="chip">platform</span></td>
              <td><?php if ((int) $v['is_secret']): ?><span class="chip"><?= icon('lock', 12) ?> secret</span><?php else: ?><code class="small"><?= e(mb_strimwidth($val, 0, 80, '…')) ?></code><?php endif; ?></td>
              <td class="muted small">set by the platform</td>
              <td class="muted small"><?= e(time_ago($v['updated_at'])) ?></td>
              <td></td>
            </tr>
          <?php else: ?>
            <tr>
              <td><input name="vars[<?= $vid ?>][name]" value="<?= e($v['name']) ?>" aria-label="Name" spellcheck="false" autocomplete="off" class="textarea-code" style="min-width:12rem"></td>
              <td style="width:50%">
                <?php if ((int) $v['is_secret']): ?>
                  <input name="vars[<?= $vid ?>][value]" value="" placeholder="•••••• unchanged – type to replace" aria-label="New value for <?= e($v['name']) ?>" spellcheck="false" autocomplete="new-password" class="textarea-code" style="width:100%">
                <?php elseif (str_contains($val, "\n")): ?>
                  <textarea name="vars[<?= $vid ?>][value]" rows="3" aria-label="Value of <?= e($v['name']) ?>" spellcheck="false" class="textarea-code" style="width:100%"><?= e($val) ?></textarea>
                <?php else: ?>
                  <input name="vars[<?= $vid ?>][value]" value="<?= e($val) ?>" aria-label="Value of <?= e($v['name']) ?>" spellcheck="false" autocomplete="off" class="textarea-code" style="width:100%">
                <?php endif; ?>
              </td>
              <td><label class="check"><input type="checkbox" name="vars[<?= $vid ?>][secret]" value="1"<?= (int) $v['is_secret'] ? ' checked' : '' ?>> <span class="sr-only">Secret</span></label></td>
              <td class="muted small"><?= e(time_ago($v['updated_at'])) ?></td>
              <td><label class="check"><input type="checkbox" name="vars[<?= $vid ?>][remove]" value="1"> <span class="sr-only">Remove <?= e($v['name']) ?></span></label></td>
            </tr>
          <?php endif; ?>
        <?php endforeach; ?>
        </tbody>
      </table></div>
      <?php if ($editable): ?>
        <p class="hint">Edit names and values in place, then save. Secret values can't be shown: leave the box empty to keep one, or type a new value to replace it. Untick <em>Secret</em> and type the value to make it a plain variable.</p>
        <div class="mt"><button class="btn btn-primary btn-sm">Save changes</button></div>
      <?php endif; ?>
    </form>
  <?php else: ?>
    <p class="muted">No variables yet.</p>
  <?php endif; ?>
  <h4 class="mt">Add a variable</h4>
  <form method="post" action="/sites/<?= $id ?>/env" class="stack mt">
    <?= csrf_field() ?>
    <div class="grid-2 tight">
      <label class="field"><span>Name</span><input name="env_name" value="<?= e($old['env_name'] ?? '') ?>" placeholder="APP_KEY" spellcheck="false" autocomplete="off" class="textarea-code"><?= field_error($errors, 'env_name') ?></label>
      <label class="field"><span>Value</span><input name="env_value" placeholder="value" spellcheck="false" autocomplete="off" class="textarea-code"><?= field_error($errors, 'env_value') ?></label>
    </div>
    <label class="check"><input type="checkbox" name="env_secret" value="1" checked> <span>Secret – encrypted at rest and never shown again</span></label>
    <div><button class="btn btn-sm"><?= icon('plus', 15) ?> Save variable</button></div>
  </form>
  <details class="mt">
    <summary class="link">Paste a .env file</summary>
    <form method="post" action="/sites/<?= $id ?>/env/import" class="stack mt">
      <?= csrf_field() ?>
      <textarea name="env_import" rows="6" class="textarea-code" spellcheck="false" placeholder="APP_NAME=Acme&#10;APP_KEY=base64:…"></textarea>
      <?= field_error($errors, 'env_import') ?>
      <p class="hint">Names containing KEY, SECRET, TOKEN, PASSWORD and similar are stored as secrets.</p>
      <div><button class="btn btn-sm">Import</button></div>
    </form>
  </details>
  <p class="hint">Changes are published to every server and workers restart to pick them up. If your framework caches configuration at build time, deploy again after changing variables.</p>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('lock') ?> Password protection</h3><?= $site['basic_auth_user'] ? status_badge('active', 'On') : status_badge('off', 'Off') ?></header>
    <p class="muted"><?= $site['basic_auth_user'] ? 'Visitors need the username <code>' . e($site['basic_auth_user']) . '</code> and its password.' : 'Ask visitors for a username and password before anything loads – useful for previews.' ?></p>
    <?php if ($isAdmin): ?>
      <div class="danger-row">
        <form method="post" action="/sites/<?= $id ?>/protection"><?= csrf_field() ?><input type="hidden" name="enabled" value="1"><button class="btn btn-sm"><?= icon('key', 15) ?> <?= $site['basic_auth_user'] ? 'New password' : 'Turn on' ?></button></form>
        <?php if ($site['basic_auth_user']): ?>
          <form method="post" action="/sites/<?= $id ?>/protection" data-confirm="Make the site public?"><?= csrf_field() ?><input type="hidden" name="enabled" value="0"><button class="btn btn-sm">Turn off</button></form>
        <?php endif; ?>
      </div>
    <?php endif; ?>
  </section>

  <?php if ($isStaging && empty($site['deploy_repo']) && $parent): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('layers') ?> Files from production</h3></header>
    <p class="muted">This staging site started with a copy of <?= e($parent['domain']) ?>'s files. Copy them across again to start over from what's live: staging's current files are <strong>replaced</strong>.</p>
    <div class="alert alert-warning small">Copied files keep production's config, so they connect to <strong>production's database</strong> unless you point them at staging's own.</div>
    <?php if ($isAdmin): ?>
      <form method="post" action="/sites/<?= $id ?>/staging/copy" data-confirm="Replace <?= e($site['domain']) ?>'s files with a fresh copy of <?= e($parent['domain']) ?>'s?"><?= csrf_field() ?><button class="btn btn-sm" <?= $pending ? 'disabled' : '' ?>><?= icon('refresh', 15) ?> Copy production files to staging</button></form>
    <?php endif; ?>
  </section>
  <?php endif; ?>

  <?php if (!$isStaging): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('layers') ?> Staging</h3></header>
    <?php if ($stagings): ?>
      <ul class="list">
        <?php foreach ($stagings as $s): ?>
          <li class="list-row"><span class="grow"><a class="link" href="/sites/<?= (int) $s['id'] ?>"><?= e($s['domain']) ?></a><small class="muted"><?= $s['deploy_branch'] ? 'branch ' . e($s['deploy_branch']) : '' ?></small></span><?= status_badge($s['status']) ?></li>
        <?php endforeach; ?>
      </ul>
    <?php elseif (empty($site['deploy_repo'])): ?>
      <p class="muted">A password-protected copy on its own hostname, with a <strong>copy of this site's files</strong> (and its variables and workers). Change files there over SFTP without touching the live site, and copy production's files across again whenever you like.</p>
      <div class="alert alert-warning small">The copied files are an exact copy, so their config still connects to <strong>this site's database</strong>. Before changing anything on staging, give it its own database: create one, import a copy of production's (Databases → Import), and point staging's config at it.</div>
    <?php else: ?>
      <p class="muted">A password-protected copy on its own hostname: same build settings, workers and variables (copied), its own files, databases and releases.</p>
    <?php endif; ?>
    <?php if ($isAdmin): ?>
      <form method="post" action="/sites/<?= $id ?>/staging" class="stack mt">
        <?= csrf_field() ?>
        <div class="grid-2 tight">
          <label class="field"><span>Hostname</span><div class="input-affix"><input name="staging_label" value="<?= e($old['staging_label'] ?? 'staging') ?>" spellcheck="false"><span class="muted">.<?= e($site['domain']) ?></span></div><?= field_error($errors, 'staging_label') ?></label>
          <?php if (!empty($site['deploy_repo'])): ?>
          <label class="field"><span>Deploys branch</span><input name="staging_branch" value="<?= e($old['staging_branch'] ?? 'staging') ?>" spellcheck="false"><?= field_error($errors, 'staging_branch') ?></label>
          <?php endif; ?>
        </div>
        <?= field_error($errors, 'staging') ?>
        <div><button class="btn btn-sm"><?= icon('plus', 15) ?> Create staging</button></div>
      </form>
    <?php endif; ?>
  </section>
  <?php endif; ?>
</div>
