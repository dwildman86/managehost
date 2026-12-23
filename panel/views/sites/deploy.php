<?php /** @var array $site @var array $deployments @var array $available @var string $webhookUrl @var bool $inProgress @var array $servers @var array $user @var array $errors @var array $old */
$isAdmin = $user['role'] === 'admin';
$id = (int) $site['id'];
$v = static fn (string $k, mixed $default = '') => $old[$k] ?? ($site[$k] ?? $default);
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= e(strtoupper($site['domain'][0])) ?></span>
    <div>
      <h2><?= e($site['domain']) ?> <?= status_badge($site['status']) ?></h2>
      <p class="muted"><?= $site['deploy_repo'] ? e($site['deploy_repo']) . ' · ' . e($site['deploy_branch']) : 'No repository connected' ?></p>
    </div>
  </div>
  <div class="site-actions">
    <?php if ($site['deploy_repo']): ?>
      <form method="post" action="/sites/<?= $id ?>/deploy"><?= csrf_field() ?><button class="btn btn-primary" <?= $inProgress || $site['status'] !== 'active' ? 'disabled' : '' ?>><?= icon('git') ?> Deploy <?= e($site['deploy_branch']) ?></button></form>
    <?php endif; ?>
  </div>
</section>

<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'deploy']) ?>

<?= field_error($errors, 'deploy') ?>
<?php if ($inProgress): ?>
  <div class="alert alert-info" data-autorefresh="4000">A deployment is in progress. This page refreshes automatically.</div>
<?php endif; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('layers') ?> Releases</h3>
    <?php if ($site['current_release']): ?><span class="chip chip-ok">live: <?= e($site['current_release']) ?></span><?php endif; ?>
  </header>
  <?php if (!$deployments): ?>
    <p class="muted"><?= $site['deploy_repo'] ? 'No deployments yet. The first deploy moves the document root to the release’s ' . e($site['docroot']) . '/ folder.' : 'Connect a repository below to deploy with git: every deploy builds a fresh release, switches all servers at once, and keeps earlier releases for instant rollback.' ?></p>
  <?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Release</th><th>Commit</th><th>Started</th><th>By</th><th>Status</th><th></th></tr></thead>
      <tbody>
      <?php
      $live = null;
      foreach ($deployments as $x) {
          if ($x['release_id'] === $site['current_release'] && $x['status'] === 'active') {
              $live = $x;
              break;
          }
      }
      $relLine = static fn (array $r): string => ($r['commit_sha'] ? substr((string) $r['commit_sha'], 0, 7) : $r['release_id']);
      $relNote = static fn (array $r): string => trim(mb_strimwidth((string) ($r['commit_message'] ?? ''), 0, 60, '…'));
      ?>
      <?php foreach ($deployments as $d): ?>
        <tr data-href="/deployments/<?= (int) $d['id'] ?>">
          <td><a class="link mono" href="/deployments/<?= (int) $d['id'] ?>"><?= e($d['release_id']) ?></a><?= $d['kind'] === 'rollback' ? ' <span class="chip">' . icon('rewind', 12) . ' rollback</span>' : '' ?></td>
          <td><?php if ($d['commit_sha']): ?><span class="sha"><?= e(substr($d['commit_sha'], 0, 10)) ?></span> <small class="muted"><?= e(mb_strimwidth((string) $d['commit_message'], 0, 60, '…')) ?></small><?php else: ?><span class="muted">—</span><?php endif; ?></td>
          <td title="<?= e($d['started_at']) ?> UTC"><?= e(time_ago($d['started_at'])) ?></td>
          <td class="muted"><?= $d['trigger_type'] === 'webhook' ? 'git push' : e($d['user_name'] ?? '—') ?></td>
          <td><?= status_badge($d['status'] === 'active' ? 'active' : ($d['status'] === 'superseded' ? 'done' : $d['status']), $d['status'] === 'superseded' ? 'previous' : null) ?><?= match ($d['guard_status'] ?? null) {
              'watching' => ' ' . status_badge('running', 'watching'),
              'rolled_back' => ' ' . status_badge('error', 'rolled back by guard'),
              'regressed' => ' ' . status_badge('degraded', 'made things worse'),
              default => '',
          } ?></td>
          <td class="right">
            <?php if (in_array($d['status'], ['superseded', 'active'], true) && $d['release_id'] !== $site['current_release'] && in_array($d['release_id'], $available, true)): ?>
              <form method="post" action="/sites/<?= $id ?>/deploy/<?= (int) $d['id'] ?>/rollback" data-confirm="Roll back to <?= e($relLine($d)) ?>? Every server switches to this release. It's still on disk, so it takes seconds. Database changes made since aren't undone." data-confirm-action="Roll back now"><?= csrf_field() ?>
                <template data-confirm-body><ul class="sheet-rows">
                  <?php if ($live): ?><li><span class="sheet-k">From</span><span><b class="mono"><?= e($relLine($live)) ?></b><small><?= e($relNote($live)) ?><?= $relNote($live) !== '' ? ' · ' : '' ?>live since <?= e(time_ago($live['finished_at'] ?? $live['started_at'])) ?></small></span></li><?php endif; ?>
                  <li><span class="sheet-k">To</span><span><b class="mono"><?= e($relLine($d)) ?></b><small><?= e($relNote($d)) ?><?= $relNote($d) !== '' ? ' · ' : '' ?>deployed <?= e(time_ago($d['started_at'])) ?></small></span></li>
                </ul></template><button class="btn btn-sm" <?= $inProgress ? 'disabled' : '' ?>><?= icon('rewind', 15) ?> Roll back</button></form>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
    <?php if (count($servers) > 1): ?>
      <p class="hint">Served by <?= count($servers) ?> servers: <?= e(implode(', ', array_map(static fn ($s) => $s['name'] . ($s['release_id'] ? " ({$s['release_id']})" : ''), $servers))) ?>. Releases build on every server first and switch together.</p>
    <?php endif; ?>
  <?php endif; ?>
</section>

<?php if ($site['deploy_repo']): $guard = (string) ($site['deploy_guard'] ?? 'rollback'); ?>
<section class="card">
  <header class="card-head"><h3><?= icon('shield') ?> Deploy guard</h3>
    <?= $guard === 'off' ? status_badge('off', 'Off') : status_badge('active', $guard === 'rollback' ? 'Rolls back' : 'Alerts') ?>
  </header>
  <p class="muted">For <?= intdiv(\ManageHost\Apm\DeployGuard::window(), 60) ?> minutes after a deploy goes live, the site is compared with the hour before: server errors, new application errors and response times. If the release clearly made things worse, it is <?= $guard === 'rollback' ? 'switched back to the previous release and' : '' ?> reported to administrators with the reason.</p>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/deploy/guard" class="actions actions-start">
      <?= csrf_field() ?>
      <select name="deploy_guard" aria-label="Deploy guard">
        <option value="rollback"<?= $guard === 'rollback' ? ' selected' : '' ?>>Roll back automatically</option>
        <option value="alert"<?= $guard === 'alert' ? ' selected' : '' ?>>Alert only</option>
        <option value="off"<?= $guard === 'off' ? ' selected' : '' ?>>Off</option>
      </select>
      <button class="btn btn-sm">Save</button>
    </form>
    <p class="hint">A rollback switches the code only. If a release ran database migrations that the previous code can't work with, choose <em>Alert only</em>.</p>
  <?php endif; ?>
</section>
<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('key') ?> Deploy key</h3>
      <?php if ($isAdmin): ?><form method="post" action="/sites/<?= $id ?>/deploy/key" data-confirm="Generate a new deploy key? Deploys fail until you add it to the repository."><?= csrf_field() ?><button class="btn btn-sm"><?= icon('refresh', 15) ?> Rotate</button></form><?php endif; ?>
    </header>
    <p class="muted">Add this as a <strong>read-only deploy key</strong> on the repository. The private half never leaves the platform unencrypted.</p>
    <code class="copyable small block" data-copy="<?= e($site['deploy_key_public']) ?>"><?= e($site['deploy_key_public']) ?></code>
  </section>
  <section class="card">
    <header class="card-head"><h3><?= icon('zap') ?> Deploy on push</h3>
      <?php if ($isAdmin): ?><form method="post" action="/sites/<?= $id ?>/deploy/webhook" data-confirm="Generate a new webhook secret? Pushes are ignored until you update it."><?= csrf_field() ?><button class="btn btn-sm"><?= icon('refresh', 15) ?> New secret</button></form><?php endif; ?>
    </header>
    <dl class="kv kv-wide">
      <dt>Payload URL</dt><dd><code class="copyable small" data-copy="<?= e($webhookUrl) ?>"><?= e($webhookUrl) ?></code></dd>
      <dt>Content type</dt><dd><code>application/json</code></dd>
      <?php if ($isAdmin): ?><dt>Secret</dt><dd><code class="copyable small secret" data-copy="<?= e($site['webhook_secret']) ?>"><?= e($site['webhook_secret']) ?></code></dd><?php endif; ?>
    </dl>
    <p class="hint">GitHub: signed with the secret (X-Hub-Signature-256). GitLab: use the secret as the token. Only pushes to <code><?= e($site['deploy_branch']) ?></code> deploy.</p>
  </section>
</div>
<?php endif; ?>

<?php if ($isAdmin): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('settings') ?> Repository and build</h3></header>
  <form method="post" action="/sites/<?= $id ?>/deploy/settings" class="stack">
    <?= csrf_field() ?>
    <div class="grid-2 tight">
      <label class="field"><span>Repository</span>
        <input name="deploy_repo" value="<?= e($v('deploy_repo')) ?>" placeholder="git@github.com:acme/app.git" spellcheck="false" autocomplete="off">
        <?= field_error($errors, 'deploy_repo') ?></label>
      <label class="field"><span>Branch</span>
        <input name="deploy_branch" value="<?= e($v('deploy_branch', 'main') ?: 'main') ?>" spellcheck="false">
        <?= field_error($errors, 'deploy_branch') ?></label>
    </div>
    <label class="field"><span>Application</span>
      <select name="app_preset">
        <option value="">Any application (settings below)</option>
        <?php foreach (\ManageHost\Provisioning\AppPresets::LABELS as $key => $label): ?>
          <option value="<?= e($key) ?>" <?= (string) $v('app_preset') === $key ? 'selected' : '' ?>><?= e($label) ?></option>
        <?php endforeach; ?>
      </select>
      <small class="hint"><strong>GhostParse Desk</strong>: serves the repository's top folder with Desk's private files blocked, keeps <code>storage/</code> and the settings file with the encryption key (<code>shared/desk/</code>) outside the releases and in backups, runs <code>due.php</code> every minute, and leaves updates to deploys. The web root below is then ignored.</small>
      <?= field_error($errors, 'app_preset') ?></label>
    <div class="grid-2 tight">
      <label class="field"><span>Web root inside the repository</span>
        <input name="docroot" value="<?= e($v('docroot', 'public')) ?>" spellcheck="false">
        <small class="hint">Laravel and Symfony: <code>public</code>. Only this folder is served.</small>
        <?= field_error($errors, 'docroot') ?></label>
      <label class="field"><span>Releases to keep</span>
        <input name="keep_releases" type="number" min="2" max="20" value="<?= (int) $v('keep_releases', 5) ?>">
        <small class="hint">Older releases are removed after each deploy. Rollback reaches any kept release.</small>
        <?= field_error($errors, 'keep_releases') ?></label>
    </div>
    <label class="field"><span>Build commands</span>
      <textarea name="build_commands" rows="4" class="textarea-code" spellcheck="false" placeholder="composer install --no-dev --optimize-autoloader&#10;npm ci && npm run build"><?= e($v('build_commands')) ?></textarea>
      <small class="hint">Run in each new release on every server, as the site user, with PHP <?= e($site['php_version']) ?> first on the PATH. Any failing line stops the deploy before anything goes live.</small>
      <?= field_error($errors, 'build_commands') ?></label>
    <label class="field"><span>Release commands</span>
      <textarea name="release_commands" rows="3" class="textarea-code" spellcheck="false" placeholder="php artisan migrate --force"><?= e($v('release_commands')) ?></textarea>
      <small class="hint">Run once per deploy, on one server, after the build and before the switch. Use for database migrations.</small>
      <?= field_error($errors, 'release_commands') ?></label>
    <label class="field"><span>Where shared paths live</span>
      <select name="shared_storage"<?= $site['shared_storage'] === 'network' ? ' disabled' : '' ?>>
        <option value="local" <?= $site['shared_storage'] !== 'network' ? 'selected' : '' ?>>Each server's local disk</option>
        <option value="network" <?= $site['shared_storage'] === 'network' ? 'selected' : '' ?>>Network file storage, shared by every server</option>
      </select>
      <?php if ($site['shared_storage'] === 'network'): ?><input type="hidden" name="shared_storage" value="network"><?php endif; ?>
      <small class="hint">Network storage keeps uploads identical on every server, which autoscaling and multi-server sites need. Switching copies today's files across with the next deploy. Shared paths under the web root are readable by every site user on the servers (they are public over HTTP anyway); the others stay private to this site.</small>
      <?= field_error($errors, 'shared_storage') ?></label>
    <label class="field"><span>Shared paths</span>
      <textarea name="shared_paths" rows="3" class="textarea-code" spellcheck="false" placeholder="storage&#10;public/uploads"><?= e($v('shared_paths')) ?></textarea>
      <small class="hint">One per line. Kept between releases in <code>shared/</code>. <code>.env</code> is linked automatically when environment variables are set.</small>
      <?= field_error($errors, 'shared_paths') ?></label>
    <div><button class="btn btn-primary">Save</button></div>
  </form>
</section>
<?php endif; ?>
