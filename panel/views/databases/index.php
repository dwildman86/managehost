<?php /** @var array $customers @var array $databases @var array $sites @var string $prefix @var ?array $secret @var string $host @var array $user @var array $errors @var array $old */ ?>
<?php if ($secret): ?>
<section class="card secret-card">
  <header class="card-head"><h3><?= icon('key') ?> <?= e($secret['title']) ?></h3></header>
  <p class="muted">Copy the password now — it is not stored and won't be shown again. It takes effect within a few seconds.</p>
  <dl class="kv kv-wide">
    <dt>Host</dt><dd><code class="copyable" data-copy="<?= e($host) ?>"><?= e($host) ?></code> <small class="muted">(or 127.0.0.1, port 3306)</small></dd>
    <dt>Database</dt><dd><code class="copyable" data-copy="<?= e($secret['database']) ?>"><?= e($secret['database']) ?></code></dd>
    <dt>Username</dt><dd><code class="copyable" data-copy="<?= e($secret['user']) ?>"><?= e($secret['user']) ?></code></dd>
    <dt>Password</dt><dd><code class="copyable secret" data-copy="<?= e($secret['password']) ?>"><?= e($secret['password']) ?></code></dd>
  </dl>
</section>
<?php endif; ?>

<div class="grid-side">
  <section class="card flush">
    <header class="card-head pad"><h3>Percona databases</h3></header>
    <?php if (!$databases): ?>
      <div class="empty small"><span class="empty-icon"><?= icon('database', 28) ?></span><p>No databases yet.</p></div>
    <?php else: ?>
    <div class="table-wrap">
    <table class="table">
      <thead><tr><th>Database / user</th><th>Site</th><?php if ($user['role'] === 'admin'): ?><th>Customer</th><?php endif; ?><th>Table changes</th><th>Status</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($databases as $d): ?>
        <tr>
          <td class="mono"><strong><?php if ($d['status'] === 'active'): ?><a class="link" href="/databases/<?= (int) $d['id'] ?>/data"><?= e($d['name']) ?></a><?php else: ?><?= e($d['name']) ?><?php endif; ?></strong></td>
          <td><?= $d['domain'] ? '<a class="link" href="/sites/' . (int) $d['site_id'] . '">' . e($d['domain']) . '</a>' : '<span class="muted">—</span>' ?></td>
          <?php if ($user['role'] === 'admin'): ?><td class="small"><?= $d['owner_role'] === 'customer' ? '<a class="link" href="/customers/' . (int) $d['user_id'] . '">' . e($d['owner_name']) . '</a>' : '<span class="muted">Internal</span>' ?></td><?php endif; ?>
          <td class="small"><?php if ($d['schema_changes'] === 'always'): ?><span class="badge badge-warning" title="The app's user can create, alter and drop tables at any time">Any time</span><?php elseif ($d['schema_open_until'] !== null && strtotime($d['schema_open_until'] . ' UTC') > time()): ?><span class="badge badge-info" title="Until <?= e($d['schema_open_until']) ?> UTC">Open for a deploy</span><?php else: ?><span class="badge badge-success" title="The app's user works with rows; tables change only during deploys and console commands">Deploys only</span><?php endif; ?></td>
          <td><?= status_badge($d['status']) ?></td>
          <td class="right nowrap">
            <details class="menu">
              <summary class="icon-btn" aria-label="Actions">⋯</summary>
              <div class="menu-body">
                <?php if ($d['status'] === 'active'): ?><a class="menu-item" href="/databases/<?= (int) $d['id'] ?>/data"><?= icon('list', 15) ?> Browse, query and export…</a><?php endif; ?>
                <?php if ($user['role'] === 'admin' && $d['status'] === 'active'): ?><a class="menu-item" href="/databases/<?= (int) $d['id'] ?>/import"><?= icon('upload', 15) ?> Import SQL file…</a><?php endif; ?>
                <form method="post" action="/databases/<?= (int) $d['id'] ?>/password" data-confirm="Generate a new password for <?= e($d['db_user']) ?>? Apps using the old one will stop connecting.">
                  <?= csrf_field() ?><button class="menu-item" <?= $d['status'] !== 'active' ? 'disabled' : '' ?>><?= icon('key', 15) ?> Reset password</button>
                </form>
                <?php $next = $d['schema_changes'] === 'always' ? 'deploys' : 'always'; ?>
                <form method="post" action="/databases/<?= (int) $d['id'] ?>/schema" data-confirm="<?= $next === 'always' ? 'Let ' . e($d['db_user']) . ' create, alter and drop tables at any time? Only needed by apps that change their own tables (WordPress plugins do). A single SQL injection could then drop the database.' : 'Limit ' . e($d['db_user']) . ' to working with rows? Tables then change only while a deploy\'s release commands or a console command run.' ?>">
                  <?= csrf_field() ?><input type="hidden" name="schema_changes" value="<?= $next ?>"><button class="menu-item" <?= $d['status'] !== 'active' ? 'disabled' : '' ?>><?= icon('shield', 15) ?> <?= $next === 'always' ? 'Allow table changes any time' : 'Table changes during deploys only' ?></button>
                </form>
                <?php if ($user['role'] === 'admin' && $d['status'] === 'active' && $d['site_id'] !== null && \ManageHost\Backup\PointInTime::enabled()): ?>
                <form method="post" action="/databases/<?= (int) $d['id'] ?>/rewind" class="stack-sm" data-confirm="Put <?= e($d['name']) ?> back as it was at that moment? Changes made since then are undone (its current contents are backed up first).">
                  <?= csrf_field() ?>
                  <label class="small muted" for="rewind-<?= (int) $d['id'] ?>">Put back to (UTC)</label>
                  <input id="rewind-<?= (int) $d['id'] ?>" type="datetime-local" name="at" step="1" required max="<?= gmdate('Y-m-d\TH:i') ?>">
                  <button class="menu-item"><?= icon('rewind', 15) ?> Restore to a moment</button>
                </form>
                <?php endif; ?>
                <form method="post" action="/databases/<?= (int) $d['id'] ?>/delete" class="stack-sm"
                      data-confirm="Drop <?= e($d['name']) ?>? Every table and row in it is deleted and its database user is removed."
                      data-confirm-type="<?= e($d['name']) ?>" data-confirm-action="Drop database" data-confirm-tone="danger">
                  <?= csrf_field() ?>
                  <input name="confirm" placeholder="Type <?= e($d['name']) ?>" autocomplete="off" required data-confirm-inline>
                  <button class="menu-item danger"><?= icon('trash', 15) ?> Drop database</button>
                </form>
              </div>
            </details>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    </div>
    <?php endif; ?>
  </section>

  <section class="card">
    <header class="card-head"><h3>New database</h3></header>
    <form method="post" action="/databases" class="stack">
      <?= csrf_field() ?>
      <label class="field">
        <span>Name</span>
        <div class="input-prefix"><span><?= ($user['role'] ?? '') === 'admin' ? 'u&lt;id&gt;_' : e($prefix) ?></span><input name="name" value="<?= e($old['name'] ?? '') ?>" placeholder="shop" pattern="[a-z][a-z0-9_]{0,15}" maxlength="16" required></div>
        <small class="hint">The database and its user share this name<?= ($user['role'] ?? '') === 'admin' ? ", prefixed with the owning customer's ID" : '' ?>.</small>
        <?= field_error($errors, 'name') ?>
      </label>
      <label class="field">
        <span>Link to site <small class="muted">(optional)</small></span>
        <select name="site_id">
          <option value="">None</option>
          <?php foreach ($sites as $s): ?><option value="<?= (int) $s['id'] ?>"><?= e($s['domain']) ?><?= ($user['role'] ?? '') === 'admin' && $s['owner_role'] === 'customer' ? ' — ' . e($s['owner_name']) : '' ?></option><?php endforeach; ?>
        </select>
        <?= field_error($errors, 'site_id') ?>
      </label>
      <?php if ($customers): ?>
      <label class="field">
        <span>Or owned by customer <small class="muted">(when not linked to a site)</small></span>
        <select name="owner_id">
          <option value="">Internal — no customer</option>
          <?php foreach ($customers as $c): ?><option value="<?= (int) $c['id'] ?>"><?= e($c['company'] ?: $c['name']) ?></option><?php endforeach; ?>
        </select>
      </label>
      <?php endif; ?>
      <button class="btn btn-primary"><?= icon('plus') ?> Create database</button>
      <p class="hint">utf8mb4 · InnoDB · the user can read and write rows in this database only. Tables are created and changed during deploys and console commands (WordPress sites, and databases not linked to a site, keep full rights).</p>
    </form>
  </section>
</div>
