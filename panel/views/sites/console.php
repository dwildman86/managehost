<?php /** @var array $site @var ?array $job @var string $command @var string $dir @var int $timeout @var array $servers @var int $serverId @var array $history */
$id = (int) $site['id'];
$git = !empty($site['current_release']);
$examples = ['composer install --no-dev --optimize-autoloader', 'artisan migrate --force', 'artisan optimize:clear', 'php -v', 'php -m', 'composer show --direct'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Run PHP, Composer and Artisan commands as the site']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'console']) ?>

<section class="card">
  <form method="post" action="/sites/<?= $id ?>/console" class="stack">
    <?= csrf_field() ?>
    <label class="field"><span>Command</span>
      <input name="command" value="<?= e($command) ?>" placeholder="composer install --no-dev" spellcheck="false" autocomplete="off" class="textarea-code" list="console-examples" required autofocus <?= $site['status'] !== 'active' ? 'disabled' : '' ?>>
    </label>
    <datalist id="console-examples"><?php foreach ($examples as $x): ?><option value="<?= e($x) ?>"><?php endforeach; ?></datalist>
    <div class="grid-3 tight">
      <label class="field"><span>Folder</span><input name="dir" value="<?= e($dir) ?>" placeholder="<?= $git ? 'current' : 'public' ?>" spellcheck="false" maxlength="200"></label>
      <label class="field"><span>Time limit (seconds)</span><input name="timeout" type="number" min="10" max="<?= \ManageHost\Provisioning\SiteCommand::MAX_TIMEOUT ?>" value="<?= (int) $timeout ?>"></label>
      <?php if (count($servers) > 1): ?>
        <label class="field"><span>Server</span>
          <select name="server"><?php foreach ($servers as $s): ?><option value="<?= (int) $s['server_id'] ?>" <?= (int) $s['server_id'] === $serverId ? 'selected' : '' ?>><?= e($s['server_name']) ?></option><?php endforeach; ?></select>
        </label>
      <?php endif; ?>
    </div>
    <div><button class="btn btn-primary" <?= $site['status'] !== 'active' ? 'disabled' : '' ?>><?= icon('terminal', 16) ?> Run</button></div>
    <p class="hint">
      Start with <code>php</code>, <code>composer</code> or <code>artisan</code> (short for <code>php artisan</code>).
      It runs as <code><?= e($site['system_user']) ?></code> with PHP <?= e($site['php_version']) ?>, in <code><?= $git ? 'current' : 'public' ?></code> unless you give a folder inside the site.
      There's no shell, so pipes, redirects and <code>&amp;&amp;</code> can't be used, and nothing can be typed in while it runs: Composer runs with <code>--no-interaction</code>, so add <code>--force</code> where Artisan asks for confirmation.
      <?= count($servers) > 1 ? 'With several servers it runs on one of them: files on the others are not changed. ' : '' ?>
    </p>
  </form>
</section>

<?php if ($job !== null): ?>
<section class="card">
  <header class="card-head">
    <h3><?= icon('terminal', 16) ?> <span class="mono"><?= e($command) ?></span></h3>
    <span data-job-status><?= status_badge($job['status']) ?></span>
  </header>
  <pre class="log log-tall" data-job-log="<?= (int) $job['id'] ?>" data-job-live="<?= in_array($job['status'], ['queued', 'running'], true) ? '1' : '0' ?>"><?= e($job['log'] ?: 'Waiting for the worker to pick this up…') ?></pre>
</section>
<?php endif; ?>

<?php if ($history !== []): ?>
<section class="card">
  <header class="card-head"><h3>Recent commands</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Command</th><th>By</th><th>Started</th><th>Status</th></tr></thead>
    <tbody>
    <?php foreach ($history as $h): ?>
      <tr data-href="/sites/<?= $id ?>/console?job=<?= (int) $h['id'] ?>">
        <td><a class="link mono" href="/sites/<?= $id ?>/console?job=<?= (int) $h['id'] ?>"><?= e(mb_strimwidth($h['command'], 0, 80, '…')) ?></a><?= $h['dir'] !== '' ? ' <small class="muted">in ' . e($h['dir']) . '</small>' : '' ?></td>
        <td class="muted"><?= e($h['user_name'] ?? 'CLI') ?></td>
        <td title="<?= e($h['created_at']) ?> UTC"><?= e(time_ago($h['created_at'])) ?></td>
        <td><?= status_badge($h['status']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
<?php endif; ?>
