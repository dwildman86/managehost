<?php /** @var array $site @var array $files @var string $file @var array $servers @var int $serverId @var int $lines @var string $filter @var array $job @var array $user */
$pending = in_array($job['status'], ['queued', 'running'], true);
$id = (int) $site['id'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Recent log lines, read on the server that wrote them']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'logs']) ?>

<section class="card">
  <form method="get" action="/sites/<?= $id ?>/logs" class="toolbar">
    <label class="sr-only" for="log-file">Log file</label>
    <select id="log-file" name="file" onchange="this.form.submit()">
      <?php foreach ($files as $name => $label): ?><option value="<?= e($name) ?>" <?= $name === $file ? 'selected' : '' ?>><?= e($label) ?> — <?= e($name) ?></option><?php endforeach; ?>
    </select>
    <?php if (count($servers) > 1): ?>
      <label class="sr-only" for="log-server">Server</label>
      <select id="log-server" name="server" onchange="this.form.submit()">
        <?php foreach ($servers as $s): ?><option value="<?= (int) $s['server_id'] ?>" <?= (int) $s['server_id'] === $serverId ? 'selected' : '' ?>><?= e($s['server_name']) ?></option><?php endforeach; ?>
      </select>
    <?php else: ?><input type="hidden" name="server" value="<?= $serverId ?>"><?php endif; ?>
    <label class="sr-only" for="log-lines">Lines</label>
    <select id="log-lines" name="lines" onchange="this.form.submit()">
      <?php foreach ([100, 200, 500, 1000, 2000] as $n): ?><option value="<?= $n ?>" <?= $n === $lines ? 'selected' : '' ?>>Last <?= $n ?></option><?php endforeach; ?>
    </select>
    <input name="q" value="<?= e($filter) ?>" placeholder="Filter (e.g. 500, Exception)" aria-label="Filter lines" spellcheck="false">
    <button class="btn btn-sm"><?= icon('refresh', 15) ?> Refresh</button>
  </form>
  <?php if ($pending): ?>
    <p class="muted" data-autorefresh="1500">Reading <?= e($file) ?>…</p>
  <?php elseif ($job['status'] === 'failed'): ?>
    <div class="alert alert-error">Could not read the log: <?= e(trim((string) $job['log'])) ?></div>
  <?php elseif (trim((string) $job['log']) === ''): ?>
    <p class="muted"><?= $filter !== '' ? 'No lines match that filter.' : 'This log is empty.' ?></p>
  <?php else: ?>
    <pre class="log-pre log-tall"><?= e((string) $job['log']) ?></pre>
    <p class="hint"><?= substr_count((string) $job['log'], "\n") + 1 ?> line(s), newest last<?= $job['finished_at'] ? ' · read ' . e(time_ago($job['finished_at'])) : '' ?>.</p>
  <?php endif; ?>
</section>
