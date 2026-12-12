<?php /** @var array $site @var array $workers @var int $servers @var bool $pending @var array $health @var array $user @var array $errors @var array $old */
$isAdmin = $user['role'] === 'admin';
$id = (int) $site['id'];
$home = rtrim((string) config('paths.sites_root', '/home/sites'), '/') . '/' . $site['system_user'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Queue workers, scheduler and Redis' . ($servers > 1 ? " across {$servers} servers" : '')]) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'app']) ?>
<?php if ($pending): ?><div class="alert alert-info" data-autorefresh="4000">Applying changes on the server<?= $servers > 1 ? 's' : '' ?>…</div><?php endif; ?>
<?php if ($site['status'] === 'suspended'): ?><div class="alert alert-warning">This site is suspended: workers and the scheduler are stopped until it is restored.</div><?php endif; ?>

<?php
$healthProblems = array_merge(...array_map(static fn ($h) => $h['problems'], $health ?: [['problems' => []]]));
$shows = array_filter($health, static fn ($h) => (int) $h['scheduler_here'] || (int) $h['workers_expected'] > 0 || (int) $h['queue_db']);
?>
<?php if ($shows): ?>
<section class="card" id="health">
  <header class="card-head"><h3><?= icon('activity') ?> Background jobs</h3><?= $healthProblems ? status_badge('error', count($healthProblems) === 1 ? '1 problem' : count($healthProblems) . ' problems') : status_badge('active', 'Healthy') ?></header>
  <?php foreach ($healthProblems as [, $sentence]): ?><div class="alert alert-error"><?= e($sentence) ?></div><?php endforeach; ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><?php if (count($shows) > 1): ?><th>Server</th><?php endif; ?><th>Scheduler</th><th>Workers</th><th>Queue waiting</th><th>Failed jobs (1h / 24h)</th></tr></thead>
    <tbody>
    <?php foreach ($shows as $h): ?>
      <tr>
        <?php if (count($shows) > 1): ?><td><?= e($h['server_name']) ?></td><?php endif; ?>
        <td><?php if (!(int) $h['scheduler_here']): ?><span class="muted">–</span>
          <?php elseif ($h['scheduler_last_run'] === null): ?><span class="muted">Not run yet</span>
          <?php else: ?><?= e(substr((string) $h['scheduler_last_run'], 11, 5)) ?> UTC<?= (int) $h['scheduler_exit'] !== 0 ? ' <small class="muted">(exit ' . (int) $h['scheduler_exit'] . ')</small>' : '' ?><?php endif; ?></td>
        <td><?php if ((int) $h['workers_expected'] > 0): ?><?= (int) $h['workers_running'] ?> of <?= (int) $h['workers_expected'] ?> running<?= $h['workers_failing'] ? '<br><small class="muted">' . e($h['workers_failing']) . '</small>' : '' ?><?php else: ?><span class="muted">–</span><?php endif; ?></td>
        <td><?php if ($h['queue_waiting'] !== null): ?><?= number_format((int) $h['queue_waiting']) ?><?= (int) $h['queue_waiting'] > 0 ? ' <small class="muted">oldest ' . e(\ManageHost\Provisioning\AppHealth::ago((int) $h['queue_oldest_seconds'])) . '</small>' : '' ?><?php else: ?><span class="muted">–</span><?php endif; ?></td>
        <td><?php if ($h['failed_24h'] !== null): ?><?= number_format((int) $h['failed_1h']) ?> / <?= number_format((int) $h['failed_24h']) ?><?= $h['failed_last'] ? '<br><small class="muted" title="' . e((string) $h['failed_last_at']) . ' UTC">' . e(mb_strimwidth((string) $h['failed_last'], 0, 140, '…')) . '</small>' : '' ?><?php else: ?><span class="muted">–</span><?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <p class="hint">Checked every minute on each server. Queue figures come from Laravel's <code>jobs</code> and <code>failed_jobs</code> tables (the database queue driver); you're alerted when the scheduler stops, workers stay down, jobs pile up or many fail.</p>
</section>
<?php endif; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('refresh') ?> Queue workers</h3><span class="muted small">Supervisor keeps them running</span></header>
  <?php if ($workers): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Name</th><th>Command</th><th>Processes</th><th>Log</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($workers as $w): ?>
        <tr>
          <td><strong><?= e($w['name']) ?></strong></td>
          <td><code class="small"><?= e($w['command']) ?></code></td>
          <td><?= (int) $w['processes'] ?><?= $servers > 1 ? ' <small class="muted">× ' . $servers . ' servers</small>' : '' ?></td>
          <td><a class="link small" href="/sites/<?= $id ?>/logs?file=worker-<?= e($w['name']) ?>.log">worker-<?= e($w['name']) ?>.log</a></td>
          <td class="right"><?php if ($isAdmin): ?>
            <form method="post" action="/sites/<?= $id ?>/workers/<?= (int) $w['id'] ?>/delete" data-confirm="Stop and remove the “<?= e($w['name']) ?>” workers?"><?= csrf_field() ?><button class="icon-btn danger" aria-label="Remove worker"><?= icon('trash', 16) ?></button></form>
          <?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php else: ?>
    <p class="muted">No workers. Add one to process queued jobs in the background – it is restarted automatically if it crashes, and gracefully after every deploy.</p>
  <?php endif; ?>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/workers" class="stack mt">
      <?= csrf_field() ?>
      <div class="grid-3 tight">
        <label class="field"><span>Name</span><input name="worker_name" value="<?= e($old['worker_name'] ?? 'default') ?>" maxlength="40" spellcheck="false"><?= field_error($errors, 'worker_name') ?></label>
        <label class="field grow-2"><span>Command</span><input name="worker_command" value="<?= e($old['worker_command'] ?? '') ?>" placeholder="php artisan queue:work --sleep=3 --tries=3 --max-time=3600" spellcheck="false" class="textarea-code"><?= field_error($errors, 'worker_command') ?></label>
        <label class="field"><span>Processes</span><input name="worker_processes" type="number" min="1" max="16" value="<?= (int) ($old['worker_processes'] ?? 1) ?>"><?= field_error($errors, 'worker_processes') ?></label>
      </div>
      <p class="hint">Runs as <code><?= e($site['system_user']) ?></code> in the live release with PHP <?= e($site['php_version']) ?>. Saving an existing name updates it.</p>
      <div><button class="btn btn-sm"><?= icon('plus', 15) ?> Save worker</button></div>
    </form>
  <?php endif; ?>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('activity') ?> Scheduler</h3><?= $site['scheduler_command'] ? status_badge('active', 'Every minute') : status_badge('off', 'Off') ?></header>
    <?php if ($isAdmin): ?>
      <form method="post" action="/sites/<?= $id ?>/scheduler" class="stack">
        <?= csrf_field() ?>
        <input name="scheduler_command" value="<?= e($old['scheduler_command'] ?? (string) $site['scheduler_command']) ?>" placeholder="php artisan schedule:run" spellcheck="false" class="textarea-code">
        <?= field_error($errors, 'scheduler_command') ?>
        <div><button class="btn btn-sm">Save</button></div>
      </form>
    <?php else: ?>
      <p><?= $site['scheduler_command'] ? '<code>' . e($site['scheduler_command']) . '</code>' : '<span class="muted">Not configured.</span>' ?></p>
    <?php endif; ?>
    <p class="hint">Runs every minute<?= $servers > 1 ? ' on one server only, so tasks never run twice' : '' ?>. Output goes to <code>logs/scheduler.log</code>. Leave empty to turn it off.</p>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('database') ?> Redis</h3><?= (int) $site['redis_enabled'] ? status_badge('active', 'Running') : status_badge('off', 'Off') ?></header>
    <?php if ($isAdmin): ?>
      <form method="post" action="/sites/<?= $id ?>/redis" class="stack">
        <?= csrf_field() ?>
        <label class="check"><input type="checkbox" name="redis_enabled" value="1" <?= (int) $site['redis_enabled'] ? 'checked' : '' ?>> <span>Private Redis for this site</span></label>
        <label class="field"><span>Memory limit (MB)</span><input name="redis_maxmemory_mb" type="number" min="16" max="8192" value="<?= (int) $site['redis_maxmemory_mb'] ?>"><?= field_error($errors, 'redis_maxmemory_mb') ?></label>
        <div><button class="btn btn-sm">Apply</button></div>
      </form>
    <?php endif; ?>
    <p class="hint">Password-protected and private to this site; connection details appear on the Environment tab as <code>REDIS_HOST</code>, <code>REDIS_PORT</code> and <code>REDIS_PASSWORD</code>.<?= $servers > 1 ? ' With several servers, one instance on the first server serves them all over the private network.' : '' ?> Keys are never evicted, so queued jobs are safe; size it for your queues and cache.</p>
  </section>
</div>
