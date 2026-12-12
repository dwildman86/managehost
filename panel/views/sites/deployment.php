<?php /** @var array $site @var array $d @var array $nodes @var array $jobs @var array $user */
$running = in_array($d['status'], ['queued', 'building', 'built'], true);
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= icon($d['kind'] === 'rollback' ? 'rewind' : 'git') ?></span>
    <div>
      <h2><?= $d['kind'] === 'rollback' ? 'Rollback' : 'Deployment' ?> #<?= (int) $d['id'] ?> <?= status_badge($d['status'] === 'superseded' ? 'done' : $d['status'], $d['status'] === 'superseded' ? 'previous' : null) ?></h2>
      <p class="muted"><a class="link" href="/sites/<?= (int) $site['id'] ?>/deploy"><?= e($site['domain']) ?></a> · release <span class="mono"><?= e($d['release_id']) ?></span><?= $d['commit_sha'] ? ' · <span class="sha">' . e(substr($d['commit_sha'], 0, 12)) . '</span> ' . e((string) $d['commit_message']) : '' ?></p>
    </div>
  </div>
</section>
<?php if ($running): ?><div class="alert alert-info" data-autorefresh="3000">Working… this page refreshes automatically.</div><?php endif; ?>
<?php if (!empty($d['guard_status'])): ?>
  <?php if ($d['guard_status'] === 'watching'): ?><div class="alert alert-info">Deploy guard is watching this release until <?= e(substr((string) $d['guard_until'], 11, 5)) ?> UTC: server errors, new application errors and response times, against the hour before.</div>
  <?php elseif ($d['guard_status'] === 'rolled_back'): ?><div class="alert alert-error"><strong>Rolled back by the deploy guard.</strong> <?= e((string) $d['guard_note']) ?> <a class="link" href="/sites/<?= (int) $site['id'] ?>/errors">See the errors</a></div>
  <?php elseif ($d['guard_status'] === 'regressed'): ?><div class="alert alert-error"><strong>This release made things worse.</strong> <?= e((string) $d['guard_note']) ?> <a class="link" href="/sites/<?= (int) $site['id'] ?>/errors">See the errors</a></div>
  <?php else: ?><div class="alert alert-success">Deploy guard: <?= e((string) $d['guard_note']) ?></div><?php endif; ?>
<?php endif; ?>
<?php if ($d['status'] === 'failed' && $d['error']): ?><div class="alert alert-error"><strong>Nothing went live.</strong> <?= e($d['error']) ?></div><?php endif; ?>

<?php foreach ($nodes as $n): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('server') ?> <?= e($n['server_name']) ?></h3><?= status_badge($n['status'] === 'built' ? 'done' : $n['status'], $n['status'] === 'built' ? 'built' : null) ?></header>
  <?php if ($n['log']): ?><pre class="log-pre"><?= e($n['log']) ?></pre><?php else: ?><p class="muted"><?= $d['kind'] === 'rollback' ? 'Switching to the kept release – no build needed.' : 'Waiting to start.' ?></p><?php endif; ?>
</section>
<?php endforeach; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Steps</h3></header>
  <?= \ManageHost\Core\View::capture('partials/jobs-table', ['jobs' => $jobs]) ?>
</section>
