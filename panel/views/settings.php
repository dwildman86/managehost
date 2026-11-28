<?php /** @var array $settings @var ?array $update @var array $updates */ ?>
<div class="narrow-wide stack">
<section class="card" id="updates">
  <header class="card-head"><h3><?= icon('refresh') ?> Updates</h3>
    <?php if ($update && $update['available']): ?><span class="badge badge-warning">Update available</span>
    <?php elseif ($update && !$update['error']): ?><span class="badge badge-success">Up to date</span>
    <?php else: ?><span class="badge badge-neutral">Not checked</span><?php endif; ?>
  </header>
  <dl class="kv kv-wide">
    <dt>Running</dt><dd>v<?= e(MH_VERSION) ?></dd>
    <dt>Latest release</dt><dd><?= $update && $update['latest'] ? 'v' . e($update['latest']) : '—' ?></dd>
    <dt>Last checked</dt><dd><?= $update ? e(time_ago(date('Y-m-d H:i:s', strtotime($update['checked_at'])))) : 'never' ?><?= $update && $update['error'] ? ' <span class="text-danger small">(' . e($update['error']) . ')</span>' : '' ?></dd>
  </dl>
  <p class="hint">Updates run on the server as root, so they are started from SSH:
    <code class="copyable" data-copy="sudo mh self-update">sudo mh self-update</code>. The panel shows a maintenance page for the few seconds the update takes; hosted sites keep running. A failed update rolls back automatically.</p>
  <?php if ($updates): ?>
    <ul class="list mt">
      <?php foreach ($updates as $u): ?>
        <li class="list-row"><span class="grow"><?= $u['action'] === 'panel.update' ? status_badge('done', 'Updated') : status_badge('failed', 'Rolled back') ?> <span class="mono small"><?= e($u['details']) ?></span></span><span class="muted small"><?= e(time_ago($u['created_at'])) ?></span></li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('server') ?> Server configuration</h3>
    <form method="post" action="/settings/verify"><?= csrf_field() ?><button class="btn btn-sm"><?= icon('cloud') ?> Test Cloudflare token</button></form>
  </header>
  <dl class="kv kv-wide">
    <?php foreach ($settings as $k => $v): ?><dt><?= e($k) ?></dt><dd><?= e($v) ?></dd><?php endforeach; ?>
  </dl>
  <p class="hint">Edit <code>/etc/managehost/config.php</code> on the server to change these, then run <code>systemctl restart managehost-worker</code>.</p>
</section>
</div>
