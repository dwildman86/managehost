<?php /** @var array $hosts @var array $servers @var ?array $patching @var array $cloud @var array $user @var array $errors */ ?>
<section class="card flush">
  <header class="card-head"><h3><?= icon('server') ?> Servers</h3>
    <div class="danger-row">
      <form method="post" action="/servers/patch-all" data-confirm="Install security updates on every server, one at a time (the control server last)? Highly available sites move to their other servers while each one is patched; servers reboot if an update needs it.">
        <?= csrf_field() ?><input type="hidden" name="mode" value="security"><input type="hidden" name="reboot" value="1">
        <button class="btn btn-sm" <?= $patching ? 'disabled' : '' ?>><?= icon('shield', 15) ?> Patch all (security)</button>
      </form>
      <a class="btn btn-sm btn-primary" href="/servers/new"><?= icon('plus', 15) ?> Add server</a>
    </div>
  </header>
  <?php $room = array_sum(array_column($hosts, 'room')); ?>
  <p class="hint" style="padding: 0 16px">Shared hosting: room for <strong><?= (int) $room ?></strong> more sites on <?= count($hosts) ?> shared host<?= count($hosts) === 1 ? '' : 's' ?><?= $hosts ? ' (' . e(implode(', ', array_map(static fn ($h) => $h['name'] . ': ' . ($h['why'] ?? $h['room'] . ' free'), $hosts))) . ')' : '' ?>. New sites go to the one with the most room<?= $cloud['enabled'] && config('hosting.auto_grow', true) ? ', and another is built at Katapult when room runs low' : '' ?>.</p>
  <?php if ($patching): ?><div class="alert alert-info alert-inset" data-autorefresh="5000">Patching <?= e($patching['name']) ?> (<?= e($patching['status']) ?>)…</div><?php endif; ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Server</th><th>Status</th><th>Address</th><th>Sites</th><th>Load</th><th>Memory</th><th>Disk</th><th>Updates</th></tr></thead>
    <tbody>
    <?php foreach ($servers as $s):
      $mem = $s['mem_total_mb'] ? round($s['mem_used_mb'] / $s['mem_total_mb'] * 100) : null;
      $disk = (float) $s['disk_total_gb'] > 0 ? round((float) $s['disk_used_gb'] / (float) $s['disk_total_gb'] * 100) : null; ?>
      <tr data-href="/servers/<?= (int) $s['id'] ?>">
        <td><a class="link" href="/servers/<?= (int) $s['id'] ?>"><strong><?= e($s['name']) ?></strong></a>
          <small class="muted"><?= ($s['kind'] ?? 'web') === 'edge' ? 'WILDYE edge server' : (($s['kind'] ?? 'web') === 'email' ? 'API email server · GhostParse' : ($s['role'] === 'control' ? 'control plane' : ($s['customer'] ? 'own server · ' . e($s['customer']) : 'shared node'))) ?><?= $s['provider'] === 'katapult' ? ' · Katapult' : '' ?><?= (int) ($s['shared_host'] ?? 0) ? ' · shared host' : '' ?><?= (int) $s['autoscale_pool'] ? ' · pool' : '' ?><?= ($s['kind'] ?? 'web') === 'email' && ($m = json_decode((string) ($s['email_status'] ?? ''), true)) && isset($m['health']) ? ($m['health']['ok'] ? '' : ' · <span class="badge badge-danger">GhostParse down</span>') : '' ?></small></td>
        <td><?= status_badge($s['status'] === 'offline' ? 'failed' : ($s['status'] === 'pending' ? 'pending' : 'active'), ucfirst($s['status'])) ?><?= !$s['public_key'] && $s['role'] === 'node' ? ' <span class="chip">' . ($s['provider'] === 'katapult' ? 'setting itself up' : 'awaiting approval') . '</span>' : '' ?></td>
        <td class="mono small"><?= e($s['private_ip'] ?: ($s['public_ipv4'] ?: '—')) ?></td>
        <td><?= (int) $s['sites'] ?></td>
        <td class="mono small"><?= $s['load1'] !== null ? e($s['load1']) . ' / ' . (int) $s['cpu_count'] : '—' ?></td>
        <td><?= $mem === null ? '—' : $mem . '%' ?></td>
        <td><?= $disk === null ? '—' : $disk . '%' ?></td>
        <td><?php if ($s['updates_checked_at'] === null): ?><span class="muted">—</span><?php else: ?>
          <?= (int) $s['security_updates'] > 0 ? '<span class="badge badge-warning">' . icon('shield', 12) . ' ' . (int) $s['security_updates'] . ' security</span>' : ((int) $s['pending_updates'] > 0 ? (int) $s['pending_updates'] . ' pending' : '<span class="badge badge-success">Up to date</span>') ?>
          <?= (int) $s['reboot_required'] ? ' <span class="badge badge-warning">reboot</span>' : '' ?>
        <?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
<section class="card">
  <header class="card-head"><h3><?= icon('cloud') ?> Cloud servers (Katapult)</h3>
    <?php if ($cloud['enabled']): ?>
      <form method="post" action="/servers/cloud" data-confirm="Create a <?= (int) $cloud['memory'] ?> GB pool server at Katapult now? It is billed by Katapult from now until it is removed."><?= csrf_field() ?>
        <button class="btn btn-sm" <?= $cloud['live'] >= $cloud['max'] ? 'disabled' : '' ?>><?= icon('plus', 15) ?> Create a pool server</button></form>
    <?php endif; ?>
  </header>
  <?= field_error($errors, 'cloud') ?>
  <?php if (!$cloud['enabled']): ?>
    <p class="muted">Off. With Katapult set up, autoscaling creates <?= (int) $cloud['memory'] ?> GB pool servers when the pool is full and removes them once they’ve been empty for a while. See <code>docs/KATAPULT.md</code>.</p>
  <?php else: ?>
    <p class="muted"><?= (int) $cloud['live'] ?> of at most <?= (int) $cloud['max'] ?> cloud servers in use. When a busy site finds no room in the pool, autoscaling starts a stopped server or creates a <?= (int) $cloud['memory'] ?> GB one; servers left empty for <?= (int) config('katapult.idle_minutes', 60) ?> minutes are <?= config('katapult.idle_action', 'stop') === 'stop' ? 'shut down (and deleted after ' . (int) config('katapult.stopped_days', 30) . ' days stopped)' : 'deleted' ?><?= (int) config('katapult.min_nodes', 0) > 0 ? ', keeping ' . (int) config('katapult.min_nodes', 0) : '' ?>.</p>
    <?php if ($cloud['recent']): ?>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Server</th><th>State</th><th>Detail</th><th>Created</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($cloud['recent'] as $c):
          $badge = ['ready' => 'active', 'failed' => 'failed', 'destroyed' => 'off', 'stopped' => 'off'][$c['provider_state']] ?? 'pending'; ?>
          <tr>
            <td><a class="link" href="/servers/<?= (int) $c['id'] ?>"><?= e($c['name']) ?></a></td>
            <td><?= status_badge($badge, ucfirst((string) $c['provider_state'])) ?></td>
            <td class="small"><?= e((string) $c['provider_message']) ?></td>
            <td class="small muted"><?= e(substr((string) $c['provider_created_at'], 0, 16)) ?></td>
            <td class="right"><?php if (in_array($c['provider_state'], ['ready', 'failed', 'stopped'], true)): ?>
              <form method="post" action="/servers/<?= (int) $c['id'] ?>/cloud-destroy" data-confirm="Remove <?= e($c['name']) ?> and delete its VM at Katapult?"><?= csrf_field() ?><button class="icon-btn danger" aria-label="Remove"><?= icon('trash', 16) ?></button></form>
            <?php endif; ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php endif; ?>
  <?php endif; ?>
</section>
<p class="hint">Each server reports its health every minute and checks for updates every 6 hours. Security updates install automatically in each server's weekly window unless turned off.</p>
