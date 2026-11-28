<?php /** @var array $servers @var ?array $patching @var array $user */ ?>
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
  <?php if ($patching): ?><div class="alert alert-info" data-autorefresh="5000" style="margin:0 20px 12px">Patching <?= e($patching['name']) ?> (<?= e($patching['status']) ?>)…</div><?php endif; ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Server</th><th>Status</th><th>Address</th><th>Sites</th><th>Load</th><th>Memory</th><th>Disk</th><th>Updates</th></tr></thead>
    <tbody>
    <?php foreach ($servers as $s):
      $mem = $s['mem_total_mb'] ? round($s['mem_used_mb'] / $s['mem_total_mb'] * 100) : null;
      $disk = (float) $s['disk_total_gb'] > 0 ? round((float) $s['disk_used_gb'] / (float) $s['disk_total_gb'] * 100) : null; ?>
      <tr data-href="/servers/<?= (int) $s['id'] ?>">
        <td><a class="link" href="/servers/<?= (int) $s['id'] ?>"><strong><?= e($s['name']) ?></strong></a>
          <small class="muted"><?= $s['role'] === 'control' ? 'control plane' : ($s['customer'] ? 'dedicated · ' . e($s['customer']) : 'shared node') ?></small></td>
        <td><?= status_badge($s['status'] === 'offline' ? 'failed' : ($s['status'] === 'pending' ? 'pending' : 'active'), ucfirst($s['status'])) ?><?= !$s['public_key'] && $s['role'] === 'node' ? ' <span class="chip">awaiting approval</span>' : '' ?></td>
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
<p class="hint">Each server reports its health every minute and checks for updates every 6 hours. Security updates install automatically in each server's weekly window unless turned off.</p>
