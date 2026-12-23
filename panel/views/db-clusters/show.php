<?php /** @var array $c @var int $port @var array $members @var array $events @var array $sites @var bool $busy @var array $user @var array $errors @var array $old */
$id = (int) $c['id'];
$roleLabel = ['primary' => 'Primary', 'replica' => 'Standby', 'joining' => 'Joining', 'failed' => 'Failed', 'standalone' => '—'];
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= icon('database') ?></span>
    <div>
      <h2><?= e($c['name']) ?> <?= status_badge($c['status'], ucfirst(str_replace('_', ' ', $c['status']))) ?></h2>
      <p class="muted">Apps connect to <code>127.0.0.1:<?= $port ?></code> · primary <?= e($c['primary_name']) ?><?= $c['last_failover_at'] ? ' · last failover ' . e(time_ago($c['last_failover_at'])) : '' ?></p>
    </div>
  </div>
  <div class="site-actions">
    <form method="post" action="/db-clusters/<?= $id ?>/action" data-confirm="Switch over? Writes pause for a moment while the standby catches up, then it becomes the primary."><?= csrf_field() ?><input type="hidden" name="action" value="switchover"><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>><?= icon('refresh', 15) ?> Switch over</button></form>
  </div>
</section>
<?php if ($busy): ?><div class="alert alert-info" data-autorefresh="3000">The cluster is changing… this page refreshes automatically.</div><?php endif; ?>
<?php if ($c['status_message']): ?><div class="alert <?= $c['status'] === 'error' ? 'alert-error' : 'alert-warning' ?>"><?= e($c['status_message']) ?></div><?php endif; ?>

<section class="card flush">
  <header class="card-head"><h3><?= icon('server') ?> Members</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Server</th><th>Role</th><th>Reachable</th><th>Replication</th><th>Lag</th><th>Writes</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($members as $m): ?>
      <tr>
        <td><a class="link" href="/servers/<?= (int) $m['id'] ?>"><?= e($m['name']) ?></a> <small class="muted mono"><?= e(($m['private_ip'] ?: $m['public_ipv4']) . ':' . $m['mysql_port']) ?></small></td>
        <td><?= status_badge($m['db_role'] === 'primary' ? 'active' : ($m['db_role'] === 'failed' ? 'failed' : ($m['db_role'] === 'joining' ? 'running' : 'done')), $roleLabel[$m['db_role']] ?? $m['db_role']) ?></td>
        <td><?= (int) $m['db_healthy'] === 1 ? 'Yes' : '<span class="badge badge-danger">No</span>' ?> <small class="muted"><?= $m['last_seen_at'] ? e(time_ago($m['last_seen_at'])) : '' ?></small></td>
        <td><?php if ($m['db_role'] === 'primary'): ?><span class="muted">source</span><?php elseif ($m['db_replica_io'] === null): ?>—<?php else: ?>
          <?= $m['db_replica_io'] === 'Yes' && $m['db_replica_sql'] === 'Yes' ? '<span class="badge badge-success">Running</span>' : '<span class="badge badge-warning">IO ' . e($m['db_replica_io']) . ' · SQL ' . e($m['db_replica_sql']) . '</span>' ?>
          <?= $m['db_last_error'] ? '<small class="muted block">' . e(mb_strimwidth($m['db_last_error'], 0, 120, '…')) . '</small>' : '' ?>
        <?php endif; ?></td>
        <td><?= $m['db_role'] === 'primary' || $m['db_lag_seconds'] === null ? '—' : (int) $m['db_lag_seconds'] . 's' ?></td>
        <td><?= (int) $m['db_read_only'] === 1 ? 'Read-only' : ((int) $m['db_healthy'] === 1 ? 'Accepting' : '—') ?><?= (int) $m['db_fenced'] ? ' <span class="chip">fenced</span>' : '' ?></td>
        <td class="right">
          <?php if ($m['db_role'] === 'replica'): ?>
            <form method="post" action="/db-clusters/<?= $id ?>/action" data-confirm="Promote <?= e($m['name']) ?> now, without waiting for the primary? Use this only if the primary is really gone: writes it accepted that didn't reach <?= e($m['name']) ?> are lost."><?= csrf_field() ?><input type="hidden" name="action" value="failover"><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Fail over to this</button></form>
          <?php elseif ($m['db_role'] === 'failed'): ?>
            <form method="post" action="/db-clusters/<?= $id ?>/action" data-confirm="Rejoin <?= e($m['name']) ?> as a standby? Its database is replaced by a fresh copy of the primary."><?= csrf_field() ?><input type="hidden" name="action" value="rejoin"><input type="hidden" name="server_id" value="<?= (int) $m['id'] ?>"><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Rejoin</button></form>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('settings') ?> Failover</h3></header>
    <form method="post" action="/db-clusters/<?= $id ?>/settings" class="stack">
      <?= csrf_field() ?>
      <label class="check"><input type="checkbox" name="auto_failover" value="1" <?= (int) $c['auto_failover'] ? 'checked' : '' ?>> <span>Fail over automatically</span></label>
      <div class="grid-2 tight">
        <label class="field"><span>When the primary is unreachable for (seconds)</span><input type="number" name="failover_after_seconds" min="30" max="3600" value="<?= (int) $c['failover_after_seconds'] ?>"><?= field_error($errors, 'failover_after_seconds') ?></label>
        <label class="field"><span>Only if the standby is at most (seconds behind)</span><input type="number" name="max_lag_seconds" min="1" max="3600" value="<?= (int) $c['max_lag_seconds'] ?>"><?= field_error($errors, 'max_lag_seconds') ?></label>
      </div>
      <p class="hint">The primary makes itself read-only after half this delay without contact, so it is fenced before the standby takes over.</p>
      <div><button class="btn btn-sm">Save</button></div>
    </form>
  </section>
  <section class="card">
    <header class="card-head"><h3><?= icon('globe') ?> Sites using this cluster</h3></header>
    <?php if (!$sites): ?><p class="muted">No sites yet. Databases for sites whose first server is in this cluster are created on its primary.</p><?php else: ?>
      <ul class="list"><?php foreach ($sites as $s): ?><li class="list-row"><span class="grow"><a class="link" href="/sites/<?= (int) $s['id'] ?>"><?= e($s['domain']) ?></a></span><?= status_badge($s['status']) ?></li><?php endforeach; ?></ul>
    <?php endif; ?>
    <p class="hint"><code>DB_HOST=127.0.0.1</code> and <code>DB_PORT=<?= $port ?></code> are set on these sites automatically.</p>
  </section>
</div>

<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> History</h3></header>
  <?php if (!$events): ?><p class="muted">Nothing yet.</p><?php else: ?>
    <ul class="list"><?php foreach ($events as $ev): ?>
      <li class="list-row"><span class="grow"><strong><?= e(ucfirst($ev['kind'])) ?></strong> <span><?= e($ev['message']) ?></span><small class="muted"><?= e(time_ago($ev['created_at'])) ?> · <?= e($ev['user_name'] ?? 'automatic') ?></small></span></li>
    <?php endforeach; ?></ul>
  <?php endif; ?>
</section>

<section class="card danger-zone">
  <header class="card-head"><h3>Dissolve cluster</h3></header>
  <form method="post" action="/db-clusters/<?= $id ?>/action" class="inline-form"
        data-confirm="Dissolve <?= e($c['name']) ?>? The standby stops replicating (its copy is kept, read-write) and sites connect to the primary directly."
        data-confirm-type="<?= e($c['name']) ?>" data-confirm-action="Dissolve cluster">
    <?= csrf_field() ?><input type="hidden" name="action" value="remove">
    <input name="confirm" placeholder="Type <?= e($c['name']) ?> to confirm" autocomplete="off" data-confirm-inline>
    <button class="btn btn-danger" <?= $busy ? 'disabled' : '' ?>>Dissolve</button>
  </form>
  <p class="hint">The standby stops replicating (its copy is kept, read-write) and sites connect to the primary directly.</p>
</section>
