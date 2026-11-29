<?php /** @var array $clusters @var array $nodes @var array $user @var array $errors @var array $old */ ?>
<section class="card flush">
  <header class="card-head"><h3><?= icon('database') ?> Database clusters</h3></header>
  <?php if (!$clusters): ?>
    <p class="muted" style="padding:0 20px 16px">No clusters yet. A cluster keeps a live standby copy of a primary database server and takes over automatically if the primary fails.</p>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Cluster</th><th>Status</th><th>Primary</th><th>Standby</th><th>Sites</th><th>Failover</th></tr></thead>
    <tbody>
    <?php foreach ($clusters as $c): ?>
      <tr data-href="/db-clusters/<?= (int) $c['id'] ?>">
        <td><a class="link" href="/db-clusters/<?= (int) $c['id'] ?>"><strong><?= e($c['name']) ?></strong></a></td>
        <td><?= status_badge($c['status'], ucfirst(str_replace('_', ' ', $c['status']))) ?><?= $c['status_message'] ? '<small class="muted block">' . e(mb_strimwidth($c['status_message'], 0, 90, '…')) . '</small>' : '' ?></td>
        <td><?= e($c['primary_name']) ?></td>
        <td><?= e($c['standbys'] ?: '—') ?></td>
        <td><?= (int) $c['sites'] ?></td>
        <td><?= (int) $c['auto_failover'] ? 'Automatic after ' . (int) $c['failover_after_seconds'] . 's' : 'Manual' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>

<div class="grid-2">
<section class="card">
  <header class="card-head"><h3><?= icon('plus') ?> New cluster</h3></header>
  <?php if (count($nodes) < 2): ?>
    <p class="muted">You need two approved nodes that aren't in a cluster yet. <a class="link" href="/servers/new">Add a server</a>.</p>
  <?php else: ?>
  <form method="post" action="/db-clusters" class="stack">
    <?= csrf_field() ?>
    <label class="field"><span>Name</span><input name="name" value="<?= e($old['name'] ?? '') ?>" placeholder="acme-db" spellcheck="false"></label>
    <div class="grid-2 tight">
      <label class="field"><span>Primary</span><select name="primary"><?php foreach ($nodes as $n): ?><option value="<?= (int) $n['id'] ?>"><?= e($n['name']) ?><?= $n['customer'] ? ' · ' . e($n['customer']) : '' ?><?= (int) $n['dbs'] ? ' · ' . (int) $n['dbs'] . ' db' : '' ?></option><?php endforeach; ?></select></label>
      <label class="field"><span>Standby</span><select name="replica"><?php foreach (array_reverse($nodes) as $n): ?><option value="<?= (int) $n['id'] ?>"<?= (int) $n['dbs'] ? ' disabled' : '' ?>><?= e($n['name']) ?><?= $n['customer'] ? ' · ' . e($n['customer']) : '' ?><?= (int) $n['dbs'] ? ' (has databases)' : '' ?></option><?php endforeach; ?></select></label>
    </div>
    <?= field_error($errors, 'cluster') ?>
    <div><button class="btn btn-primary btn-sm">Create cluster</button></div>
  </form>
  <?php endif; ?>
</section>
<section class="card">
  <header class="card-head"><h3><?= icon('shield') ?> How it works</h3></header>
  <ul class="plain-list">
    <li>The standby starts as an exact copy of the primary and then follows it continuously (GTID replication over TLS).</li>
    <li>Apps always connect to <code>127.0.0.1</code> on their cluster's port: a local endpoint on every server forwards to whichever server is primary, so nothing in the app changes on failover.</li>
    <li><strong>Switchover</strong> (planned) loses nothing: writes pause for a moment while the standby catches up exactly. Patching a primary does this automatically.</li>
    <li><strong>Failover</strong> happens when the primary is unreachable for the configured delay. The primary makes itself read-only first if it loses contact, so two primaries never take writes.</li>
    <li>Replication is asynchronous: in a failover, the last second or so of writes that hadn't reached the standby can be lost.</li>
  </ul>
</section>
</div>
