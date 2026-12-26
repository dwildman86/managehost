<?php /** @var array $open @var array $past @var array $findings @var array $candidates @var bool $paused @var array $nodes @var array $settings @var array $errors @var array $old */
$labels = [
    'queued' => ['Waiting', 'pending'], 'switching' => ['Switching', 'provisioning'], 'monitoring' => ['Monitor mode', 'provisioning'],
    'ready' => ['Ready to promote', 'degraded'], 'done' => ['On the edge', 'active'], 'rolled_back' => ['Back on Cloudflare', 'failed'],
    'failed' => ['Not moved', 'failed'], 'cancelled' => ['Taken out', 'off'],
];
$badge = static fn (string $st): string => status_badge($labels[$st][1] ?? 'pending', $labels[$st][0] ?? $st);
$eligible = array_values(array_filter($candidates, static fn ($c) => $c['why'] === null));
?>
<div class="page-head">
  <div>
    <h1>Edge roll-out</h1>
    <p class="muted">Sites move from Cloudflare onto the WILDYE firewall one at a time. Each starts in <strong>monitor mode</strong> (the edge logs what it would have stopped and lets everything through), is fetched through every edge server every <?= (int) $settings['check_minutes'] ?> minutes for <?= (int) $settings['monitor_hours'] ?> hours, and goes straight back to Cloudflare after <?= (int) $settings['fail_after'] ?> failed checks in a row. Then you look at what it would have stopped, and promote it.</p>
  </div>
  <div class="site-actions">
    <a class="btn" href="/edge"><?= icon('server') ?> Edge servers</a>
    <form method="post" action="/edge/rollout/pause"><?= csrf_field() ?><input type="hidden" name="paused" value="<?= $paused ? '0' : '1' ?>">
      <button class="btn"><?= icon($paused ? 'play' : 'pause') ?> <?= $paused ? 'Resume' : 'Pause' ?></button></form>
  </div>
</div>

<?php if ($paused): ?><div class="alert alert-warning">Paused: no new site starts. Sites already on the edge are still checked, and put back on Cloudflare if they fail.</div><?php endif; ?>
<?php if ($nodes === []): ?>
  <div class="alert alert-warning">No edge server is in service, so nothing moves yet. <a class="link" href="/edge">Add one</a> (two, in different zones, before moving customers' sites).</div>
<?php elseif (count($nodes) === 1): ?>
  <div class="alert alert-info">One edge server in service: every site moved depends on it. Add a second, in another zone, before moving customers' sites.</div>
<?php endif; ?>
<?php foreach ($errors as $err): ?><div class="alert alert-error"><?= e((string) $err) ?></div><?php endforeach; ?>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('layers') ?> In the roll-out</h3><span class="muted small"><?= count($open) ?> site(s)</span></header>
  <?php if ($open === []): ?>
    <p class="muted pad-x">Nothing yet. Add sites below: start with your own, then quiet customer sites, the busiest last.</p>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Site</th><th>Stage</th><th>Checks through the edge</th><th>Would have stopped</th><th>Monitor until</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($open as $r): $id = (int) $r['id']; ?>
      <tr>
        <td><a class="link" href="/sites/<?= (int) $r['site_id'] ?>/edge"><?= e($r['domain']) ?></a><?php if ($r['message']): ?><div class="small muted"><?= e((string) $r['message']) ?></div><?php endif; ?></td>
        <td><?= $badge((string) $r['status']) ?></td>
        <td class="small"><?php if ($r['checked_at']): ?><?= (int) $r['checks_ok'] ?> ok, <?= (int) $r['checks_failed'] ?> failed<div class="muted"><?= e((string) $r['last_check']) ?></div><?php else: ?><span class="muted">not yet</span><?php endif; ?></td>
        <td><?= in_array($r['status'], ['monitoring', 'ready'], true) ? '<strong>' . (int) $r['hits'] . '</strong> request(s)' : '<span class="muted">-</span>' ?></td>
        <td class="small muted"><?= $r['monitor_until'] ? e((string) $r['monitor_until']) . ' UTC' : '-' ?></td>
        <td class="right nowrap">
          <?php if (in_array($r['status'], ['monitoring', 'ready'], true)): ?>
            <form method="post" action="/edge/rollout/<?= $id ?>/promote" class="inline-form" data-confirm="Promote <?= e($r['domain']) ?>? The edge starts blocking what it would have stopped (<?= (int) $r['hits'] ?> request(s) so far). Add allow rules on its Edge page first for anything that shouldn't be."><?= csrf_field() ?><button class="btn btn-sm btn-primary">Promote</button></form>
          <?php endif; ?>
          <?php if (in_array($r['status'], ['switching', 'monitoring', 'ready'], true)): ?>
            <form method="post" action="/edge/rollout/<?= $id ?>/rollback" class="inline-form" data-confirm="Put <?= e($r['domain']) ?> back on Cloudflare?"><?= csrf_field() ?><button class="btn btn-sm">Back to Cloudflare</button></form>
          <?php endif; ?>
          <?php if (in_array($r['status'], ['queued', 'ready'], true)): ?>
            <form method="post" action="/edge/rollout/<?= $id ?>/remove" class="inline-form"><?= csrf_field() ?><button class="btn btn-sm"><?= $r['status'] === 'queued' ? 'Remove' : 'Keep in monitor mode' ?></button></form>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>

<?php foreach ($open as $r): if (!isset($findings[(int) $r['site_id']])) { continue; } ?>
<section class="card flush">
  <header class="card-head pad"><h3><?= icon('shield') ?> <?= e($r['domain']) ?>: what the edge would have stopped</h3><a class="btn btn-sm" href="/sites/<?= (int) $r['site_id'] ?>/edge">Rules</a></header>
  <p class="small muted pad-x">Real visitors or services here (payment webhooks, monitors, an app's API) need an allow rule on the site's Edge page before you promote. Scanners and attack tools are what it should stop.</p>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Rule</th><th>Requests</th><th>Addresses</th><th>Examples</th><th>Last</th></tr></thead>
    <tbody>
    <?php foreach ($findings[(int) $r['site_id']] as $f): ?>
      <tr>
        <td><span class="chip mono"><?= e((string) $f['rule']) ?></span><div class="small muted"><?= e(\ManageHost\Edge\EdgeRollout::reason((string) $f['reason'])) ?></div></td>
        <td><?= (int) $f['n'] ?></td>
        <td><?= (int) $f['ips'] ?></td>
        <td class="mono small"><?= nl2br(e((string) $f['examples'])) ?></td>
        <td class="small muted"><?= e((string) $f['last_at']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
<?php endforeach; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('plus') ?> Add sites</h3><span class="muted small"><?= count($eligible) ?> can move</span></header>
  <?php if ($candidates === []): ?>
    <p class="muted">Every site is off Cloudflare's proxy already.</p>
  <?php else: ?>
  <form method="post" action="/edge/rollout" data-confirm="Add the ticked sites? They move in the order shown, one at a time, each in monitor mode first.">
    <?= csrf_field() ?>
    <div class="grid-3">
    <?php foreach ($candidates as $c): ?>
      <label class="check <?= $c['why'] !== null ? 'muted' : '' ?>"><input type="checkbox" name="sites[]" value="<?= (int) $c['id'] ?>" <?= $c['why'] !== null ? 'disabled' : '' ?>>
        <span><?= e($c['domain']) ?><?php if ($c['why'] !== null): ?> <span class="small">(<?= e($c['why']) ?>)</span><?php endif; ?></span></label>
    <?php endforeach; ?>
    </div>
    <p><button class="btn btn-primary"<?= $eligible === [] ? ' disabled' : '' ?>><?= icon('plus') ?> Add to the roll-out</button></p>
  </form>
  <?php endif; ?>
</section>

<?php if ($past !== []): ?>
<section class="card flush">
  <header class="card-head pad"><h3><?= icon('list') ?> Finished</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Site</th><th>Result</th><th></th><th>When</th></tr></thead>
    <tbody>
    <?php foreach ($past as $r): ?>
      <tr><td><a class="link" href="/sites/<?= (int) $r['site_id'] ?>/edge"><?= e($r['domain']) ?></a></td><td><?= $badge((string) $r['status']) ?></td><td class="small muted"><?= e((string) $r['message']) ?></td><td class="small muted"><?= e((string) ($r['finished_at'] ?? '')) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
<?php endif; ?>
