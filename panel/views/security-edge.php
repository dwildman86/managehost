<?php /** @var array $o @var array $p @var array $problem */
use ManageHost\Core\Chart;
$sources = ['fail2ban' => 'fail2ban (SSH, panel sign-in)', 'waf' => 'Web application firewall', 'probe' => 'Probe monitor', 'canary' => 'Decoy credentials', 'correlation' => 'Across the platform', 'edge' => 'Blocked on several zones at the edge', 'manual' => 'Administrators'];
?>
<section class="hero">
  <div>
    <h2>Edge security</h2>
    <p class="muted">Every zone together: what Cloudflare stopped at the edge, next to what reached the servers and tripped the firewall, the probe monitor or fail2ban. <a class="link" href="/security">Security checkup</a> · <a class="link" href="/security/events">Security events</a></p>
  </div>
</section>
<?php if ($problem['message']): ?>
  <div class="alert alert-error"><?= e($problem['message']) ?><?= $problem['zones'] > 1 ? ' (' . (int) $problem['zones'] . ' zones)' : '' ?>. The panel keeps working without it and tries again every few hours.</div>
<?php endif; ?>

<section class="stats">
  <div class="stat"><span class="stat-icon"><?= icon('cloud') ?></span><span class="stat-label">Stopped at the edge</span><strong><?= e(Chart::compact((float) ($o['totals']['blocked'] + $o['totals']['challenged']))) ?></strong><small>blocked or challenged</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('shield') ?></span><span class="stat-label">Firewall matches</span><strong><?= e(Chart::compact((float) $p['origin']['waf'])) ?></strong><small>reached a server</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">Probe alerts</span><strong><?= e(Chart::compact((float) $p['origin']['probe'])) ?></strong><small>scanning a site</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('lock') ?></span><span class="stat-label">New bans</span><strong><?= (int) array_sum(array_column($p['origin']['bans'], 'n')) ?></strong><small>on the platform blocklist</small></div>
</section>

<?= \ManageHost\Core\View::capture('partials/edge-overview', ['o' => $o, 'showZone' => true]) ?>

<div class="grid-2 mt">
  <section class="card flush">
    <header class="card-head pad"><h3>Zones</h3></header>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Zone</th><th class="right">Blocked</th><th class="right">Challenged</th></tr></thead>
      <tbody><?php foreach ($p['zones'] as $z): ?>
        <tr>
          <td class="small"><a class="link" href="/dns/<?= (int) $z['id'] ?>/edge"><?= e($z['name']) ?></a>
            <?php if ($z['attack_mode_since']): ?> <span class="badge badge-danger">under attack</span><?php endif; ?>
            <?php if ($z['edge_message']): ?><small class="block muted">not collected: see the zone</small><?php elseif (!$z['edge_synced_until']): ?><small class="block muted">not read yet</small><?php endif; ?></td>
          <td class="right"><?= e(Chart::compact((float) $z['blocked'])) ?></td>
          <td class="right"><?= e(Chart::compact((float) $z['challenged'])) ?></td>
        </tr>
      <?php endforeach; ?></tbody>
    </table></div>
  </section>
  <section class="card flush">
    <header class="card-head pad"><h3>New bans by source</h3></header>
    <?php if ($p['origin']['bans'] === []): ?><p class="pad muted small">No new bans in this period.</p><?php else: ?>
    <div class="table-wrap"><table class="table"><tbody>
      <?php foreach ($p['origin']['bans'] as $b): ?><tr><td class="small"><?= e($sources[$b['source']] ?? $b['source']) ?></td><td class="right"><?= (int) $b['n'] ?></td></tr><?php endforeach; ?>
    </tbody></table></div>
    <?php endif; ?>
    <p class="pad muted small"><a class="link" href="/firewall">The blocklist</a></p>
  </section>
</div>

<section class="card flush mt">
  <header class="card-head pad"><h3>Stopped at the edge and seen at the servers</h3></header>
  <?php if ($p['both'] === []): ?><p class="pad muted small">No address stopped at the edge also tripped the firewall or probe monitor in this period.</p><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Address</th><th class="right">Edge</th><th class="right">Zones</th><th class="right">Firewall</th><th class="right">Probe alerts</th><th>Ban</th></tr></thead>
    <tbody><?php foreach ($p['both'] as $b): ?>
      <tr><td class="mono small"><?= e($b['client_ip']) ?></td><td class="right"><?= e(Chart::compact((float) $b['edge_events'])) ?></td><td class="right"><?= (int) $b['zones'] ?></td>
        <td class="right"><?= (int) $b['waf'] ?></td><td class="right"><?= (int) $b['probe'] ?></td><td class="small"><?= $b['banned'] ? '<span class="badge badge-danger">' . e($b['banned']) . '</span>' : '<span class="muted">not banned</span>' ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
