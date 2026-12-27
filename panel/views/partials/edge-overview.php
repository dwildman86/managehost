<?php /** @var array $o the EdgeAnalytics overview @var bool $showZone */
use ManageHost\Core\Chart;
use ManageHost\Security\EdgeAnalytics;
$t = $o['totals'];
$ranges = ['24h' => '24 hours', '7d' => '7 days', '30d' => '30 days', '90d' => '90 days'];
$showZone ??= false;
$kindBadge = static fn (string $action): string => match (EdgeAnalytics::classify($action)) {
    'blocked' => '<span class="badge badge-danger">blocked</span>',
    'challenged' => '<span class="badge badge-warning">challenged</span>',
    'solved' => '<span class="badge badge-success">solved</span>',
    'failed' => '<span class="badge badge-danger">failed</span>',
    default => '<span class="badge badge-neutral">' . e($action) . '</span>',
};
$list = static function (string $title, array $rows, callable $label, string $empty = 'Nothing yet.'): string {
    $html = '<section class="card flush"><header class="card-head pad"><h3>' . e($title) . '</h3></header>';
    if ($rows === []) {
        return $html . '<p class="pad muted small">' . e($empty) . '</p></section>';
    }
    $html .= '<div class="table-wrap"><table class="table"><tbody>';
    foreach ($rows as $r) {
        $html .= '<tr><td class="small">' . $label($r) . '</td><td class="right nowrap">' . e(Chart::compact((float) $r['events'])) . '</td></tr>';
    }
    return $html . '</tbody></table></div></section>';
};
?>
<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Time range">
    <?php foreach ($ranges as $k => $label): ?>
      <a href="?range=<?= $k ?><?= !empty($source) ? '&amp;source=' . e((string) $source) : '' ?>" class="seg-link<?= $k === $o['range'] ? ' is-on' : '' ?>"<?= $k === $o['range'] ? ' aria-current="true"' : '' ?>><span><?= e($label) ?></span></a>
    <?php endforeach; ?>
  </div>
  <span class="muted small">Times in UTC · read from Cloudflare every 15 minutes</span>
</div>

<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">Blocked</div><div class="stat-value"><?= e(Chart::compact((float) $t['blocked'])) ?></div><div class="stat-sub">never reached a server</div></div>
  <div class="stat-tile"><div class="stat-label">Challenged</div><div class="stat-value"><?= e(Chart::compact((float) $t['challenged'])) ?></div><div class="stat-sub">had to pass a browser check</div></div>
  <div class="stat-tile"><div class="stat-label">Challenges passed</div><div class="stat-value"><?= $o['solve_rate'] === null ? '—' : e((string) $o['solve_rate']) . '%' ?></div><div class="stat-sub"><?= $o['solve_rate'] === null ? 'not reported for this zone' : 'most bots never pass' ?></div></div>
  <div class="stat-tile"><div class="stat-label">Addresses</div><div class="stat-value"><?= count($o['ips']) >= 15 ? '15+' : count($o['ips']) ?></div><div class="stat-sub">stopped at the edge</div></div>
</div>

<section class="card"><?= Chart::line($o['series']['times'], [['name' => 'Blocked', 'values' => $o['series']['blocked']], ['name' => 'Challenged', 'values' => $o['series']['challenged']]], ['title' => 'Requests stopped at the edge']) ?></section>

<div class="grid-2 mt">
  <section class="card flush">
    <header class="card-head pad"><h3>By rule</h3></header>
    <?php if ($o['rules'] === []): ?><p class="pad muted small">Nothing yet.</p><?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Rule or feature</th><th class="right">Blocked</th><th class="right">Challenged</th></tr></thead>
      <tbody><?php foreach ($o['rules'] as $r): ?>
        <tr><td class="small"><?= e($r['name']) ?></td><td class="right"><?= e(Chart::compact((float) $r['blocked'])) ?></td><td class="right"><?= e(Chart::compact((float) $r['challenged'])) ?></td></tr>
      <?php endforeach; ?></tbody>
    </table></div>
    <?php endif; ?>
  </section>
  <section class="card flush">
    <header class="card-head pad"><h3>Top addresses</h3></header>
    <?php if ($o['ips'] === []): ?><p class="pad muted small">Nothing yet.</p><?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Address</th><th>Where from</th><?php if ($showZone): ?><th class="right">Zones</th><?php endif; ?><th class="right">Requests</th></tr></thead>
      <tbody><?php foreach ($o['ips'] as $ip): ?>
        <tr>
          <td class="mono small"><?= e($ip['client_ip']) ?><?php if ($ip['banned']): ?> <span class="badge badge-danger">banned</span><?php endif; ?></td>
          <td class="small"><?= e($ip['country'] ?: '—') ?><?= $ip['asn'] ? ' · AS' . (int) $ip['asn'] : '' ?></td>
          <?php if ($showZone): ?><td class="right"><?= (int) $ip['zones'] ?></td><?php endif; ?>
          <td class="right"><?= e(Chart::compact((float) $ip['events'])) ?></td>
        </tr>
      <?php endforeach; ?></tbody>
    </table></div>
    <?php endif; ?>
  </section>
  <?= $list('Countries', $o['countries'], static fn ($r) => e($r['country'] === 'T1' ? 'Tor' : ($r['country'] ?: 'unknown'))) ?>
  <?= $list('Networks', $o['asns'], static fn ($r) => $r['asn'] ? 'AS' . (int) $r['asn'] . ($r['as_name'] ? ' <span class="muted">' . e($r['as_name']) . '</span>' : '') : 'unknown') ?>
  <?= $list('Paths (sampled)', $o['paths'], static fn ($r) => '<span class="mono">' . e(mb_strimwidth((string) $r['value'], 0, 80, '…')) . '</span>') ?>
  <?= $list('User agents (sampled)', $o['agents'], static fn ($r) => '<span class="mono">' . e(mb_strimwidth((string) $r['value'], 0, 90, '…')) . '</span>') ?>
</div>

<section class="card flush mt">
  <header class="card-head pad"><h3>Latest events (sampled)</h3></header>
  <?php if ($o['recent'] === []): ?><p class="pad muted small">Nothing stopped at the edge in this period.</p><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>When (UTC)</th><?php if ($showZone): ?><th>Zone</th><?php endif; ?><th>Address</th><th>Request</th><th>Stopped by</th></tr></thead>
    <tbody><?php foreach ($o['recent'] as $ev): ?>
      <tr>
        <td class="nowrap small"><?= e($ev['occurred_at']) ?></td>
        <?php if ($showZone): ?><td class="small"><a class="link" href="/dns/<?= (int) $ev['zone_id'] ?>/edge"><?= e($ev['zone']) ?></a></td><?php endif; ?>
        <td class="small"><span class="mono"><?= e($ev['client_ip']) ?></span><small class="muted block"><?= e($ev['country'] ?: '—') ?><?= $ev['asn'] ? ' · AS' . (int) $ev['asn'] : '' ?></small></td>
        <td class="small"><span class="mono"><?= e(trim($ev['method'] . ' ' . $ev['host'] . mb_strimwidth((string) $ev['path'], 0, 80, '…'))) ?></span><small class="muted block"><?= e(mb_strimwidth((string) $ev['user_agent'], 0, 90, '…')) ?></small></td>
        <td class="small"><?= $kindBadge((string) $ev['action']) ?> <?= e(EdgeAnalytics::ruleName((string) $ev['rule'], (string) $ev['source'])) ?></td>
      </tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
<p class="hint">From Cloudflare's security events. On busy zones Cloudflare samples them, so the figures are estimates; paths, user agents and the latest events come from a sample of up to 200 events every 15 minutes.</p>
