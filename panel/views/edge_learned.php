<?php /** @var array $rows @var array $settings */
$label = static fn (array $r): string => match ($r['kind']) {
    'ua' => 'User agent', 'path' => 'Path', 'country' => 'Country', default => 'Network',
};
$value = static function (array $r): string {
    if ($r['kind'] === 'asn') {
        $name = \ManageHost\Security\AsnDb::name((int) $r['value']);
        return 'AS' . $r['value'] . ($name ? ' · ' . $name : '');
    }
    return (string) $r['value'];
};
$badge = static fn (string $s): string => match ($s) {
    'trial' => status_badge('pending', 'Trial: logging only'),
    'active' => status_badge('active', 'Blocking'),
    'suggested' => status_badge('degraded', 'Suggested'),
    'expired' => status_badge('off', 'Lapsed'),
    'removed' => status_badge('off', 'Removed'),
    default => status_badge('off', 'Dismissed'),
};
?>
<div class="page-head">
  <div>
    <h1>Learned edge rules</h1>
    <p class="muted">Every hour the control server reads what the WILDYE firewall and Cloudflare stopped, and learns from it.</p>
  </div>
  <div class="site-actions"><a class="btn" href="/edge"><?= icon('server') ?> Edge servers</a></div>
</div>

<section class="card">
  <p class="small">
    <strong>By themselves, on every site:</strong> a user agent that isn't a browser, seen attacking at least <?= (int) $settings['ua_min_zones'] ?> sites from <?= (int) $settings['ua_min_ips'] ?>+ addresses, and a path only attack tools ask for (a dump, backup, config or hidden file) asked for on <?= (int) $settings['path_min_zones'] ?>+ sites by <?= (int) $settings['path_min_ips'] ?>+ addresses.
    Each one logs for <?= (int) $settings['trial_hours'] ?> hours first. It starts blocking only if everything it matched came from addresses with a history of attacks; otherwise it waits here for you. It lapses after <?= (int) $settings['expire_days'] ?> days without a match.
    Search engines that check out are never blocked by a learned user agent.
  </p>
  <p class="small"><strong>Suggested, for you to apply:</strong> a country or network that most of one zone's stopped traffic comes from. Applying one adds it to the zone's security settings (challenged on websites, blocked on APIs), at Cloudflare and on the WILDYE firewall.</p>
</section>

<section class="card">
  <?php if ($rows === []): ?>
    <p class="muted">Nothing learned yet.</p>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Rule</th><th>Where</th><th>Why</th><th>Status</th><th>Matches</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): $ev = json_decode((string) $r['evidence'], true) ?: []; ?>
      <tr>
        <td><span class="muted small"><?= e($label($r)) ?> · <?= e($r['action']) ?></span><br><code><?= e($value($r)) ?></code><?php if (!empty($ev['sample']) && $ev['sample'] !== $r['value']): ?><br><span class="small muted mono"><?= e(mb_strimwidth((string) $ev['sample'], 0, 90, '…')) ?></span><?php endif; ?></td>
        <td class="small"><?= $r['zone_id'] ? e((string) ($r['zone'] ?? 'zone #' . $r['zone_id'])) : 'Every site' ?></td>
        <td class="small"><?= e((string) $r['reason']) ?><?php if (!empty($ev['trial']['examples'])): ?><br><span class="muted">Also sent by: <?= e(implode(', ', $ev['trial']['examples'])) ?></span><?php endif; ?></td>
        <td><?= $badge((string) $r['status']) ?><br><span class="small muted"><?= $r['decided_by'] ? e((string) $r['decided_by']) . ', ' . e(time_ago((string) $r['decided_at'])) : e(time_ago((string) $r['created_at'])) ?></span><?php if ($r['status'] === 'trial'): ?><br><span class="small muted">trial ends <?= e(substr((string) $r['trial_until'], 0, 16)) ?> UTC</span><?php endif; ?></td>
        <td class="small"><?= number_format((int) $r['hits']) ?><?= $r['last_hit_at'] ? '<br><span class="muted">last ' . e(time_ago((string) $r['last_hit_at'])) . '</span>' : '' ?></td>
        <td class="nowrap">
          <?php if ($r['status'] === 'suggested'): ?>
            <form method="post" action="/edge/learned/<?= (int) $r['id'] ?>" class="inline-form" data-confirm="<?= e(in_array($r['kind'], ['country', 'asn'], true) ? ucfirst($r['action']) . ' ' . $value($r) . ' on ' . ($r['zone'] ?? 'the zone') . '? Real visitors from there will be ' . ($r['action'] === 'block' ? 'turned away' : 'asked to pass a browser check') . '.' : 'Block ' . $value($r) . ' on every site behind the WILDYE firewall?') ?>"><?= csrf_field() ?><input type="hidden" name="decision" value="approve"><button class="btn btn-sm btn-primary">Apply</button></form>
            <form method="post" action="/edge/learned/<?= (int) $r['id'] ?>" class="inline-form"><?= csrf_field() ?><input type="hidden" name="decision" value="dismiss"><button class="btn btn-sm btn-ghost">Dismiss</button></form>
          <?php elseif (in_array($r['status'], ['trial', 'active'], true) && in_array($r['kind'], ['ua', 'path'], true)): ?>
            <form method="post" action="/edge/learned/<?= (int) $r['id'] ?>" class="inline-form" data-confirm="Remove the learned rule for <?= e($value($r)) ?>? It won't be learned again for 30 days."><?= csrf_field() ?><input type="hidden" name="decision" value="remove"><button class="btn btn-sm btn-ghost">Remove</button></form>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>
