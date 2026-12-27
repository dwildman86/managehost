<?php /** @var array $zone @var array $o */ ?>
<section class="hero">
  <div>
    <h2>Edge security · <?= e($zone['name']) ?></h2>
    <p class="muted">What was stopped before it reached the servers: by the WILDYE firewall, and by Cloudflare (the backup) for any site still on it. <a class="link" href="/dns/<?= (int) $zone['id'] ?>">Back to the zone</a></p>
  </div>
</section>
<?php $range ??= '24h'; $source ??= null; $tab = static fn (?string $src, string $label) => '<a class="btn btn-sm' . ($source === $src ? ' btn-primary' : '') . '" href="/dns/' . (int) $zone['id'] . '/edge?range=' . e($range) . ($src ? '&amp;source=' . $src : '') . '">' . $label . '</a>'; ?>
<div class="toolbar"><?= $tab(null, 'Both') . ' ' . $tab('wildye', 'WILDYE firewall') . ' ' . $tab('cloudflare', 'Cloudflare') ?></div>
<?php if ($source === 'wildye'): ?>
  <p class="muted small">Reported by our edge servers every minute.</p>
<?php elseif (!empty($zone['edge_message'])): ?>
  <div class="alert alert-error"><?= e($zone['edge_message']) ?>. Collection is tried again every few hours<?= $zone['edge_checked_at'] ? '; last tried ' . e($zone['edge_checked_at']) . ' UTC' : '' ?>.</div>
<?php elseif (empty($zone['edge_synced_until'])): ?>
  <div class="alert">Nothing read from Cloudflare for this zone yet: the first figures appear within 20 minutes. Figures from the WILDYE firewall are shown as they arrive.</div>
<?php else: ?>
  <p class="muted small">Read up to <?= e($zone['edge_synced_until']) ?> UTC.</p>
<?php endif; ?>
<?= \ManageHost\Core\View::capture('partials/edge-overview', ['o' => $o, 'showZone' => false, 'source' => $source]) ?>
