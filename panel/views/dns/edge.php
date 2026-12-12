<?php /** @var array $zone @var array $o */ ?>
<section class="hero">
  <div>
    <h2>Edge security · <?= e($zone['name']) ?></h2>
    <p class="muted">What Cloudflare stopped before it reached the servers: the platform's rules, rate limits, Bot Fight Mode and the security level. <a class="link" href="/dns/<?= (int) $zone['id'] ?>">Back to the zone</a></p>
  </div>
</section>
<?php if (!empty($zone['edge_message'])): ?>
  <div class="alert alert-error"><?= e($zone['edge_message']) ?>. Collection is tried again every few hours<?= $zone['edge_checked_at'] ? '; last tried ' . e($zone['edge_checked_at']) . ' UTC' : '' ?>.</div>
<?php elseif (empty($zone['edge_synced_until'])): ?>
  <div class="alert">Nothing read from Cloudflare for this zone yet: the first figures appear within 20 minutes.</div>
<?php else: ?>
  <p class="muted small">Read up to <?= e($zone['edge_synced_until']) ?> UTC.</p>
<?php endif; ?>
<?= \ManageHost\Core\View::capture('partials/edge-overview', ['o' => $o, 'showZone' => false]) ?>
