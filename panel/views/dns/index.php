<?php /** @var array $zones @var array $user */ ?>
<section class="card flush">
<?php if (!$zones): ?>
  <div class="empty"><span class="empty-icon"><?= icon('cloud', 32) ?></span><p>No zones yet. Zones are added to the platform's Cloudflare account automatically when you create a site.</p><a class="btn btn-primary" href="/sites/new"><?= icon('plus') ?> New site</a></div>
<?php else: ?>
<div class="table-wrap">
<table class="table">
  <thead><tr><th>Zone</th><th>Status</th><th>Sites</th><th>Origin pulls</th><?php if ($user['role'] === 'admin'): ?><th>Owner</th><?php endif; ?><th></th></tr></thead>
  <tbody>
  <?php foreach ($zones as $z): ?>
    <tr>
      <td><a href="/dns/<?= (int) $z['id'] ?>" class="row-link"><span class="favicon cf"><?= icon('cloud', 14) ?></span><strong><?= e($z['name']) ?></strong></a></td>
      <td><?= status_badge($z['status']) ?></td>
      <td><?= (int) $z['site_count'] ?></td>
      <td><?= $z['aop_enabled'] ? '<span class="chip chip-ok">on</span>' : '<span class="muted">off</span>' ?></td>
      <?php if ($user['role'] === 'admin'): ?><td class="muted small"><?= e($z['owner_email']) ?></td><?php endif; ?>
      <td class="right"><a class="btn btn-sm" href="/dns/<?= (int) $z['id'] ?>">Records</a></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table>
</div>
<?php endif; ?>
</section>
