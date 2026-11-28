<?php /** @var array $sites @var array $user */ ?>
<div class="toolbar">
  <input type="search" class="search" placeholder="Filter sites…" data-filter="#sites-table">
  <a class="btn btn-primary" href="/sites/new"><?= icon('plus') ?> New site</a>
</div>
<section class="card flush">
<?php if (!$sites): ?>
  <div class="empty"><span class="empty-icon"><?= icon('globe', 32) ?></span><p>No sites yet. Each site gets its own Linux user, PHP-FPM pool, Cloudflare DNS and an Origin CA certificate.</p><a class="btn btn-primary" href="/sites/new"><?= icon('plus') ?> Create a site</a></div>
<?php else: ?>
<div class="table-wrap">
<table class="table" id="sites-table">
  <thead><tr><th>Domain</th><th>PHP</th><th>SSL</th><th>Zone</th><?php if ($user['role'] === 'admin'): ?><th>Customer</th><?php endif; ?><th>Status</th></tr></thead>
  <tbody>
  <?php foreach ($sites as $s): ?>
    <tr data-href="/sites/<?= (int) $s['id'] ?>">
      <td><a href="/sites/<?= (int) $s['id'] ?>" class="row-link"><span class="favicon"><?= e(strtoupper($s['domain'][0])) ?></span><strong><?= e($s['domain']) ?></strong></a></td>
      <td><span class="chip">PHP <?= e($s['php_version']) ?></span></td>
      <td><?= $s['cf_cert_id'] ? '<span class="chip chip-ok">' . icon('lock', 13) . ' Origin CA</span>' : '<span class="muted">—</span>' ?></td>
      <td><?= $s['zone_status'] ? status_badge($s['zone_status']) : '<span class="muted">—</span>' ?></td>
      <?php if ($user['role'] === 'admin'): ?><td class="small"><?= $s['owner_role'] === 'customer' ? '<a class="link" href="/customers/' . (int) $s['user_id'] . '">' . e($s['owner_name']) . '</a>' : '<span class="muted">Internal</span>' ?></td><?php endif; ?>
      <td><?= status_badge($s['status']) ?></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table>
</div>
<?php endif; ?>
</section>
