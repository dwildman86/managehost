<?php
/** @var list<array> $entries */
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/log']) ?>
<section class="card flush">
  <header class="card-head pad"><h3><?= icon('list') ?> Operator log</h3></header>
  <p class="pad-x small muted">What operators changed on GhostParse, from here or its own console. Newest first, times in UTC.</p>
  <?php if (!$entries): ?><div class="empty small"><p>Nothing yet.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>When</th><th>Who</th><th>What</th><th>Account</th></tr></thead>
    <tbody><?php foreach ($entries as $x): ?>
      <tr><td class="small nowrap"><?= e(date('j M Y H:i', strtotime((string) $x['created_at']))) ?></td><td class="small"><?= e((string) $x['actor_label']) ?></td>
        <td class="small"><?= e((string) $x['action']) ?><?php $m = (array) ($x['metadata'] ?? []); if ($m): ?><small class="muted block mono"><?= e(mb_substr((string) json_encode($m, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), 0, 200)) ?></small><?php endif; ?></td>
        <td class="small"><?= !empty($x['account_id']) ? '<a class="link" href="/admin/email/accounts/' . e((string) $x['account_id']) . '">' . e((string) ($x['account_name'] ?? $x['account_id'])) . '</a>' : '—' ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
