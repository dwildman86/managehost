<?php
/** @var list<array> $items @var array $summary @var string $status */
$list = $items;
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/errors']) ?>
<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Status">
    <a href="?status=open" class="seg-link<?= $status === 'open' ? ' is-on' : '' ?>"><span>Open (<?= (int) ($summary['open'] ?? 0) ?>)</span></a>
    <a href="?status=resolved" class="seg-link<?= $status === 'resolved' ? ' is-on' : '' ?>"><span>Resolved</span></a>
  </div>
  <?php if ($status === 'open' && $list): ?><form method="post" action="/admin/email/errors/all/resolve"><?= csrf_field() ?><button class="btn btn-sm">Mark all resolved</button></form><?php endif; ?>
</div>
<section class="card flush">
  <?php if (!$list): ?><div class="empty small"><p>No <?= $status ?> errors.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Error</th><th>Where</th><th>Times</th><th>Last seen</th><th></th></tr></thead>
    <tbody><?php foreach ($list as $x): ?>
      <tr><td class="small"><?= e((string) $x['message']) ?><?php if (!empty($x['context']['route'])): ?><small class="muted block mono"><?= e((string) ($x['context']['method'] ?? '') . ' ' . $x['context']['route']) ?></small><?php endif; ?></td>
        <td class="small"><?= e((string) $x['source']) ?></td><td><?= (int) $x['count'] ?></td>
        <td class="small muted nowrap"><?= e(date('j M H:i', strtotime((string) $x['last_seen']))) ?></td>
        <td><?php if (empty($x['resolved_at'])): ?><form method="post" action="/admin/email/errors/<?= (int) $x['id'] ?>/resolve"><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Resolved</button></form><?php endif; ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
