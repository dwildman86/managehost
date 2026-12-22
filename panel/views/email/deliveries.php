<?php
/** @var list<array> $deliveries @var ?int $next @var string $status @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
$tabs = ['' => 'All', 'delivered' => 'Delivered', 'failed' => 'Failed', 'deferred' => 'Retrying', 'rejected' => 'Refused', 'dropped' => 'Dropped'];
$tone = ['delivered' => 'active', 'failed' => 'failed', 'deferred' => 'pending', 'rejected' => 'suspended', 'dropped' => 'off'];
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email/deliveries', 'ctx' => $ctx]) ?>
<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Status">
    <?php foreach ($tabs as $k => $text): ?>
      <a href="?status=<?= $k ?>" class="seg-link<?= $k === $status ? ' is-on' : '' ?>"><span><?= e($text) ?></span></a>
    <?php endforeach; ?>
  </div>
  <span class="muted small">Received mail, newest first. Times in UTC.</span>
</div>
<section class="card flush">
  <?php if (!$deliveries): ?>
    <div class="empty small"><p>Nothing <?= $status !== '' ? e(strtolower($tabs[$status])) . ' ' : '' ?>in the log.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>When</th><th>To</th><th>From</th><th>Status</th><th>Where</th></tr></thead>
    <tbody>
    <?php foreach ($deliveries as $d): ?>
      <tr>
        <td class="small nowrap"><?= e(date('j M H:i:s', strtotime((string) $d['created_at']))) ?></td>
        <td class="mono small"><?= e(implode(', ', array_slice((array) ($d['recipients'] ?? []), 0, 3))) ?></td>
        <td class="small"><?= e((string) ($d['sender_domain'] ?? '—')) ?></td>
        <td><?= status_badge($tone[$d['status']] ?? 'off', $tabs[$d['status']] ?? ucfirst((string) $d['status'])) ?><?= !empty($d['reason']) ? '<small class="muted block">' . e((string) $d['reason']) . '</small>' : '' ?></td>
        <td class="small muted"><?= e((string) ($d['webhook_host'] ?? '')) ?><?= !empty($d['http_status']) ? ' · HTTP ' . (int) $d['http_status'] : '' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php if ($next): ?><p class="pad-x" style="padding-top:12px"><a class="btn btn-sm" href="?status=<?= e($status) ?>&amp;before=<?= (int) $next ?>">Older</a></p><?php endif; ?>
  <?php endif; ?>
</section>
