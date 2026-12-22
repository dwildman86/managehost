<?php
/** @var list<array> $suppressions @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account @var array $old @var array $errors */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
$reasons = ['bounce' => 'Bounced', 'complaint' => 'Marked as spam', 'unsubscribe' => 'Unsubscribed', 'manual' => 'Added by you'];
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email/suppressions', 'ctx' => $ctx]) ?>
<?= field_error($errors, 'email') ?>
<section class="card flush">
  <header class="card-head pad"><h3><?= icon('shield') ?> Suppressed addresses</h3><span class="muted small"><?= count($suppressions) ?></span></header>
  <p class="small muted pad-x">Mail isn't sent to these addresses: they bounced, or the person marked your mail as spam. That keeps your sending reputation good. Only remove one when you know the address works again, or the person asked to hear from you.</p>
  <?php if ($suppressions === []): ?><div class="empty small"><p>None.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Address</th><th>Why</th><th>Detail</th><th>Since</th><th></th></tr></thead>
    <tbody><?php foreach ($suppressions as $s): ?>
      <tr><td class="small"><?= e((string) $s['address']) ?></td><td><?= e($reasons[(string) ($s['reason'] ?? '')] ?? (string) ($s['reason'] ?? '')) ?></td>
        <td class="small muted" style="max-width:340px;word-break:break-word"><?= e(mb_strimwidth((string) ($s['detail'] ?? ''), 0, 160, '…')) ?></td>
        <td class="small muted"><?= e(date('j M Y', strtotime((string) $s['created_at']))) ?></td>
        <td><form method="post" action="/email/suppressions/remove" data-confirm="Send to <?= e((string) $s['address']) ?> again?"><?= csrf_field() ?><input type="hidden" name="address" value="<?= e((string) $s['address']) ?>"><button class="btn btn-sm btn-ghost">Remove</button></form></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
