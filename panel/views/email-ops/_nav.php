<?php
/** @var string $here */
$tabs = ['/admin/email' => 'Overview', '/admin/email/accounts' => 'Accounts', '/admin/email/deliverability' => 'Deliverability', '/admin/email/protection' => 'Protection',
    '/admin/email/errors' => 'Errors', '/admin/email/incidents' => 'Status page', '/admin/email/log' => 'Operator log', '/admin/email/cleanup' => 'Clean up'];
?>
<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Email ops" style="flex-wrap:wrap">
    <?php foreach ($tabs as $href => $label): $on = $href === $here; ?>
      <a href="<?= $href ?>" class="seg-link<?= $on ? ' is-on' : '' ?>"<?= $on ? ' aria-current="page"' : '' ?>><span><?= e($label) ?></span></a>
    <?php endforeach; ?>
  </div>
  <a class="link small" href="/email">Customers' email →</a>
</div>
