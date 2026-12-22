<?php
/** @var string $here @var array $ctx (customer, admin, label, customers) */
$tabs = ['/email' => 'Domains', '/email/keys' => 'API keys', '/email/receiving' => 'Receiving', '/email/phone' => 'Phone', '/email/deliveries' => 'Delivery log', '/email/suppressions' => 'Suppressed', '/email/dmarc' => 'DMARC'];
// An account-wide webhook is only for accounts that already have one (Desk sets one on each address itself).
if ($here !== '/email/receiving' && !\ManageHost\Controllers\EmailController::showReceiving($ctx['account'] ?? null)) {
    unset($tabs['/email/receiving']);
}
?>
<?php if ($ctx['admin']): ?>
  <form method="get" action="<?= e($here) ?>" class="toolbar">
    <label class="field" style="margin:0"><span class="sr-only">Customer</span>
      <select name="customer" onchange="this.form.submit()">
        <option value="">Choose a customer…</option>
        <?php foreach ($ctx['customers'] as $c): ?><option value="<?= (int) $c['id'] ?>" <?= (int) ($ctx['customer']['id'] ?? 0) === (int) $c['id'] ? 'selected' : '' ?>><?= e($c['company'] ?: $c['name']) ?></option><?php endforeach; ?>
      </select></label>
    <noscript><button class="btn btn-sm">Show</button></noscript>
    <a class="link small" href="/admin/email">Email ops →</a>
  </form>
<?php endif; ?>
<?php if ($ctx['account'] !== null): ?>
<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Email">
    <?php foreach ($tabs as $href => $label): $on = $href === $here; ?>
      <a href="<?= $href ?>" class="seg-link<?= $on ? ' is-on' : '' ?>"<?= $on ? ' aria-current="page"' : '' ?>><span><?= e($label) ?></span></a>
    <?php endforeach; ?>
  </div>
  <?php if ($ctx['admin']): ?><span class="muted small">Managing <?= e($ctx['label']) ?>'s email</span><?php endif; ?>
</div>
<?php endif; ?>
