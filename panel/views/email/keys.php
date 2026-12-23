<?php
/** @var list<array> $keys @var ?array $newKey @var bool $reseller @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account @var array $old @var array $errors */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
$live = array_values(array_filter($keys, fn ($k) => empty($k['revoked_at'])));
$scopes = ['send' => 'Send email', 'domains' => 'Manage domains and addresses (Desk needs this)'];
if ($admin && !empty($reseller)) {
    $scopes['accounts'] = 'Manage sub-accounts: create this account\'s customers\' accounts and act for them (desk-cloud\'s reseller key)';
}
$scopeNames = ['send' => 'Send email', 'domains' => 'Manage domains', 'accounts' => 'Sub-accounts', 'integrations' => 'Integrations'];
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email/keys', 'ctx' => $ctx]) ?>
<?php if ($newKey !== null): ?>
  <div class="alert alert-success"><strong><?= e($newKey['name']) ?></strong>: copy this key now, it isn't shown again.
    <span class="mono" style="display:block;margin-top:6px;word-break:break-all"><?= e($newKey['key']) ?></span></div>
<?php endif; ?>
<?= field_error($errors, 'email') ?><?= field_error($errors, 'key') ?>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('key') ?> API keys</h3></header>
  <p class="pad-x small muted">Everything that sends through GhostParse uses one: Desk, WordPress sites (they're set up for you), and your own code. Give each its own, so one can be revoked without touching the rest.</p>
  <?php if (!$live): ?>
    <div class="empty small"><p>No keys yet.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Name</th><th>Key</th><th>May</th><th>Last used</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($live as $k): ?>
      <tr>
        <td><strong><?= e($k['name']) ?></strong><small class="muted block">Made <?= e(date('j M Y', strtotime((string) $k['created_at']))) ?></small></td>
        <td class="mono small"><?= e($k['prefix']) ?>…</td>
        <td class="small"><?= e(implode(', ', array_map(static fn ($sc) => $scopeNames[$sc] ?? $sc, (array) $k['scopes']))) ?></td>
        <td class="small muted"><?= !empty($k['last_used_at']) ? e(date('j M Y H:i', strtotime((string) $k['last_used_at']))) : 'Never' ?></td>
        <td><form method="post" action="/email/keys/<?= e($k['id']) ?>/revoke" data-confirm="Revoke <?= e($k['name']) ?>? Anything using it stops sending straight away."><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Revoke</button></form></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('plus') ?> New key</h3></header>
  <form method="post" action="/email/keys" class="stack">
    <?= csrf_field() ?>
    <label class="field"><span>Name</span><input name="name" value="<?= e($old['name'] ?? '') ?>" maxlength="60" placeholder="Booking system" required><?= field_error($errors, 'name') ?></label>
    <fieldset class="field"><span>It may</span>
      <?php foreach ($scopes as $s => $text): ?>
        <label class="check"><input type="checkbox" name="scopes[]" value="<?= $s ?>" <?= in_array($s, (array) ($old['scopes'] ?? ['send']), true) ? 'checked' : '' ?>> <?= e($text) ?></label>
      <?php endforeach; ?>
      <?= field_error($errors, 'scopes') ?></fieldset>
    <div><button class="btn btn-primary"><?= icon('key') ?> Make key</button></div>
  </form>
</section>
