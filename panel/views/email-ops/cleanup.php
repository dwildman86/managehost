<?php
/** @var list<array> $found @var string $q @var array $links @var list<string> $keep @var ?array $plan @var array $old @var array $errors */
$known = [];
foreach ($found as $a) { $known[$a['id']] = $a['name'] . ' · ' . $a['owner']; }
foreach ($links as $id => $c) { $known[$id] ??= 'Linked to ' . ($c['company'] ?: $c['name']); }
foreach ($plan['keep'] ?? [] as $a) { $known[$a['id']] = $a['name'] . ($a['parent_account_id'] ? ' (sub-account)' : ''); }
foreach ($keep as $id) { $known[$id] ??= $id; }
$removing = $plan['remove'] ?? [];
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/cleanup']) ?>
<?= field_error($errors, 'ops') ?><?= field_error($errors, 'keep') ?>
<section class="card">
  <header class="card-head"><h3><?= icon('trash') ?> Clear out unused accounts</h3></header>
  <p class="small muted">Choose the GhostParse accounts to keep. Everything else is deleted for good, with its domains, keys and logs, apart from the sub-accounts kept accounts look after (desk-cloud's hosted Desk organisations stay with desk-cloud's account). Nobody is emailed. Accounts linked to customers are ticked to start with.</p>
  <form method="get" action="/admin/email/cleanup" class="toolbar">
    <?php foreach ($keep as $id): ?><input type="hidden" name="keep[]" value="<?= e($id) ?>"><?php endforeach; ?>
    <input name="q" value="<?= e($q) ?>" placeholder="Find an account to keep: name, email or domain" style="min-width:320px">
    <button class="btn btn-sm">Find</button>
  </form>
  <form method="get" action="/admin/email/cleanup" class="stack">
    <input type="hidden" name="preview" value="1">
    <ul class="list">
      <?php foreach ($known as $id => $text): ?>
        <li class="list-row"><label class="check grow"><input type="checkbox" name="keep[]" value="<?= e((string) $id) ?>" <?= in_array((string) $id, $keep, true) ? 'checked' : '' ?>> <?= e($text) ?> <small class="muted mono"><?= e((string) $id) ?></small></label></li>
      <?php endforeach; ?>
    </ul>
    <div><button class="btn btn-primary">See what would be deleted</button></div>
  </form>
</section>

<?php if ($plan !== null): ?>
<section class="card flush">
  <header class="card-head pad"><h3>Keeping <?= count($plan['keep']) ?>, deleting <?= count($removing) ?></h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Kept</th><th>People</th><th>Domains</th><th>Emails sent</th></tr></thead>
    <tbody><?php foreach ($plan['keep'] as $a): ?>
      <tr><td><a class="link" href="/admin/email/accounts/<?= e($a['id']) ?>"><?= e($a['name']) ?></a><?= $a['parent_account_id'] ? ' ' . status_badge('off', 'Sub-account') : '' ?></td><td><?= (int) $a['users'] ?></td><td><?= (int) $a['domains'] ?></td><td><?= number_format((int) $a['sent']) ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php if ($removing): ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Deleted</th><th>Made</th><th>People</th><th>Domains</th><th>Emails sent</th></tr></thead>
    <tbody><?php foreach (array_slice($removing, 0, 300) as $a): ?>
      <tr><td><a class="link" href="/admin/email/accounts/<?= e($a['id']) ?>"><?= e($a['name']) ?></a></td><td class="small muted"><?= e(date('j M Y', strtotime((string) $a['created_at']))) ?></td><td><?= (int) $a['users'] ?></td><td><?= (int) $a['domains'] ?></td><td><?= number_format((int) $a['sent']) ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php if (count($removing) > 300): ?><p class="pad-x small muted" style="padding-top:12px">And <?= count($removing) - 300 ?> more.</p><?php endif; ?>
  <form method="post" action="/admin/email/cleanup" class="pad-x stack" style="padding-top:16px">
    <?= csrf_field() ?>
    <?php foreach ($keep as $id): ?><input type="hidden" name="keep[]" value="<?= e($id) ?>"><?php endforeach; ?>
    <input type="hidden" name="expect" value="<?= count($removing) ?>">
    <label class="field" style="max-width:360px"><span>Type <strong>delete <?= count($removing) ?></strong> to confirm</span><input name="confirm" autocomplete="off" required><?= field_error($errors, 'confirm') ?></label>
    <div><button class="btn btn-danger">Delete <?= count($removing) ?> account<?= count($removing) === 1 ? '' : 's' ?></button></div>
  </form>
  <?php else: ?>
    <p class="pad-x muted" style="padding-top:12px">Nothing else to delete.</p>
  <?php endif; ?>
</section>
<?php endif; ?>
