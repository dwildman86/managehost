<?php
/** @var array $domain @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account @var array $old @var array $errors */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
$records = $domain['records'] ?? [];
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email/domain', 'ctx' => $ctx]) ?>
<p class="small"><a class="link" href="/email">← Domains</a></p>
<?= field_error($errors, 'email') ?>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('globe') ?> <?= e($domain['name']) ?></h3>
    <form method="post" action="/email/domains/<?= e($domain['id']) ?>/verify"><?= csrf_field() ?><button class="btn btn-sm btn-primary"><?= icon('refresh', 14) ?> Check DNS now</button></form></header>
  <p class="pad-x small muted">Add these records where the domain's DNS is managed (Cloudflare, your registrar…), then check them. A domain sends once SPF, DKIM and DMARC check out<?= !empty($domain['inbound_enabled']) ? ', and receives once MX does' : '' ?>.
    <?= !empty($domain['last_checked_at']) ? 'Last checked ' . e(date('j M Y H:i', strtotime((string) $domain['last_checked_at']))) . ' UTC.' : '' ?></p>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Type</th><th>Name</th><th>Value</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($records as $r): if ($r['kind'] === 'mx' && empty($domain['inbound_enabled'])) continue; ?>
      <tr>
        <td><strong><?= e($r['type']) ?></strong><?= isset($r['priority']) ? '<small class="muted block">priority ' . (int) $r['priority'] . '</small>' : '' ?></td>
        <td class="mono small" style="word-break:break-all"><?= e($r['host']) ?></td>
        <td class="mono small" style="word-break:break-all;max-width:420px"><?= e($r['value']) ?><small class="muted block" style="font-family:inherit"><?= e($r['purpose'] ?? '') ?><?= !empty($r['note']) ? ' ' . e($r['note']) : '' ?></small></td>
        <td><?= !empty($r['verified']) ? status_badge('active', 'Found') : (!empty($r['optional']) ? status_badge('off', 'Optional') : status_badge('pending', 'Not seen')) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('mail') ?> Addresses</h3></header>
  <p class="pad-x small muted">Only these addresses may send<?= !empty($domain['inbound_enabled']) ? ' and receive' : '' ?>. <code>*</code> stands for any (e.g. <code>*</code> receives everything for the domain).</p>
  <?= field_error($errors, 'address') ?>
  <?php if (empty($domain['addresses'])): ?>
    <div class="empty small"><p>No addresses yet.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Address</th><th>Sends</th><th>Receives</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($domain['addresses'] as $a): $f = 'addr-' . e($a['id']); ?>
      <tr>
        <td class="mono"><?= e($a['address']) ?></td>
        <td><input type="checkbox" form="<?= $f ?>" name="can_send" value="1" <?= !empty($a['can_send']) ? 'checked' : '' ?> aria-label="Sends"></td>
        <td><input type="checkbox" form="<?= $f ?>" name="can_receive" value="1" <?= !empty($a['can_receive']) ? 'checked' : '' ?> aria-label="Receives"></td>
        <td class="row-actions">
          <form id="<?= $f ?>" method="post" action="/email/domains/<?= e($domain['id']) ?>/addresses/<?= e($a['id']) ?>" style="display:inline"><?= csrf_field() ?><button class="btn btn-sm">Save</button></form>
          <form method="post" action="/email/domains/<?= e($domain['id']) ?>/addresses/<?= e($a['id']) ?>/remove" style="display:inline" data-confirm="Remove <?= e($a['address']) ?>? Mail from and to it stops."><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Remove</button></form>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
  <form method="post" action="/email/domains/<?= e($domain['id']) ?>/addresses" class="pad-x stack" style="padding-top:16px">
    <?= csrf_field() ?>
    <div class="grid-2 tight">
      <label class="field"><span>New address</span>
        <span style="display:flex;align-items:center;gap:6px"><input name="local_part" value="<?= e($old['local_part'] ?? '') ?>" placeholder="hello" maxlength="64" autocomplete="off" spellcheck="false" required><span class="muted">@<?= e($domain['name']) ?></span></span>
        <?= field_error($errors, 'local_part') ?></label>
      <div class="field"><span>It</span>
        <label class="check"><input type="checkbox" name="can_send" value="1" <?= ($old['can_send'] ?? '1') ? 'checked' : '' ?>> Sends</label>
        <label class="check"><input type="checkbox" name="can_receive" value="1" <?= !empty($old['can_receive']) || (!$old && !empty($domain['inbound_enabled'])) ? 'checked' : '' ?>> Receives</label></div>
    </div>
    <div><button class="btn"><?= icon('plus') ?> Add address</button></div>
  </form>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('mail') ?> Receiving</h3></header>
    <form method="post" action="/email/domains/<?= e($domain['id']) ?>/receiving" class="stack">
      <?= csrf_field() ?>
      <label class="check"><input type="checkbox" name="inbound" value="1" <?= !empty($domain['inbound_enabled']) ? 'checked' : '' ?>> Receive email for <?= e($domain['name']) ?></label>
      <p class="small muted">Received mail goes where <a class="link" href="/email/receiving">Receiving</a> says (Desk, or your webhook). Turning this off stops receiving; sending carries on.</p>
      <div><button class="btn btn-sm">Save</button></div>
    </form>
  </section>
  <section class="card">
    <header class="card-head"><h3><?= icon('trash') ?> Remove this domain</h3></header>
    <p class="small muted">Its addresses go with it, and mail for it is no longer sent or received.</p>
    <form method="post" action="/email/domains/<?= e($domain['id']) ?>/delete" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Type <strong><?= e($domain['name']) ?></strong> to confirm</span><input name="confirm" autocomplete="off" spellcheck="false" required><?= field_error($errors, 'confirm') ?></label>
      <div><button class="btn btn-danger">Remove domain</button></div>
    </form>
  </section>
</div>
