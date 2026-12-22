<?php
/** @var array $settings @var ?string $newSecret @var ?string $oldValidUntil @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account @var array $old @var array $errors */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
$v = static fn (string $k) => $old[$k] ?? $settings[$k] ?? null;
$checks = [
    'reject_viruses' => 'Refuse mail carrying a virus',
    'reject_risky_attachments' => 'Refuse risky attachments (programs, macros)',
    'enforce_dmarc' => 'Refuse mail that fails the sender\'s DMARC policy',
    'reject_bulk_inbound' => 'Refuse bulk mail sent to many of your addresses at once',
    'drop_auto_replies' => 'Drop out-of-office and other automatic replies',
];
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email/receiving', 'ctx' => $ctx]) ?>
<?= field_error($errors, 'email') ?>
<section class="card">
  <header class="card-head"><h3><?= icon('mail') ?> Receiving</h3></header>
  <p class="small muted">An account-wide webhook, for accounts that already use one. Desk doesn't need it: Desk sets a webhook on each of its addresses itself, and an address with a webhook of its own always uses that.</p>
  <form method="post" action="/email/receiving" class="stack">
    <?= csrf_field() ?>
    <div class="grid-2 tight">
      <label class="field"><span>Webhook</span><input name="webhook_url" type="url" value="<?= e((string) $v('webhook_url')) ?>" placeholder="https://example.com/inbound" maxlength="2000"><small class="hint">Where received mail is posted.</small><?= field_error($errors, 'webhook_url') ?></label>
      <label class="field"><span>Backup webhook</span><input name="backup_webhook_url" type="url" value="<?= e((string) $v('backup_webhook_url')) ?>" maxlength="2000"><small class="hint">Tried when the first doesn't answer.</small><?= field_error($errors, 'backup_webhook_url') ?></label>
    </div>
    <fieldset class="field"><span>Protection</span>
      <?php foreach ($checks as $k => $text): ?>
        <label class="check"><input type="hidden" name="<?= $k ?>" value="0"><input type="checkbox" name="<?= $k ?>" value="1" <?= $v($k) ? 'checked' : '' ?>> <?= e($text) ?></label>
      <?php endforeach; ?>
    </fieldset>
    <label class="field" style="max-width:260px"><span>Spam score to refuse at</span><input name="spam_threshold" type="number" min="1" max="20" step="1" value="<?= (int) ($v('spam_threshold') ?? 6) ?>"><small class="hint">Lower is stricter. 6 suits most.</small><?= field_error($errors, 'spam_threshold') ?></label>
    <div><button class="btn btn-primary">Save</button></div>
  </form>
</section>

<?php if (!empty($newSecret)): ?>
<div class="alert alert-success" role="status">
  <strong>The new signing secret</strong>, shown this once: copy it into your app now.
  <div class="mono" style="word-break:break-all;margin-top:6px;user-select:all"><?= e($newSecret) ?></div>
  <?php if (!empty($oldValidUntil)): ?><p class="small" style="margin:6px 0 0">The old one keeps working until <?= e(date('j M Y H:i', strtotime((string) $oldValidUntil))) ?>, so nothing is missed while you change it.</p><?php endif; ?>
</div>
<?php endif; ?>
<section class="card">
  <header class="card-head"><h3><?= icon('zap') ?> Test and secure the webhook</h3></header>
  <p class="small muted">Send a sample message to your webhook to see it arrive. Every post is signed with your signing secret, so your app can check it came from us: replace the secret if it may have leaked.</p>
  <div class="toolbar">
    <form method="post" action="/email/receiving/test"><?= csrf_field() ?><input type="hidden" name="target" value="main"><button class="btn btn-sm">Send a test</button></form>
    <?php if (!empty($settings['backup_webhook_url'])): ?><form method="post" action="/email/receiving/test"><?= csrf_field() ?><input type="hidden" name="target" value="backup"><button class="btn btn-sm">Test the backup</button></form><?php endif; ?>
    <form method="post" action="/email/receiving/secret" data-confirm="Make a new signing secret? The old one keeps working for a while, so you can change your app over."><?= csrf_field() ?><button class="btn btn-sm">Replace the signing secret</button></form>
    <form method="post" action="/email/receiving/secret" data-confirm="Replace the signing secret now, with no overlap? Posts signed with the old one fail your app's check straight away."><?= csrf_field() ?><input type="hidden" name="immediate" value="1"><button class="btn btn-sm btn-danger">Replace it now (it leaked)</button></form>
  </div>
</section>
