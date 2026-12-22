<?php
/** @var array $settings @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account @var array $old @var array $errors */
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
  <p class="small muted">Mail to an address that receives is posted, parsed, to this webhook. An address with a webhook of its own uses that instead.</p>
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
