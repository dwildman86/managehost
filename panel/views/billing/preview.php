<?php
/** @var array $account @var array $site @var string $addon @var bool $on @var ?string $why @var ?array $preview @var ?string $error */
use ManageHost\Billing\Catalogue;

$name = Catalogue::ADDONS[$addon]['name'];
$vat = Catalogue::vatRate();
?>
<section class="card" style="max-width:640px">
  <header class="card-head"><h3><?= icon('zap') ?> <?= $on ? 'Add' : 'Remove' ?> <?= e($name) ?> <?= $on ? 'to' : 'from' ?> <?= e($site['domain']) ?></h3></header>
  <?php if ($why !== null): ?>
    <p><?= e($why) ?></p>
    <p><a class="btn btn-sm" href="/billing">Back to billing</a></p>
  <?php elseif ($error !== null || $preview === null): ?>
    <div class="alert alert-error"><?= e($error ?? 'Your plan hasn\'t been set up yet.') ?></div>
    <p><a class="btn btn-sm" href="/billing">Back to billing</a></p>
  <?php else: ?>
    <dl class="kv">
      <dt>Each month now</dt><dd><?= Catalogue::money($preview['before']) ?> + VAT (<?= Catalogue::money($preview['before'] * (1 + $vat / 100)) ?>)</dd>
      <dt>Each month after</dt><dd><strong><?= Catalogue::money($preview['after']) ?></strong> + VAT (<?= Catalogue::money($preview['after'] * (1 + $vat / 100)) ?>)</dd>
      <?php if ($preview['proration'] !== null): ?>
        <dt>This month</dt><dd><?php if ($preview['proration'] >= 0): ?><?= Catalogue::money($preview['proration']) ?> + VAT for the rest of this period<?php else: ?><?= Catalogue::money(-$preview['proration']) ?> + VAT credited for the rest of this period<?php endif; ?><?= $preview['period_end'] ? ' (until ' . e(date('j M Y', strtotime((string) $preview['period_end']))) . ')' : '' ?>, on your next invoice.</dd>
      <?php elseif ($preview['before'] === $preview['after']): ?>
        <dt>This month</dt><dd>No change to the price<?= $account['billing_plan'] === 'critical' && $addon === 'warm_standby' ? ': your plan includes one warm standby' : '' ?>.</dd>
      <?php else: ?>
        <dt>This month</dt><dd>Billed from when your subscription starts.</dd>
      <?php endif; ?>
    </dl>
    <?php if (!$on && $addon === 'extended_retention'): ?>
      <div class="alert alert-warning">Weekly and monthly copies older than 14 days are <strong>deleted</strong> at the next backup run.</div>
    <?php elseif (!$on && $addon === 'frequent_backups'): ?>
      <div class="alert alert-info">Backups go back to once a day. Hourly and 6-hourly copies are kept until they age out (48 hours and 7 days).</div>
    <?php elseif ($on && $addon === 'warm_standby'): ?>
      <p class="small muted">A copy of the site is kept installed and deployed on a spare server, ready to take traffic within seconds when the site gets busy. It's ready a few minutes after you switch it on.</p>
    <?php elseif ($on && $addon === 'frequent_backups'): ?>
      <p class="small muted">Databases are backed up every hour (kept 48 hours) and everything every 6 hours (kept 7 days), from the next hour. Up to 10 GB; larger sites are charged £5 a month per extra 10 GB.</p>
    <?php elseif ($on && $addon === 'extended_retention'): ?>
      <p class="small muted">As well as 14 daily copies, one backup a week is kept for 12 weeks and one a month for 12 months. Up to 10 GB; larger sites are charged £5 a month per extra 10 GB.</p>
    <?php endif; ?>
    <form method="post" action="/billing/addon" class="inline-form mt">
      <?= csrf_field() ?>
      <input type="hidden" name="site" value="<?= (int) $site['id'] ?>">
      <input type="hidden" name="addon" value="<?= e($addon) ?>">
      <input type="hidden" name="on" value="<?= $on ? '1' : '0' ?>">
      <button class="btn <?= $on ? 'btn-primary' : 'btn-danger' ?>"><?= $on ? 'Confirm and add' : 'Confirm and remove' ?></button>
      <a class="btn" href="/billing">Cancel</a>
    </form>
  <?php endif; ?>
</section>
