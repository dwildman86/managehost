<?php
/** @var array $account @var array $sites @var array $quantities @var int $monthly @var array $extras @var array $minutes @var ?array $calls @var array $invoices @var ?string $invoice_error @var bool $checkout_done */
use ManageHost\Billing\Catalogue;

$plan = $account['billing_plan'] ?? null;
$subscribed = !empty($account['stripe_subscription_id']) && !in_array($account['billing_status'], ['canceled', 'incomplete_expired'], true);
$vat = Catalogue::vatRate();
$burst = array_sum($minutes);
$included = $plan ? Catalogue::BURST_INCLUDED_MINUTES[$plan] : 0;
$burstCost = $plan ? Catalogue::burstCost($plan, $burst) : 0;
$siteAddons = ['autoscaling', 'warm_standby', 'frequent_backups', 'extended_retention'];
$date = static fn ($v) => $v ? date('j M Y', strtotime((string) $v)) : '—';
?>
<?php if ($checkout_done): ?>
  <div class="alert alert-success">Thank you. Your payment details are set up and your subscription is starting; this page updates within a minute or so. Bacs Direct Debit collections take a few working days.</div>
<?php endif; ?>
<?php if (($account['signup_status'] ?? null) === 'awaiting_payment'): ?>
  <?php if (!$subscribed): ?>
    <div class="alert alert-info"><strong>One step left.</strong> Set up payment below and your account opens as soon as the first payment clears: straight away by card, or in a few working days by Bacs Direct Debit. Then you can add your sites.</div>
  <?php else: ?>
    <div class="alert alert-info"><strong>Your payment is on its way.</strong> Your account opens as soon as the first payment clears, usually within a few working days for Direct Debit. We'll email you when it does.</div>
  <?php endif; ?>
<?php endif; ?>
<?php if (!empty($account['billing_past_due_since'])): ?>
  <div class="alert alert-error"><strong>A payment has failed</strong> (since <?= e($date($account['billing_past_due_since'])) ?>). Your sites keep running. Please pay the open invoice below or update your payment details.<?= empty($account['billing_paused_at']) ? ' After 14 days, optional add-ons (warm standby, frequent backups) are paused, and hosted Desk becomes read-only, until it is paid.' : '' ?></div>
<?php endif; ?>
<?php if (!empty($account['billing_paused_at'])): ?>
  <div class="alert alert-warning">Warm standbys and frequent backups are <strong>paused</strong> until the overdue invoice is paid; they switch back on by themselves when it is. Security features and your daily backups are never paused.</div>
<?php endif; ?>

<div class="grid-3">
  <section class="card">
    <header class="card-head"><h3><?= icon('shield') ?> Plan</h3><?= $subscribed ? status_badge(in_array($account['billing_status'], ['active', 'trialing'], true) ? 'active' : 'failed', ucfirst(str_replace('_', ' ', (string) $account['billing_status']))) : '' ?></header>
    <?php if (!$plan): ?>
      <p class="muted">Your plan hasn't been set up in the panel yet. Please get in touch and we'll do it.</p>
    <?php else: ?>
      <dl class="kv">
        <dt>Plan</dt><dd><strong><?= e(Catalogue::PLANS[$plan]['name']) ?></strong> · <?= Catalogue::money(Catalogue::planAmount($plan)) ?>/month</dd>
        <?php if ($subscribed): ?>
          <dt>Next invoice</dt><dd><?= e($date($account['billing_period_end'])) ?></dd>
        <?php endif; ?>
        <?php if (!empty($account['billing_term_ends_at'])): ?>
          <dt>Minimum term</dt><dd>until <?= e($date($account['billing_term_ends_at'])) ?></dd>
        <?php endif; ?>
        <?php if (!empty($account['billing_cancel_at'])): ?>
          <dt>Ends</dt><dd><?= e($date($account['billing_cancel_at'])) ?></dd>
        <?php endif; ?>
      </dl>
      <?php if ($subscribed): ?>
        <form method="post" action="/billing/portal" class="mt"><?= csrf_field() ?><button class="btn btn-sm">Payment details &amp; invoices</button></form>
        <p class="hint">Opens Stripe's secure billing portal: change your Direct Debit or card, billing address or VAT number, and download invoices.</p>
      <?php else: ?>
        <form method="post" action="/billing/checkout" class="mt"><?= csrf_field() ?><button class="btn btn-primary btn-sm">Set up payment</button></form>
        <p class="hint">Set up Bacs Direct Debit<?= config('billing.allow_cards', true) ? ' (or a card)' : '' ?> on Stripe's secure page. Your subscription starts straight away; we never see your bank or card details.</p>
      <?php endif; ?>
    <?php endif; ?>
  </section>

  <section class="card span-2">
    <header class="card-head"><h3><?= icon('activity') ?> Each month</h3></header>
    <?php if ($plan): ?>
      <div class="table-wrap"><table class="table">
        <tbody>
        <?php foreach ($quantities as $key => $n): $def = Catalogue::fixedPrices()[$key] ?? null; if (!$def) continue; ?>
          <tr><td><?= e($def['name']) ?><?= $n > 1 ? ' × ' . (int) $n : '' ?></td><td class="right"><?= Catalogue::money($def['amount'] * $n) ?></td></tr>
        <?php endforeach; ?>
        <tr><td class="muted">VAT at <?= e((string) $vat) ?>%</td><td class="right muted"><?= Catalogue::money($monthly * $vat / 100) ?></td></tr>
        <tr><td><strong>Total a month</strong></td><td class="right"><strong><?= Catalogue::money($monthly * (1 + $vat / 100)) ?></strong></td></tr>
        </tbody>
      </table></div>
      <p class="small muted mt">Burst servers this month: <strong><?= e(number_format($burst / 60, 1)) ?> server-hours</strong><?php if ($included > 0): ?> of <?= e(number_format($included / 60)) ?> included<?php endif; ?>. Beyond that, £0.15 an hour, billed in arrears<?= $burstCost > 0 ? ': <strong>' . Catalogue::money($burstCost) . '</strong> so far (ex-VAT)' : '' ?>. Each site's maximum servers setting caps it.</p>
      <?php if (!empty($calls)): ?>
        <p class="small muted mt">Calls and meetings this month<?= $calls['updated'] ? ' (to ' . e(date('j M H:i', strtotime((string) $calls['updated']) ?: time())) . ' UTC)' : '' ?>:
          <strong><?= e(number_format($calls['phone_minutes'])) ?> call minutes</strong> at <?= e(Catalogue::callsPencePerMinute()) ?>p<?= $calls['calls_cost'] > 0 ? ' = ' . Catalogue::money($calls['calls_cost']) : '' ?>,
          and <strong><?= e(number_format($calls['meeting_minutes'] / 60, 1)) ?> person-hours</strong> of meetings of more than 6 people at <?= e(rtrim(rtrim(number_format((float) Catalogue::meetingPencePerMinute() * 60, 2), '0'), '.')) ?>p an hour<?= $calls['meetings_cost'] > 0 ? ' = ' . Catalogue::money($calls['meetings_cost']) : '' ?>,
          billed in arrears (ex-VAT). Calls go over your own SIP trunk and numbers; meetings of up to 6 are free.<?php if (count($calls['by_source']) > 1): ?>
          <?php foreach ($calls['by_source'] as $src => $u): ?><span class="block"><?= e($src) ?>: <?= e(number_format($u['phone_minutes'])) ?> call minutes, <?= e(number_format($u['meeting_minutes'] / 60, 1)) ?> meeting person-hours</span><?php endforeach; ?>
          <?php endif; ?></p>
      <?php endif; ?>
    <?php else: ?>
      <p class="muted">Prices appear here once your plan is set up.</p>
    <?php endif; ?>
  </section>
</div>

<?php if ($plan): ?>
<section class="card flush" id="addons">
  <header class="card-head pad"><h3><?= icon('zap') ?> Add-ons for each site</h3></header>
  <p class="pad-x small muted">Switch an add-on on or off and see the price before you confirm. Changes are prorated: you pay, or are credited, for the rest of the current month.<?= $plan === 'critical' ? ' Your Critical plan includes autoscaling on every site and one warm standby.' : '' ?></p>
  <?php if (!$sites): ?>
    <div class="empty small"><p>No sites yet.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Site</th><?php foreach ($siteAddons as $a): ?><th><?= e(Catalogue::ADDONS[$a]['name']) ?><small class="muted block fw-normal"><?= Catalogue::money(Catalogue::addonAmount($a)) ?>/month</small></th><?php endforeach; ?></tr></thead>
    <tbody>
    <?php foreach ($sites as $s): $on = Catalogue::siteAddons($s); $paused = array_filter(explode(',', (string) ($s['billing_paused'] ?? ''))); ?>
      <tr>
        <td><strong><?= e($s['domain']) ?></strong><?php if (!empty($minutes[(int) $s['id']])): ?><small class="muted block"><?= e(number_format($minutes[(int) $s['id']] / 60, 1)) ?> burst hours this month</small><?php endif; ?></td>
        <?php foreach ($siteAddons as $a): $isOn = in_array($a, $on, true); $why = Catalogue::unavailable($a, $plan, $s); ?>
          <td>
            <?php if (in_array($a, $paused, true)): ?>
              <span class="chip">paused</span>
            <?php elseif ($isOn): ?>
              <span class="chip chip-ok">on</span>
              <?php if (Catalogue::ADDONS[$a]['self_service']): ?><a class="link small" href="/billing/addon?site=<?= (int) $s['id'] ?>&amp;addon=<?= e($a) ?>&amp;on=0">Switch off</a><?php endif; ?>
            <?php elseif ($why === null): ?>
              <a class="btn btn-sm" href="/billing/addon?site=<?= (int) $s['id'] ?>&amp;addon=<?= e($a) ?>&amp;on=1">Add</a>
            <?php else: ?>
              <span class="small muted" title="<?= e($why) ?>"><?= $a === 'autoscaling' && in_array($plan, Catalogue::ADDONS['autoscaling']['plans'], true) ? 'Ask us' : '—' ?></span>
            <?php endif; ?>
          </td>
        <?php endforeach; ?>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <p class="pad-x small muted">Autoscaling is set up with you, because it needs servers and thresholds planned for your site: just ask. Frequent backups: databases every hour (kept 48 hours) and everything every 6 hours (kept 7 days). Extended retention: weekly copies for 12 weeks and monthly copies for 12 months, as well as 14 daily ones.</p>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php if (array_filter($extras)): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('server') ?> Also on your account</h3></header>
  <ul class="list"><?php foreach ($extras as $a => $n): if ($n < 1 || !isset(Catalogue::ADDONS[$a])) continue; ?>
    <li class="list-row"><span class="grow"><?= e(Catalogue::ADDONS[$a]['name']) ?> × <?= (int) $n ?> <small class="muted">per <?= e(Catalogue::ADDONS[$a]['unit']) ?></small></span><?= Catalogue::money(Catalogue::addonAmount($a) * $n) ?>/month</li>
  <?php endforeach; ?></ul>
</section>
<?php endif; ?>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('list') ?> Invoices</h3></header>
  <?php if ($invoice_error): ?>
    <p class="pad-x muted"><?= e($invoice_error) ?></p>
  <?php elseif (!$invoices): ?>
    <div class="empty small"><p>No invoices yet.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Invoice</th><th>Date</th><th>Total</th><th>Status</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($invoices as $inv): $st = (string) ($inv['status'] ?? ''); ?>
      <tr>
        <td class="mono"><?= e((string) ($inv['number'] ?? 'Draft')) ?></td>
        <td><?= e(date('j M Y', (int) ($inv['created'] ?? time()))) ?></td>
        <td><?= Catalogue::money((int) ($inv['total'] ?? 0)) ?></td>
        <td><?= status_badge(['paid' => 'active', 'open' => 'suspended', 'uncollectible' => 'failed', 'void' => 'off', 'draft' => 'off'][$st] ?? 'off', ucfirst($st === 'open' ? 'due' : $st)) ?></td>
        <td class="right">
          <?php if (!empty($inv['hosted_invoice_url'])): ?><a class="btn btn-sm<?= $st === 'open' ? ' btn-primary' : '' ?>" href="<?= e((string) $inv['hosted_invoice_url']) ?>" target="_blank" rel="noopener"><?= $st === 'open' ? 'Pay' : 'View' ?></a><?php endif; ?>
          <?php if (!empty($inv['invoice_pdf'])): ?><a class="link small" href="<?= e((string) $inv['invoice_pdf']) ?>" target="_blank" rel="noopener">PDF</a><?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>
