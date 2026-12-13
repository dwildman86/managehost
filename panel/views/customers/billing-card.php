<?php
/** @var array $customer @var array $billing */
use ManageHost\Billing\Catalogue;

$c = $customer;
$plan = $c['billing_plan'] ?? null;
$id = (int) $c['id'];
$date = static fn ($v) => $v ? date('j M Y', strtotime((string) $v)) : '—';
$stripe = static fn (string $path) => 'https://dashboard.stripe.com/' . $path;
?>
<section class="card" id="billing">
  <header class="card-head"><h3><?= icon('activity') ?> Billing</h3>
    <?php if (!empty($c['billing_past_due_since'])): ?><?= status_badge('failed', 'Overdue since ' . $date($c['billing_past_due_since'])) ?>
    <?php elseif (!empty($c['billing_status'])): ?><?= status_badge(in_array($c['billing_status'], ['active', 'trialing'], true) ? 'active' : 'suspended', ucfirst(str_replace('_', ' ', (string) $c['billing_status']))) ?>
    <?php elseif ($plan): ?><?= status_badge('off', 'No subscription yet') ?><?php endif; ?>
  </header>
  <?php if (!$billing['enabled']): ?>
    <p class="muted small">Billing is off. To bill customers through Stripe, set <code>billing.enabled</code>, <code>billing.stripe.secret_key</code> and <code>billing.stripe.webhook_secret</code> in <code>/etc/managehost/config.php</code>, then run <code>mh billing sync-catalogue</code> (see docs/BILLING.md).</p>
  <?php endif; ?>
  <div class="grid-2">
    <div>
      <dl class="kv">
        <?php if (!empty($c['signup_status'])): ?>
          <dt>Signed up</dt><dd>online, <?= e($date($c['signed_up_at'])) ?> · <?= $c['signup_status'] === 'open' ? 'opened ' . e($date($c['opened_at'])) : '<strong>waiting for the first payment</strong>' ?>
            <?php if ($c['signup_status'] === 'awaiting_payment'): ?>
              <form method="post" action="/customers/<?= $id ?>/billing/open" style="display:inline" data-confirm="Open this account before their first payment has cleared? They can then add sites."><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Open now</button></form>
            <?php endif; ?></dd>
        <?php endif; ?>
        <dt>Plan</dt><dd><?= $plan ? '<strong>' . e(Catalogue::PLANS[$plan]['name']) . '</strong>' : '<span class="muted">not set</span>' ?></dd>
        <?php if ($plan): ?>
          <dt>Each month</dt><dd><?= Catalogue::money($billing['monthly']) ?> + VAT</dd>
          <dt>Burst this month</dt><dd><?= e(number_format($billing['minutes'] / 60, 1)) ?> of <?= e(number_format(Catalogue::BURST_INCLUDED_MINUTES[$plan] / 60)) ?> included hours<?= ($cost = Catalogue::burstCost($plan, (int) $billing['minutes'])) > 0 ? ' · ' . Catalogue::money($cost) . ' so far' : '' ?></dd>
        <?php endif; ?>
        <?php if (!empty($c['stripe_customer_id'])): ?>
          <dt>Stripe</dt><dd><a class="link mono small" href="<?= e($stripe('customers/' . $c['stripe_customer_id'])) ?>" target="_blank" rel="noopener"><?= e($c['stripe_customer_id']) ?></a><?php if (!empty($c['stripe_subscription_id'])): ?> · <a class="link mono small" href="<?= e($stripe('subscriptions/' . $c['stripe_subscription_id'])) ?>" target="_blank" rel="noopener"><?= e($c['stripe_subscription_id']) ?></a><?php endif; ?></dd>
        <?php endif; ?>
        <?php if (!empty($c['billing_period_end'])): ?><dt>Next invoice</dt><dd><?= e($date($c['billing_period_end'])) ?></dd><?php endif; ?>
        <?php if (!empty($c['billing_term_ends_at'])): ?><dt>Minimum term</dt><dd>until <?= e($date($c['billing_term_ends_at'])) ?></dd><?php endif; ?>
        <?php if (!empty($c['billing_cancel_at'])): ?><dt>Cancels</dt><dd><?= e($date($c['billing_cancel_at'])) ?></dd><?php endif; ?>
        <?php if (!empty($c['billing_paused_at'])): ?><dt>Add-ons</dt><dd><?= status_badge('suspended', 'Paused ' . $date($c['billing_paused_at'])) ?></dd><?php endif; ?>
        <?php if (!empty($c['billing_sync_error'])): ?><dt>Last sync</dt><dd class="small text-danger"><?= e($c['billing_sync_error']) ?></dd><?php endif; ?>
      </dl>
      <?php if ($plan && $billing['quantities']): ?>
        <ul class="list mt small"><?php foreach ($billing['quantities'] as $key => $n): $def = Catalogue::fixedPrices()[$key] ?? null; if (!$def) continue; ?>
          <li class="list-row"><span class="grow"><?= e($def['name']) ?><?= $n > 1 ? ' × ' . (int) $n : '' ?></span><?= Catalogue::money($def['amount'] * $n) ?></li>
        <?php endforeach; ?></ul>
      <?php endif; ?>
    </div>
    <div class="stack">
      <form method="post" action="/customers/<?= $id ?>/billing/plan" class="inline-form small">
        <?= csrf_field() ?>
        <select name="plan"><?php foreach (Catalogue::PLANS as $k => $p): ?><option value="<?= e($k) ?>" <?= $plan === $k ? 'selected' : '' ?>><?= e($p['name']) ?> · <?= Catalogue::money(Catalogue::planAmount($k)) ?></option><?php endforeach; ?></select>
        <button class="btn btn-sm"><?= $plan ? 'Change plan' : 'Set plan' ?></button>
      </form>
      <?php if ($plan && empty($c['stripe_subscription_id'])): ?>
        <p class="hint">Next: the customer presses <em>Set up payment</em> on their Billing page (they need panel access), or link a subscription you made by hand in Stripe:</p>
        <form method="post" action="/customers/<?= $id ?>/billing/adopt" class="inline-form small">
          <?= csrf_field() ?><input name="subscription" placeholder="sub_…" class="mono" required><button class="btn btn-sm">Link subscription</button>
        </form>
      <?php endif; ?>
      <details>
        <summary class="small">Account extras (set by us)</summary>
        <form method="post" action="/customers/<?= $id ?>/billing/extras" class="stack mt">
          <?= csrf_field() ?>
          <?php foreach (Catalogue::ADDONS as $a => $def): if ($def['site']) continue; ?>
            <label class="field"><span><?= e($def['name']) ?> <small class="muted"><?= Catalogue::money(Catalogue::addonAmount($a)) ?> per <?= e($def['unit']) ?></small></span><input type="number" min="0" max="999" name="qty_<?= e($a) ?>" value="<?= (int) ($billing['extras'][$a] ?? 0) ?>"></label>
          <?php endforeach; ?>
          <div><button class="btn btn-sm">Save extras</button></div>
        </form>
        <p class="hint">Autoscaling, warm standby, frequent backups and extended retention are billed from each site's settings, so they follow whatever is switched on. Engineer time goes on the next invoice from the Stripe dashboard.</p>
      </details>
      <?php if (!empty($c['stripe_subscription_id'])): ?>
        <div class="inline-form">
          <form method="post" action="/customers/<?= $id ?>/billing/sync"><?= csrf_field() ?><button class="btn btn-sm">Update subscription</button></form>
          <?php if (!empty($c['billing_paused_at'])): ?>
            <form method="post" action="/customers/<?= $id ?>/billing/resume"><?= csrf_field() ?><button class="btn btn-sm">Resume add-ons</button></form>
          <?php endif; ?>
        </div>
        <?php if (empty($c['billing_cancel_at']) && ($c['billing_status'] ?? '') !== 'canceled'): ?>
          <details>
            <summary class="small">Cancel the subscription</summary>
            <form method="post" action="/customers/<?= $id ?>/billing/cancel" class="stack mt" data-confirm="Cancel this customer's subscription at the end of the current period?">
              <?= csrf_field() ?>
              <?php if (!empty($c['billing_term_ends_at']) && $c['billing_term_ends_at'] > gmdate('Y-m-d')): ?>
                <label class="check"><input type="checkbox" name="override" value="1"> <span>End the minimum term early (runs until <?= e($date($c['billing_term_ends_at'])) ?>)</span></label>
              <?php endif; ?>
              <p class="hint">Stops billing at the end of the period. Sites aren't touched.</p>
              <div><button class="btn btn-sm btn-danger">Cancel at period end</button></div>
            </form>
          </details>
        <?php endif; ?>
      <?php endif; ?>
    </div>
  </div>
  <?php if (!empty($billing['fraud'])): ?>
    <div class="alert alert-error small mt"><strong>Card fraud</strong>
      <ul class="list small"><?php foreach ($billing['fraud'] as $f): ?>
        <li class="list-row"><span class="grow"><?= e($f['message']) ?><?php if ($f['card']): ?> <span class="muted">(<?= e($f['card']) ?>)</span><?php endif; ?>
          <?php if ($f['charge_id']): ?> <a href="<?= e($stripe('payments/' . $f['charge_id'])) ?>" target="_blank" rel="noopener">Payment in Stripe</a><?php endif; ?></span>
          <span class="muted"><?= e(time_ago($f['created_at'])) ?></span></li>
      <?php endforeach; ?></ul>
    </div>
  <?php endif; ?>
  <?php if ($billing['events']): ?>
    <ul class="list mt small"><?php foreach ($billing['events'] as $ev): ?>
      <li class="list-row"><span class="grow mono"><?= e($ev['type']) ?></span><span class="muted"><?= e(time_ago($ev['received_at'])) ?></span></li>
    <?php endforeach; ?></ul>
  <?php endif; ?>
</section>
