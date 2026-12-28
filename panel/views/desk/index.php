<?php
/** @var list<array> $orgs @var ?array $account @var bool $admin @var bool $enabled @var ?string $cannot @var list<array> $customers @var int $preselect @var array $old @var array $errors */
use ManageHost\Billing\Catalogue;

$domain = (string) config('desk.base_domain', '');
$stateBadge = static fn (array $o): string => match (true) {
    $o['status'] === 'failed' => status_badge('failed', 'Setting up stopped'),
    $o['status'] !== 'ready' => status_badge('provisioning', 'Setting up'),
    default => status_badge(['active' => 'active', 'past_due' => 'suspended', 'read_only' => 'suspended', 'closed' => 'off'][$o['state']] ?? 'off',
        ['active' => 'Active', 'past_due' => 'Payment due', 'read_only' => 'Read-only', 'closed' => 'Cancelled'][$o['state']] ?? $o['state']),
};
$plan = (string) ($old['plan'] ?? 'business');
?>
<?php if (!$enabled): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('mail') ?> Desk</h3></header>
    <?php if ($admin): ?>
      <p class="muted">Hosted Desk isn't connected yet. Set <code>desk.api_url</code> (desk-cloud's billing site, e.g. <code>https://billing.desk.example.com/</code>) and <code>desk.api_secret</code> (from <code>desk-cloud api:secret</code>, also in desk-cloud's <code>admin.php</code>) in <code>/etc/managehost/config.php</code>. See docs/DESK-CLOUD.md, Selling Desk from the panel.</p>
    <?php else: ?>
      <p class="muted">Desk isn't available here yet.</p>
    <?php endif; ?>
  </section>
<?php else: ?>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('mail') ?> <?= $admin ? 'Every customer\'s Desk' : 'Your Desk' ?></h3></header>
  <p class="pad-x small muted">Desk is business email on your own domain, with calendars, contacts, files, meetings and e-signatures, encrypted in its database and run by us. Each Desk is an organisation of its own, billed per person on your monthly invoice.</p>
  <?php if (!$orgs): ?>
    <div class="empty small"><p>No Desk yet.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Organisation</th><?php if ($admin): ?><th>Customer</th><?php endif; ?><th>Plan</th><th>People</th><th>A month</th><th>Status</th></tr></thead>
    <tbody>
    <?php foreach ($orgs as $o): ?>
      <tr>
        <td><a class="link" href="/desk/<?= e($o['slug']) ?>"><strong><?= e($o['name']) ?></strong></a><small class="muted block"><?= e((string) preg_replace('#^https://|/$#', '', (string) ($o['url'] ?? $o['slug']))) ?></small></td>
        <?php if ($admin): ?><td><a class="link" href="/customers/<?= (int) $o['user_id'] ?>"><?= e((string) $o['customer']) ?></a></td><?php endif; ?>
        <td><?= e(Catalogue::DESK_PLANS[$o['plan']]['name'] ?? $o['plan']) ?><?= (int) $o['storage_units'] > 0 ? '<small class="muted block">+' . (int) $o['storage_units'] * Catalogue::DESK_STORAGE['gb'] . ' GB</small>' : '' ?></td>
        <td><?= (int) $o['seats'] ?></td>
        <td><?= $o['state'] === 'closed' || $o['status'] !== 'ready' ? '—' : Catalogue::money(Catalogue::deskMonthly((string) $o['plan'], (int) $o['seats'], (int) $o['storage_units'])) ?></td>
        <td><?= $stateBadge($o) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>

<section class="card" id="new">
  <header class="card-head"><h3><?= icon('plus') ?> <?= $orgs ? 'Add another Desk' : 'Get Desk' ?></h3></header>
  <?php if ($cannot !== null): ?>
    <div class="alert alert-info"><?= e($cannot) ?><?= str_contains($cannot, 'Billing') ? ' <a class="link" href="/billing">Billing</a>' : '' ?></div>
  <?php else: ?>
  <?= field_error($errors, 'desk') ?>
  <form method="post" action="/desk" class="stack" data-confirm="Set up this Desk and add it to the monthly invoice?">
    <?= csrf_field() ?>
    <?php if ($admin): $selected = (int) ($old['user_id'] ?? $preselect); ?>
      <label class="field"><span>For customer</span>
        <select name="user_id" required>
          <option value="">Choose…</option>
          <?php foreach ($customers as $c): ?><option value="<?= (int) $c['id'] ?>" <?= $selected === (int) $c['id'] ? 'selected' : '' ?>><?= e($c['company'] ?: $c['name']) ?></option><?php endforeach; ?>
        </select><?= field_error($errors, 'user_id') ?>
        <small class="hint">It goes on their subscription, so they need payment set up (unless billing is off).</small>
      </label>
    <?php endif; ?>
    <div class="grid-2 tight">
      <label class="field"><span>Organisation name</span><input name="name" value="<?= e($old['name'] ?? ($account['company'] ?? '')) ?>" maxlength="120" required><?= field_error($errors, 'name') ?></label>
      <label class="field"><span>Desk's address</span><input name="slug" value="<?= e($old['slug'] ?? '') ?>" maxlength="40" pattern="[a-z][a-z0-9\-]{1,38}[a-z0-9]" placeholder="acme" autocomplete="off" spellcheck="false" required>
        <small class="hint"><?= $domain !== '' ? 'Desk opens at <strong>name.' . e($domain) . '</strong>.' : 'Desk opens at a name of your own on our Desk domain.' ?> Lower-case letters, digits and hyphens. Your own domain (desk.yourcompany.com) can be added afterwards.</small><?= field_error($errors, 'slug') ?></label>
    </div>
    <fieldset class="field">
      <span>Plan</span>
      <div class="segmented">
        <?php foreach (Catalogue::DESK_PLANS as $key => $p): ?>
          <label><input type="radio" name="plan" value="<?= e($key) ?>" <?= $plan === $key ? 'checked' : '' ?>><span><?= e($p['name']) ?> · <?= Catalogue::money(Catalogue::deskAmount($key)) ?> a person</span></label>
        <?php endforeach; ?>
      </div>
      <small class="hint"><?php foreach (Catalogue::DESK_PLANS as $p): ?><strong><?= e($p['name']) ?></strong>: <?= e($p['blurb']) ?>; <?= (int) $p['gb_per_seat'] ?> GB of files a person. <?php endforeach; ?>Prices are a month, before VAT.</small>
      <?= field_error($errors, 'plan') ?>
    </fieldset>
    <div class="grid-2 tight">
      <label class="field"><span>People</span><input name="seats" type="number" min="1" max="10000" value="<?= (int) ($old['seats'] ?? 5) ?>" required><small class="hint">Everyone who signs in to Desk. Change it any time.</small><?= field_error($errors, 'seats') ?></label>
      <label class="field"><span>Extra storage</span><input name="storage_units" type="number" min="0" max="1000" value="<?= (int) ($old['storage_units'] ?? 0) ?>"><small class="hint">Blocks of <?= (int) Catalogue::DESK_STORAGE['gb'] ?> GB at <?= Catalogue::money(Catalogue::deskAmount('storage')) ?> a month each.</small><?= field_error($errors, 'storage_units') ?></label>
    </div>
    <div class="grid-2 tight">
      <label class="field"><span>Who'll run it</span><input name="owner_email" type="email" value="<?= e($old['owner_email'] ?? ($account['email'] ?? '')) ?>" maxlength="254" required><small class="hint">Desk's first administrator: they sign in with this address and add everyone else.</small><?= field_error($errors, 'owner_email') ?></label>
      <label class="field"><span>Their name</span><input name="owner_name" value="<?= e($old['owner_name'] ?? ($account['name'] ?? '')) ?>" maxlength="120"></label>
    </div>
    <div class="alert alert-info"><strong>Desk isn't traditional email hosting.</strong> Email is stored, encrypted, in Desk's database, not in mailboxes on a mail server. There's no IMAP, POP or SMTP access, so Outlook, Apple Mail, Thunderbird and phone mail apps can't connect: everyone uses Desk in a browser or as an installed app. Email can't be moved to another provider as mailboxes later; it can be downloaded as files. Desk is for business use only.</div>
    <label class="check"><input type="checkbox" name="understand" value="1" required <?= !empty($old['understand']) ? 'checked' : '' ?>> <?= $admin ? 'The customer has been told this, and Desk is for their business' : 'This is for business use, and I understand Desk isn\'t traditional email hosting and won\'t work with other email apps' ?></label><?= field_error($errors, 'understand') ?>
    <?php if ($admin): ?>
      <label class="check"><input type="checkbox" name="reviewed" value="1"> The name or address looks like another brand's, and we've checked it's theirs</label>
    <?php endif; ?>
    <p class="small muted">Billed from today, prorated for the rest of the month, on your ManageHost invoice. Setting it up takes a few seconds; the first administrator's password is shown once, on the next page.</p>
    <div><button class="btn btn-primary"><?= icon('plus') ?> Set up Desk</button></div>
  </form>
  <?php endif; ?>
</section>
<?php endif; ?>
