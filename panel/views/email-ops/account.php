<?php
/** @var array $account @var ?array $linked @var list<array> $customers @var list<array> $parents @var ?list<array> $subs @var ?array $phone @var array $old @var array $errors */
$a = $account;
$week = $a['last_7_days'] ?? [];
$received = array_sum(array_map('intval', (array) ($week['received'] ?? [])));
$owner = $a['owner_details'] ?? [];
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/accounts']) ?>
<p class="small"><a class="link" href="/admin/email/accounts">← Accounts</a></p>
<?= field_error($errors, 'ops') ?>
<?php if (!empty($a['suspended_at'])): ?><div class="alert alert-error"><strong>Suspended</strong> <?= e(date('j M Y', strtotime((string) $a['suspended_at']))) ?>: it can't send, receive or sign in.</div><?php endif; ?>
<?php if (!empty($a['sending_paused_at'])): ?><div class="alert alert-warning"><strong>Sending paused</strong><?= !empty($a['sending_paused_reason']) ? ': ' . e((string) $a['sending_paused_reason']) : '' ?>. Receiving carries on.</div><?php endif; ?>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('inbox') ?> <?= e($a['name']) ?></h3></header>
    <dl class="kv">
      <dt>Account</dt><dd class="mono small"><?= e($a['id']) ?></dd>
      <dt>Made</dt><dd><?= e(date('j M Y', strtotime((string) $a['created_at']))) ?></dd>
      <dt>Owner</dt><dd><?= e((string) ($owner['owner_name'] ?? '')) ?><?= !empty($owner['company']) ? ', ' . e((string) $owner['company']) : '' ?></dd>
      <dt>Plan</dt><dd><?= e(ucfirst((string) ($a['billing']['plan'] ?? 'free'))) ?><?= !empty($a['billing']['status']) ? ' <small class="muted">(' . e((string) $a['billing']['status']) . ')</small>' : '' ?></dd>
      <?php if (!empty($a['sub_account_of'])): ?><dt>Sub-account of</dt><dd><a class="link" href="/admin/email/accounts/<?= e(is_array($a['sub_account_of']) ? (string) $a['sub_account_of']['id'] : (string) $a['sub_account_of']) ?>"><?= e(is_array($a['sub_account_of']) ? (string) ($a['sub_account_of']['name'] ?? $a['sub_account_of']['id']) : (string) $a['sub_account_of']) ?></a></dd><?php endif; ?>
      <?php if ((int) ($a['sub_accounts'] ?? 0) > 0): ?><dt>Sub-accounts</dt><dd><?= (int) $a['sub_accounts'] ?> <small class="muted">(desk-cloud's are its hosted Desk organisations)</small></dd><?php endif; ?>
      <dt>API keys</dt><dd><?= (int) ($a['api_keys']['active'] ?? 0) ?> active<?= !empty($a['api_keys']['last_used']) ? ', last used ' . e(date('j M Y H:i', strtotime((string) $a['api_keys']['last_used']))) : '' ?></dd>
      <dt>Last 7 days</dt><dd><?= number_format($received) ?> received, <?= number_format((int) ($week['sent'] ?? 0)) ?> sent, <?= (int) ($week['bounces'] ?? 0) ?> bounces, <?= (int) ($week['complaints'] ?? 0) ?> complaints</dd>
      <dt>Webhook</dt><dd class="small" style="word-break:break-all"><?= e((string) ($a['webhook_url'] ?? '—')) ?><?= !empty($a['webhook_failing_since']) ? ' ' . status_badge('failed', 'Failing') : '' ?></dd>
    </dl>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('users') ?> ManageHost customer</h3></header>
    <p class="small muted">The customer whose Email pages manage this account. Leave it unlinked for accounts nobody here manages.</p>
    <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/link" class="stack">
      <?= csrf_field() ?>
      <select name="customer_id">
        <option value="0">Not linked</option>
        <?php foreach ($customers as $c): $taken = $c['ghostparse_account_id'] !== null && $c['ghostparse_account_id'] !== $a['id']; ?>
          <option value="<?= (int) $c['id'] ?>" <?= (int) ($linked['id'] ?? 0) === (int) $c['id'] ? 'selected' : '' ?> <?= $taken ? 'disabled' : '' ?>><?= e($c['company'] ?: $c['name']) ?><?= $taken ? ' (has another account)' : '' ?></option>
        <?php endforeach; ?>
      </select><?= field_error($errors, 'customer_id') ?>
      <div><button class="btn btn-sm btn-primary">Save</button><?php if ($linked): ?> <a class="btn btn-sm" href="/email?customer=<?= (int) $linked['id'] ?>">Manage their email</a><?php endif; ?></div>
    </form>
  </section>
</div>

<div class="grid-2">
  <section class="card flush">
    <header class="card-head pad"><h3><?= icon('globe') ?> Domains</h3></header>
    <?php if (empty($a['domains'])): ?><div class="empty small"><p>None.</p></div><?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Domain</th><th>SPF</th><th>DKIM</th><th>DMARC</th><th>MX</th></tr></thead>
      <tbody><?php foreach ($a['domains'] as $d): ?>
        <tr><td><?= e($d['name']) ?></td>
          <?php foreach (['spf', 'dkim', 'dmarc', 'mx'] as $k): ?><td><?= !empty($d[$k . '_verified_at']) ? status_badge('active', '✓') : status_badge('off', '—') ?></td><?php endforeach; ?></tr>
      <?php endforeach; ?></tbody>
    </table></div>
    <?php endif; ?>
  </section>
  <section class="card flush" id="people">
    <header class="card-head pad"><h3><?= icon('user') ?> People</h3></header>
    <?= field_error($errors, 'users') ?>
    <?php if (empty($a['users'])): ?><div class="empty small"><p>None.</p></div><?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Email</th><th>Role</th><th>Last sign-in</th><th></th></tr></thead>
      <tbody><?php foreach ($a['users'] as $u): $act = "/admin/email/accounts/" . e($a['id']) . "/users/" . e((string) $u['id']); ?>
        <tr><td class="small"><?= e((string) $u['email']) ?><?= empty($u['email_verified_at']) ? ' ' . status_badge('off', 'Unverified') : '' ?><?= !empty($u['locked']) ? ' ' . status_badge('failed', 'Locked') : '' ?><?= !empty($u['two_factor']) ? ' ' . status_badge('active', 'Two-step') : '' ?></td><td><?= e((string) $u['role']) ?></td>
          <td class="small muted"><?= !empty($u['last_login_at']) ? e(date('j M Y', strtotime((string) $u['last_login_at']))) : 'Never' ?></td>
          <td><div class="toolbar" style="margin:0;flex-wrap:wrap">
            <?php if (!empty($u['locked'])): ?><form method="post" action="<?= $act ?>/unlock"><?= csrf_field() ?><button class="btn btn-sm">Unlock</button></form><?php endif; ?>
            <?php if (!empty($u['two_factor'])): ?><form method="post" action="<?= $act ?>/reset-2fa" data-confirm="Reset <?= e((string) $u['email']) ?>'s two-step sign-in? Only do this once you're sure it's them."><?= csrf_field() ?><button class="btn btn-sm">Reset two-step</button></form><?php endif; ?>
            <?php if (empty($u['email_verified_at'])): ?><form method="post" action="<?= $act ?>/resend-verification"><?= csrf_field() ?><button class="btn btn-sm">Resend verification</button></form><?php endif; ?>
          </div></td></tr>
      <?php endforeach; ?></tbody>
    </table></div>
    <?php endif; ?>
  </section>
</div>

<?php if (empty($a['sub_account_of'])): $mh = !empty($a['billed_by_managehost_at']); ?>
<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Billing</h3><?= $mh ? status_badge('active', 'Billed by ManageHost') : '' ?></header>
  <div class="pad-x">
  <?php if ($mh): ?>
    <p class="small">Since <?= e(date('j M Y', strtotime((string) $a['billed_by_managehost_at']))) ?>, ManageHost bills this account<?= (int) ($a['sub_accounts'] ?? 0) > 0 ? ' and its ' . (int) $a['sub_accounts'] . ' sub-accounts' : '' ?>: calls and meetings of more than 6 people by the minute, on the customer's ManageHost subscription. GhostParse doesn't charge it, and email has no allowance to run out of.</p>
    <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/billing" data-confirm="Hand <?= e($a['name']) ?> back to GhostParse's own billing? Calls stop until it has a GhostParse plan, and its email allowance comes back."><?= csrf_field() ?><input type="hidden" name="on" value="0"><button class="btn btn-sm">Hand back to GhostParse billing</button></form>
  <?php else: ?>
    <p class="small muted">Bill this account<?= (int) ($a['sub_accounts'] ?? 0) > 0 ? ' and its sub-accounts (for desk-cloud\'s: every hosted Desk organisation)' : '' ?> from ManageHost: its own GhostParse subscription<?= !empty($a['billing']['status']) && $a['billing']['status'] !== 'override' ? ' (' . e((string) $a['billing']['status']) . ')' : '' ?> is cancelled and invoiced now, email has no allowance, and calls and large meetings are charged on the linked customer's ManageHost subscription.</p>
    <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/billing" data-confirm="Bill <?= e($a['name']) ?> from ManageHost? Any GhostParse subscription it has is cancelled now."><?= csrf_field() ?><input type="hidden" name="on" value="1"><button class="btn btn-sm btn-primary">Bill from ManageHost</button></form>
  <?php endif; ?>
  </div>
</section>
<?php endif; ?>

<?php $parentOf = $a['sub_account_of'] ?? null; $parentId = is_array($parentOf) ? (string) ($parentOf['id'] ?? '') : (string) $parentOf; $parentName = is_array($parentOf) ? (string) ($parentOf['name'] ?? $parentId) : (string) ($a['parent_name'] ?? $parentId); ?>
<section class="card" id="parent">
  <header class="card-head"><h3><?= icon('layers') ?> Parent account</h3><?= !empty($a['reseller']) ? status_badge('active', 'Reseller') : '' ?></header>
  <div class="pad-x">
    <?= field_error($errors, 'parent_id') ?><?= field_error($errors, 'reseller') ?>
    <?php if ($parentId !== ''): ?>
      <p class="small">Under <a class="link" href="/admin/email/accounts/<?= e($parentId) ?>"><?= e($parentName) ?></a>: it runs on that account's plan, and that account's API keys with the "accounts" permission can act for it.</p>
      <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/parent" data-confirm="Take <?= e($a['name']) ?> out from under <?= e($parentName) ?>? Its email, DNS and API keys stay as they are."><?= csrf_field() ?><input type="hidden" name="parent_id" value=""><button class="btn btn-sm">Make it a standalone account</button></form>
    <?php elseif (!empty($a['reseller']) || (int) ($a['sub_accounts'] ?? 0) > 0): ?>
      <p class="small muted">It looks after <?= (int) ($a['sub_accounts'] ?? 0) ?> account<?= (int) ($a['sub_accounts'] ?? 0) === 1 ? '' : 's' ?>, so it can't go under another one. Move accounts under it from their own pages.</p>
      <?php if (!empty($a['reseller']) && (int) ($a['sub_accounts'] ?? 0) === 0): ?>
        <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/reseller"><?= csrf_field() ?><input type="hidden" name="enabled" value="0"><button class="btn btn-sm">Turn reseller features off</button></form>
      <?php endif; ?>
    <?php else: ?>
      <p class="small muted">Move it under another account (a reseller, such as WILDYE). Nothing about its email changes: its domains, DKIM keys, addresses, webhooks, logs and API keys stay with it, so no DNS or code changes. It then runs on the parent's plan, which must be billed by ManageHost or have a plan of its own.</p>
      <?php if ($parents === []): ?>
        <p class="small muted">No account has reseller features yet: turn them on, on the parent account's page.</p>
      <?php else: ?>
        <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/parent" class="stack" data-confirm="Move <?= e($a['name']) ?> under the chosen account? Its email, DNS and API keys stay as they are.">
          <?= csrf_field() ?>
          <select name="parent_id" required><option value="">Choose an account</option>
            <?php foreach ($parents as $p): ?><option value="<?= e((string) $p['id']) ?>"><?= e((string) $p['name']) ?></option><?php endforeach; ?>
          </select>
          <div><button class="btn btn-sm btn-primary">Move under it</button></div>
        </form>
      <?php endif; ?>
      <hr>
      <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/reseller"><?= csrf_field() ?><input type="hidden" name="enabled" value="1"><button class="btn btn-sm">Turn reseller features on</button></form>
      <p class="hint">So other accounts can be moved under this one.</p>
    <?php endif; ?>
  </div>
</section>

<?php if ($subs !== null): ?>
<section class="card flush" id="sub-accounts">
  <header class="card-head pad"><h3><?= icon('layers') ?> Sub-accounts</h3><span class="muted small"><?= count($subs) ?></span></header>
  <?php if ($subs === []): ?><div class="empty small"><p>None.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Account</th><th>Domains</th><th>This period</th><th>Last sign-in</th><th></th></tr></thead>
    <tbody><?php foreach ($subs as $s): ?>
      <tr><td><a class="link" href="/admin/email/accounts/<?= e((string) $s['id']) ?>"><?= e((string) $s['name']) ?></a><?= !empty($s['suspended']) ? ' ' . status_badge('failed', 'Suspended') : '' ?></td>
        <td><?= (int) ($s['domains'] ?? 0) ?></td><td><?= number_format((int) ($s['emails_this_period'] ?? 0)) ?> emails</td>
        <td class="small muted"><?= !empty($s['last_login']) ? e(date('j M Y', strtotime((string) $s['last_login']))) : 'Never' ?></td>
        <td><?= !empty($s['webhook_failing_since']) ? status_badge('failed', 'Webhook failing') : '' ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php $trunks = $phone['trunks'] ?? []; $mins = $phone['minutes'] ?? null; ?>
<?php if ($phone !== null && ($trunks !== [] || (int) ($mins['used'] ?? 0) > 0)): ?>
<section class="card flush" id="phone">
  <header class="card-head pad"><h3><?= icon('activity') ?> Phone</h3><?php if ($mins): ?><span class="muted small"><?= number_format((int) $mins['used']) ?> of <?= number_format((int) $mins['cap']) ?> minutes this month</span><?php endif; ?></header>
  <?= field_error($errors, 'phone') ?>
  <?php if ($trunks !== []): ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Trunk</th><th>Status</th><th>Numbers</th><th>Calls out</th><th></th></tr></thead>
    <tbody><?php foreach ($trunks as $t): ?>
      <tr><td><?= e((string) $t['label']) ?> <small class="muted mono"><?= e((string) $t['host']) ?></small></td>
        <td><?= status_badge(['registered' => 'active', 'off' => 'off', 'pending' => 'pending'][(string) $t['status']] ?? 'failed', ucfirst((string) $t['status'])) ?></td>
        <td class="small mono"><?= e(implode(', ', array_map(fn ($n) => (string) ($n['display'] ?? $n['number']), $t['numbers'] ?? []))) ?: '—' ?></td>
        <td><?= !empty($t['outbound']) ? (!empty($t['outbound_international']) ? 'On, international' : 'On') : 'Off' ?></td>
        <td><form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/trunks/<?= e((string) $t['id']) ?>" <?= !empty($t['enabled']) ? 'data-confirm="Turn off ' . e((string) $t['label']) . '? No calls in or out on it until it\'s turned back on."' : '' ?>><?= csrf_field() ?><input type="hidden" name="enabled" value="<?= !empty($t['enabled']) ? '0' : '1' ?>"><button class="btn btn-sm<?= !empty($t['enabled']) ? ' btn-danger' : '' ?>"><?= !empty($t['enabled']) ? 'Turn off' : 'Turn on' ?></button></form></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
  <?php if (!empty($linked)): ?><p class="small pad-x"><a class="link" href="/email/phone?customer=<?= (int) $linked['id'] ?>">Manage their phone →</a></p><?php endif; ?>
</section>
<?php endif; ?>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('pause') ?> Sending and access</h3></header>
    <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/sending" class="stack">
      <?= csrf_field() ?><input type="hidden" name="paused" value="<?= !empty($a['sending_paused_at']) ? '0' : '1' ?>">
      <?php if (empty($a['sending_paused_at'])): ?><label class="field"><span>Why pause sending</span><input name="reason" maxlength="300"></label><?php endif; ?>
      <div><button class="btn btn-sm"><?= !empty($a['sending_paused_at']) ? 'Resume sending' : 'Pause sending' ?></button></div>
    </form>
    <hr>
    <?php if (empty($a['suspended_at'])): ?>
      <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/suspend" class="stack" data-confirm="Suspend <?= e($a['name']) ?>? It stops sending, receiving and signing in.">
        <?= csrf_field() ?>
        <label class="field"><span>Why suspend</span><input name="reason" maxlength="300" required><?= field_error($errors, 'reason') ?></label>
        <div><button class="btn btn-sm btn-danger">Suspend</button></div>
      </form>
    <?php else: ?>
      <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/unsuspend"><?= csrf_field() ?><button class="btn btn-sm">Unsuspend</button></form>
    <?php endif; ?>
  </section>
  <section class="card">
    <header class="card-head"><h3><?= icon('trash') ?> Delete this account</h3></header>
    <p class="small muted">Everything goes: its people, domains, addresses, API keys and logs; anything using its keys stops working. Nobody is emailed. An account with sub-accounts can't be deleted until they are.</p>
    <form method="post" action="/admin/email/accounts/<?= e($a['id']) ?>/delete" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Type <strong><?= e($a['name']) ?></strong> to confirm</span><input name="confirm" autocomplete="off" required><?= field_error($errors, 'confirm') ?></label>
      <div><button class="btn btn-danger">Delete account</button></div>
    </form>
  </section>
</div>
