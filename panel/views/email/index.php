<?php
/** @var ?array $customer @var ?string $account @var bool $admin @var string $label @var list<array> $customers @var bool $configured @var list<array> $domains @var list<array> $keys @var ?string $error @var array $old @var array $errors */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email', 'ctx' => $ctx]) ?>

<?php if (!$configured): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('mail') ?> Email</h3></header>
    <?php if ($admin): ?>
      <p class="muted">Email isn't connected to GhostParse yet. Set <code>mail.ghostparse.panel_secret</code> in <code>/etc/managehost/secrets.php</code> to GhostParse's <code>MANAGEHOST_SECRET</code> (and <code>mail.ghostparse.api_url</code> if it isn't https://ghostparse.com). See docs/EMAIL.md.</p>
    <?php else: ?>
      <p class="muted">Email isn't available here yet.</p>
    <?php endif; ?>
  </section>
<?php elseif ($account === null): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('mail') ?> Email</h3></header>
    <?php if ($admin && $customer === null): ?>
      <p class="muted">Choose a customer above to manage their email. Customers appear once their GhostParse account is linked, in <a class="link" href="/admin/email/accounts">Email ops → Accounts</a>.</p>
    <?php elseif ($admin): ?>
      <p class="muted"><?= e($label) ?> has no GhostParse account linked. Link one in <a class="link" href="/admin/email/accounts">Email ops → Accounts</a>.</p>
    <?php else: ?>
      <p class="muted">Email isn't set up for your account yet. Ask us and we'll connect it.</p>
    <?php endif; ?>
  </section>
<?php else: ?>
  <?php if ($error !== null): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>
  <?= field_error($errors, 'email') ?>

  <section class="card flush">
    <header class="card-head pad"><h3><?= icon('globe') ?> Domains</h3></header>
    <p class="pad-x small muted">Each domain sends and receives through GhostParse once its DNS records are in place. Open one for its records and addresses.</p>
    <?php if (!$domains): ?>
      <div class="empty small"><p>No domains yet.</p></div>
    <?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Domain</th><th>Sending</th><th>Receiving</th><th>Addresses</th><th>Last checked</th></tr></thead>
      <tbody>
      <?php foreach ($domains as $d): ?>
        <tr>
          <td><a class="link" href="/email/domains/<?= e($d['id']) ?>"><strong><?= e($d['name']) ?></strong></a></td>
          <td><?= !empty($d['sending_ready']) ? status_badge('active', 'Ready') : status_badge('pending', 'DNS to add') ?></td>
          <td><?= empty($d['inbound_enabled']) ? status_badge('off', 'Off') : (!empty($d['inbound_ready']) ? status_badge('active', 'Ready') : status_badge('pending', 'MX to add')) ?></td>
          <td><?= count($d['addresses'] ?? []) ?></td>
          <td class="small muted"><?= !empty($d['last_checked_at']) ? e(date('j M Y H:i', strtotime((string) $d['last_checked_at']))) : '—' ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
    <?php endif; ?>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('plus') ?> Add a domain</h3></header>
    <form method="post" action="/email/domains" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Domain</span><input name="name" value="<?= e($old['name'] ?? '') ?>" placeholder="example.com" maxlength="253" autocomplete="off" spellcheck="false" required>
        <small class="hint">The domain your email comes from. To receive through GhostParse but keep your usual mailbox provider, use a subdomain (e.g. inbound.example.com).</small><?= field_error($errors, 'name') ?></label>
      <label class="check"><input type="checkbox" name="inbound" value="1" <?= !empty($old['inbound']) ? 'checked' : '' ?>> Receive email for it too (needs its MX record pointed at GhostParse)</label>
      <div><button class="btn btn-primary"><?= icon('plus') ?> Add domain</button></div>
    </form>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('key') ?> API keys</h3><a class="btn btn-sm" href="/email/keys">Manage</a></header>
    <p class="small muted"><?= count(array_filter($keys, fn ($k) => empty($k['revoked_at']))) ?> active. Desk, WordPress sites and your own code send with these.</p>
  </section>
<?php endif; ?>
