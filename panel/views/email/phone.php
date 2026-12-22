<?php
/** @var array $phone @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account @var array $old @var array $errors */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
$min = $phone['minutes'] ?? [];
$meet = $phone['meetings'] ?? null;
$trunks = $phone['trunks'] ?? [];
$calls = $phone['calls'] ?? [];
$when = static fn ($t) => $t ? date('j M H:i', strtotime((string) $t)) : '—';
$badge = static fn (string $s) => status_badge(['registered' => 'active', 'off' => 'off', 'pending' => 'pending'][$s] ?? 'failed', ucfirst($s));
$formats = ['plus' => '+44 7700 900123', 'digits' => '447700900123', 'national' => '07700 900123'];
$trunkFields = static function (array $t = [], bool $tls = false) use ($formats): string {
    ob_start(); ?>
    <div class="grid-2 tight">
      <label class="field"><span>Name</span><input name="label" maxlength="100" value="<?= e((string) ($t['label'] ?? '')) ?>" placeholder="Office line"></label>
      <label class="field"><span>Provider's SIP server</span><input name="host" maxlength="255" required value="<?= e((string) ($t['host'] ?? '')) ?>" placeholder="sip.provider.com"></label>
      <label class="field"><span>Transport</span><select name="transport">
        <?php foreach (['udp' => 'UDP', 'tcp' => 'TCP', 'tls' => 'TLS (encrypted)'] as $k => $v): if ($k === 'tls' && !$tls && ($t['transport'] ?? '') !== 'tls') { continue; } ?>
          <option value="<?= $k ?>" <?= ($t['transport'] ?? 'udp') === $k ? 'selected' : '' ?>><?= $v ?></option>
        <?php endforeach; ?></select></label>
      <label class="field"><span>Port</span><input name="port" type="number" min="1024" max="65535" value="<?= e((string) ($t['port'] ?? '')) ?>" placeholder="5060"></label>
      <label class="field"><span>SIP username</span><input name="username" maxlength="64" required autocomplete="off" value="<?= e((string) ($t['username'] ?? '')) ?>"></label>
      <label class="field"><span>SIP password</span><input name="password" type="password" maxlength="128" autocomplete="new-password" <?= $t === [] ? 'required' : 'placeholder="Unchanged"' ?>></label>
      <label class="field"><span>Auth username <small class="muted">(if different)</small></span><input name="auth_username" maxlength="64" autocomplete="off" value="<?= e((string) ($t['auth_username'] ?? '')) ?>"></label>
      <label class="field"><span>Outbound proxy <small class="muted">(optional)</small></span><input name="proxy" maxlength="255" value="<?= e((string) ($t['proxy'] ?? '')) ?>"></label>
      <label class="field"><span>Numbers sent to the provider as</span><select name="dial_format">
        <?php foreach ($formats as $k => $v): ?><option value="<?= $k ?>" <?= ($t['dial_format'] ?? 'plus') === $k ? 'selected' : '' ?>><?= e($v) ?></option><?php endforeach; ?></select></label>
    </div>
    <?php return (string) ob_get_clean();
};
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email/phone', 'ctx' => $ctx]) ?>
<?= field_error($errors, 'email') ?>
<?php if (!empty($phone['refusal'])): ?><div class="alert alert-warning"><?= e((string) $phone['refusal']) ?></div><?php endif; ?>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('activity') ?> Call minutes this month</h3><?= !empty($min['reached']) ? status_badge('failed', 'Limit reached') : '' ?></header>
    <p><strong><?= number_format((int) ($min['used'] ?? 0)) ?></strong> of <?= number_format((int) ($min['cap'] ?? 0)) ?> minutes used<?= (int) ($min['cap'] ?? 0) > 0 ? ' (' . min(100, (int) round(100 * (int) ($min['used'] ?? 0) / max(1, (int) $min['cap']))) . '%)' : '' ?>.</p>
    <p class="small muted">Calls in and out on your trunks are billed at 1p a minute on your ManageHost subscription. At the limit, calls stop until next month, so a fault or misuse can't run up a bill. Your provider bills you for the line and calls out as well.</p>
    <form method="post" action="/email/phone/minutes" class="inline-form">
      <?= csrf_field() ?>
      <label class="field" style="margin:0"><span>Monthly limit (minutes)</span><input name="cap" type="number" min="0" max="<?= (int) ($min['max_cap'] ?? 100000) ?>" value="<?= e((string) ($old['cap'] ?? $min['cap'] ?? '')) ?>" placeholder="<?= (int) ($min['default_cap'] ?? 2000) ?>"><?= field_error($errors, 'cap') ?></label>
      <button class="btn btn-sm">Save</button>
    </form>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('users') ?> Large meetings</h3></header>
    <?php if ($meet === null): ?>
      <p class="small muted">Not available on this account.</p>
    <?php else: ?>
      <p><strong><?= number_format((int) ($meet['billable_minutes'] ?? 0)) ?></strong> person-minutes in meetings of more than 6 people this month: £<?= number_format(((int) ($meet['cost_pence'] ?? 0)) / 100, 2) ?> of a £<?= number_format(((int) ($meet['cap_pence'] ?? 0)) / 100, 2) ?> cap.</p>
      <p class="small muted">Desk meetings of up to 6 people are included. Bigger ones are 12p a person-hour. At the cap, meetings go back to 6 people until next month.</p>
      <form method="post" action="/email/phone/meeting-cap" class="inline-form">
        <?= csrf_field() ?>
        <label class="field" style="margin:0"><span>Monthly cap (£)</span><input name="cap_pounds" type="number" min="0" step="1" value="<?= e((string) ($old['cap_pounds'] ?? (isset($meet['cap_pence']) ? (int) $meet['cap_pence'] / 100 : ''))) ?>"><?= field_error($errors, 'cap_pounds') ?></label>
        <button class="btn btn-sm">Save</button>
      </form>
    <?php endif; ?>
  </section>
</div>

<section class="card">
  <header class="card-head"><h3><?= icon('server') ?> Your SIP trunks</h3></header>
  <p class="small muted pad-x">Bring your own SIP trunk and numbers from any provider. Calls to your numbers ring in Desk, and Desk can call out on them.</p>
  <?php if ($trunks === []): ?><div class="empty small"><p>No trunks yet: add one below.</p></div><?php endif; ?>
  <?php foreach ($trunks as $t): $tid = (string) $t['id']; ?>
    <div class="pad-x" id="trunk-<?= e($tid) ?>" style="border-top:1px solid var(--border);padding-top:12px;padding-bottom:12px">
      <div class="toolbar" style="justify-content:space-between">
        <div><strong><?= e((string) $t['label']) ?></strong> <?= $badge((string) $t['status']) ?>
          <span class="small muted mono"><?= e((string) $t['username']) ?>@<?= e((string) $t['host']) ?>:<?= (int) $t['port'] ?> (<?= e(strtoupper((string) $t['transport'])) ?>)</span></div>
        <div class="toolbar" style="margin:0">
          <form method="post" action="/email/phone/trunks/<?= e($tid) ?>/check"><?= csrf_field() ?><button class="btn btn-sm">Check</button></form>
          <form method="post" action="/email/phone/trunks/<?= e($tid) ?>/enabled"><?= csrf_field() ?><input type="hidden" name="enabled" value="<?= !empty($t['enabled']) ? '0' : '1' ?>"><button class="btn btn-sm"><?= !empty($t['enabled']) ? 'Turn off' : 'Turn on' ?></button></form>
          <form method="post" action="/email/phone/trunks/<?= e($tid) ?>/delete" data-confirm="Remove <?= e((string) $t['label']) ?> and its numbers? Calls to them stop ringing in Desk."><?= csrf_field() ?><button class="btn btn-sm btn-danger">Remove</button></form>
        </div>
      </div>
      <?= field_error($errors, 'trunk_' . $tid) ?>
      <p class="small muted">Last registered <?= e($when($t['registered_at'] ?? null)) ?> · last call <?= e($when($t['last_call_at'] ?? null)) ?></p>
      <table class="table small">
        <thead><tr><th>Number</th><th>Name</th><th>Last call</th><th></th></tr></thead>
        <tbody>
          <?php foreach ($t['numbers'] ?? [] as $n): ?>
            <tr><td class="mono"><?= e((string) ($n['display'] ?? $n['number'])) ?></td><td><?= e((string) ($n['label'] ?? '')) ?></td><td class="muted"><?= e($when($n['last_call_at'] ?? null)) ?></td>
              <td><form method="post" action="/email/phone/trunks/<?= e($tid) ?>/numbers/remove" data-confirm="Remove <?= e((string) $n['number']) ?>?"><?= csrf_field() ?><input type="hidden" name="number" value="<?= e((string) $n['number']) ?>"><button class="btn btn-sm btn-ghost">Remove</button></form></td></tr>
          <?php endforeach; ?>
          <tr><td colspan="4">
            <form method="post" action="/email/phone/trunks/<?= e($tid) ?>/numbers" class="inline-form">
              <?= csrf_field() ?>
              <input name="number" maxlength="30" required placeholder="+44 20 7946 0000" aria-label="Number">
              <input name="label" maxlength="100" placeholder="Name (optional)" aria-label="Name">
              <button class="btn btn-sm">Add number</button>
            </form>
          </td></tr>
        </tbody>
      </table>
      <form method="post" action="/email/phone/trunks/<?= e($tid) ?>/outbound" class="stack" style="margin-top:8px">
        <?= csrf_field() ?>
        <label class="check"><input type="hidden" name="outbound" value="0"><input type="checkbox" name="outbound" value="1" <?= !empty($t['outbound']) ? 'checked' : '' ?>> Desk can make calls out on this trunk</label>
        <label class="check"><input type="hidden" name="international" value="0"><input type="checkbox" name="international" value="1" <?= !empty($t['outbound_international']) ? 'checked' : '' ?>> Including international numbers</label>
        <?php if (empty($t['outbound_accepted_at'])): ?>
          <label class="check"><input type="checkbox" name="accept" value="1"> I understand our provider bills us for every call made, and we're responsible for them</label>
        <?php endif; ?>
        <div><button class="btn btn-sm">Save calls out</button></div>
      </form>
      <details style="margin-top:8px"><summary class="small link">Edit trunk</summary>
        <form method="post" action="/email/phone/trunks/<?= e($tid) ?>" class="stack" style="margin-top:8px">
          <?= csrf_field() ?><?= $trunkFields($t, !empty($phone['tls'])) ?>
          <div><button class="btn btn-sm btn-primary">Save trunk</button></div>
        </form>
      </details>
    </div>
  <?php endforeach; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('plus') ?> Add a SIP trunk</h3></header>
  <?= field_error($errors, 'trunk') ?>
  <form method="post" action="/email/phone/trunks" class="stack">
    <?= csrf_field() ?><?= $trunkFields([], !empty($phone['tls'])) ?>
    <div><button class="btn btn-primary">Add trunk</button></div>
  </form>
</section>

<section class="card flush">
  <header class="card-head pad"><h3><?= icon('list') ?> Recent calls</h3></header>
  <?php if ($calls === []): ?><div class="empty small"><p>No calls yet.</p></div><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>When</th><th></th><th>From</th><th>To</th><th>Minutes</th><th>Outcome</th></tr></thead>
    <tbody><?php foreach ($calls as $c): ?>
      <tr><td class="small"><?= e($when($c['created_at'] ?? null)) ?></td><td><?= ($c['direction'] ?? '') === 'in' ? 'In' : 'Out' ?><?= !empty($c['emergency']) ? ' ' . status_badge('failed', 'Emergency') : '' ?></td>
        <td class="mono small"><?= e((string) ($c['from_display'] ?? $c['from'] ?? '')) ?></td><td class="mono small"><?= e((string) ($c['to_display'] ?? $c['to'] ?? '')) ?></td>
        <td><?= (int) ($c['minutes'] ?? 0) ?></td><td class="small muted"><?= e((string) ($c['reason_text'] ?? $c['status'] ?? '')) ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
