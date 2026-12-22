<?php
/** @var array $org @var ?array $live @var ?string $password @var array $customer @var ?string $cannot @var bool $billing @var array $user @var array $old @var array $errors */
use ManageHost\Billing\Catalogue;

$isAdmin = ($user['role'] ?? '') === 'admin';
$usage = $live['usage'] ?? null;
$closed = $org['state'] === 'closed';
$gb = static fn (int $mb): string => $mb >= 1024 ? number_format($mb / 1024) . ' GB' : $mb . ' MB';
$includedMb = (int) ($live['storage_mb'] ?? ((Catalogue::DESK_PLANS[$org['plan']]['gb_per_seat'] ?? 0) * (int) $org['seats'] + (int) $org['storage_units'] * Catalogue::DESK_STORAGE['gb']) * 1024);
$plan = (string) ($old['plan'] ?? $org['plan']);
?>
<p class="small"><a class="link" href="/desk">← Desk</a></p>

<?php if ($password !== null): ?>
  <div class="alert alert-success"><strong>Desk is ready.</strong> Sign in at <a class="link" href="<?= e((string) $org['url']) ?>" target="_blank" rel="noopener"><?= e((string) $org['url']) ?></a> as <strong><?= e($org['owner_email']) ?></strong> with this first password, shown this once:
    <span class="mono"><?= e($password) ?></span>. Change it once you're in. Desk then shows a short list to get started: add your domain, its DNS records, mailboxes and your team.</div>
<?php endif; ?>
<?php if ($org['status'] === 'failed'): ?>
  <div class="alert alert-warning"><strong>Setting up stopped part way.</strong> Nothing is billed until it's ready. <?= $isAdmin && $org['error'] ? '<span class="mono small">' . e((string) $org['error']) . '</span>' : '' ?>
    <form method="post" action="/desk/<?= e($org['slug']) ?>/retry" style="display:inline"><?= csrf_field() ?><button class="btn btn-sm">Carry on</button></form></div>
<?php endif; ?>
<?php if ($org['state'] === 'past_due'): ?>
  <div class="alert alert-error">A payment has failed. Desk keeps working, and shows its administrators a warning. <a class="link" href="/billing">Pay it on the Billing page</a>.</div>
<?php elseif ($org['state'] === 'read_only'): ?>
  <div class="alert alert-error"><strong>Desk is read-only</strong> until the overdue invoice is paid: sending and changes wait, and nothing is lost. It switches back by itself when it's paid. <a class="link" href="/billing">Billing</a></div>
<?php elseif ($closed): ?>
  <div class="alert alert-warning"><strong>Cancelled</strong> <?= $org['closed_at'] ? e(date('j M Y', strtotime((string) $org['closed_at']))) : '' ?>. It's read-only and no longer billed; everything can still be read and downloaded until it's deleted, 30 days after cancelling.</div>
<?php endif; ?>
<?php if ($isAdmin && !empty($org['sync_error'])): ?>
  <div class="alert alert-warning small">desk-cloud hasn't had its latest state (<?= e($org['state']) ?>) yet: <?= e((string) $org['sync_error']) ?>. Retried every minute.</div>
<?php endif; ?>
<?= field_error($errors, 'desk') ?>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('mail') ?> <?= e($org['name']) ?></h3>
      <?php if ($org['status'] === 'ready' && !$closed && $org['url']): ?><a class="btn btn-sm btn-primary" href="<?= e((string) $org['url']) ?>" target="_blank" rel="noopener"><?= icon('external', 14) ?> Open Desk</a><?php endif; ?></header>
    <dl class="kv">
      <dt>Address</dt><dd><?= $org['url'] ? '<a class="link" href="' . e((string) $org['url']) . '" target="_blank" rel="noopener">' . e((string) preg_replace('#^https://|/$#', '', (string) $org['url'])) . '</a>' : '—' ?></dd>
      <?php if ($isAdmin): ?><dt>Customer</dt><dd><a class="link" href="/customers/<?= (int) $customer['id'] ?>"><?= e((string) ($customer['company'] ?: $customer['name'])) ?></a></dd><?php endif; ?>
      <dt>Administrator</dt><dd><?= e($org['owner_email']) ?></dd>
      <dt>Plan</dt><dd><?= e(Catalogue::DESK_PLANS[$org['plan']]['name'] ?? $org['plan']) ?></dd>
      <dt>People</dt><dd><?= $usage ? (int) $usage['users'] . ' of ' : '' ?><?= (int) $org['seats'] ?></dd>
      <dt>Files</dt><dd><?= $usage ? e(number_format($usage['storage_bytes'] / (1 << 30), 1)) . ' GB of ' : '' ?><?= e($gb($includedMb)) ?></dd>
      <?php if (!$closed): ?><dt>A month</dt><dd><?= Catalogue::money(Catalogue::deskMonthly((string) $org['plan'], (int) $org['seats'], (int) $org['storage_units'])) ?> + VAT<?= $billing ? ', on the ManageHost invoice' : '' ?></dd><?php endif; ?>
      <dt>Since</dt><dd><?= e(date('j M Y', strtotime((string) $org['created_at']))) ?></dd>
    </dl>
    <?php if ($live === null && $org['status'] === 'ready'): ?><p class="small muted">Desk didn't answer just now, so what it uses isn't shown.</p><?php endif; ?>
  </section>

  <?php if (!$closed && $org['status'] === 'ready'): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('users') ?> Plan and people</h3></header>
    <form method="post" action="/desk/<?= e($org['slug']) ?>/plan" class="stack" data-confirm="Change this Desk's plan? The invoice is prorated for the rest of the month.">
      <?= csrf_field() ?>
      <div class="segmented">
        <?php foreach (Catalogue::DESK_PLANS as $key => $p): ?>
          <label><input type="radio" name="plan" value="<?= e($key) ?>" <?= $plan === $key ? 'checked' : '' ?>><span><?= e($p['name']) ?> · <?= Catalogue::money(Catalogue::deskAmount($key)) ?></span></label>
        <?php endforeach; ?>
      </div>
      <div class="grid-2 tight">
        <label class="field"><span>People</span><input name="seats" type="number" min="<?= max(1, (int) ($usage['users'] ?? 1)) ?>" max="10000" value="<?= (int) ($old['seats'] ?? $org['seats']) ?>"><?= field_error($errors, 'seats') ?></label>
        <label class="field"><span>Extra storage (<?= (int) Catalogue::DESK_STORAGE['gb'] ?> GB blocks)</span><input name="storage_units" type="number" min="0" max="1000" value="<?= (int) ($old['storage_units'] ?? $org['storage_units']) ?>"><?= field_error($errors, 'storage_units') ?></label>
      </div>
      <small class="hint">Not fewer people than use Desk now: turn people off in Desk (Settings → Users) first. Changes are prorated on the next invoice.</small>
      <div><button class="btn">Save</button></div>
    </form>
  </section>
  <?php endif; ?>
</div>

<?php if ($closed): ?>
  <section class="card">
    <header class="card-head"><h3>Changed your mind?</h3></header>
    <?php if ($cannot !== null): ?><p class="muted small"><?= e($cannot) ?></p><?php else: ?>
    <form method="post" action="/desk/<?= e($org['slug']) ?>/reopen" data-confirm="Reopen this Desk? It's billed again from today."><?= csrf_field() ?><button class="btn btn-primary">Reopen Desk</button></form>
    <?php endif; ?>
  </section>
<?php elseif ($org['status'] !== 'provisioning'): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('trash') ?> Cancel this Desk</h3></header>
    <p class="small muted">It becomes read-only straight away and stops being billed. Everyone can still sign in, read and download for 30 days; then it's deleted, with its email, files and the GhostParse account behind it. Reopen it before then to carry on.</p>
    <form method="post" action="/desk/<?= e($org['slug']) ?>/close" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Type <strong><?= e($org['slug']) ?></strong> to confirm</span><input name="confirm" autocomplete="off" spellcheck="false"><?= field_error($errors, 'confirm') ?></label>
      <div><button class="btn btn-danger">Cancel Desk</button></div>
    </form>
  </section>
<?php endif; ?>
