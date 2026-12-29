<?php /** @var array $waiting @var bool $reviewOn */
$plan = static fn (string $p): string => \ManageHost\Billing\Catalogue::PLANS[$p]['name'] ?? $p;
?>
<section class="card">
  <header class="card-head"><h3><?= icon('users') ?> Sign-ups to review</h3><a class="btn btn-sm" href="/customers">All customers</a></header>
  <p>These people signed up online and confirmed their email address. <strong>Create account</strong> makes their customer account and emails them to sign in and set up payment; it stays closed until the first payment clears. <strong>Decline</strong> emails them politely and keeps the request for 90 days, so a repeat shows up here.</p>
  <?php if (!$reviewOn): ?><p class="muted small">Review is switched off (<code>billing.signup.review</code>), so new sign-ups get an account as soon as they confirm their email. Anything still listed here was waiting when it was switched off.</p><?php endif; ?>
</section>

<?php foreach ($waiting as $s): ?>
<section class="card">
  <header class="card-head">
    <h3><?= e($s['company'] ?: $s['name']) ?> <small class="muted"><?= e($plan((string) $s['plan'])) ?></small></h3>
    <span class="muted small">Confirmed <?= e((string) $s['confirmed_at']) ?> UTC</span>
  </header>
  <dl class="kv">
    <dt>Name</dt><dd><?= e((string) $s['name']) ?></dd>
    <dt>Company</dt><dd><?= $s['company'] ? e((string) $s['company']) : '<span class="muted">None given</span>' ?></dd>
    <dt>Email</dt><dd><?= e((string) $s['email']) ?></dd>
    <dt>Plan</dt><dd><?= e($plan((string) $s['plan'])) ?></dd>
    <dt>From</dt><dd><code><?= e((string) $s['ip']) ?></code><?= $s['country'] ? ' · ' . e((string) $s['country']) : '' ?></dd>
    <dt>Signed up</dt><dd><?= e((string) $s['created_at']) ?> UTC</dd>
  </dl>
  <?php if ($s['notes']): ?>
    <ul class="mt">
      <?php foreach ($s['notes'] as $n): ?><li class="small"><?= status_badge('pending', 'Look') ?> <?= e($n) ?></li><?php endforeach; ?>
    </ul>
  <?php endif; ?>
  <div class="toolbar mt">
    <form method="post" action="/customers/signups/<?= (int) $s['id'] ?>/approve" data-confirm="Create an account for <?= e((string) $s['email']) ?> and email them to sign in?"><?= csrf_field() ?><button class="btn btn-primary btn-sm">Create account</button></form>
    <form method="post" action="/customers/signups/<?= (int) $s['id'] ?>/decline" data-confirm="Decline <?= e((string) $s['email']) ?>? They're emailed to say we can't open an account online."><?= csrf_field() ?><button class="btn btn-sm btn-danger">Decline</button></form>
  </div>
</section>
<?php endforeach; ?>
<?php if (!$waiting): ?>
<section class="card"><p class="center muted">Nothing waiting. New sign-ups appear here once they've confirmed their email address, and admins get an alert.</p></section>
<?php endif; ?>
