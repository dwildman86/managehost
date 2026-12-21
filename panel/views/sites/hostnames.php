<?php /** @var array $site @var bool $supported @var array $hostnames @var ?string $fallback @var ?string $billingHost @var array $errors @var array $old */
$id = (int) $site['id'];
$domain = (string) $site['domain'];
$badge = static fn (array $h): string => $h['live']
    ? ($h['status'] === 'active' && $h['ssl_status'] === 'active' ? status_badge('active', 'Live') : status_badge('degraded', 'Live, check failing'))
    : ($h['error'] ? status_badge('failed', 'Waiting: see below') : status_badge('pending', 'Waiting for DNS'));
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Organisations\' addresses, and their own domains']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'hostnames']) ?>

<?php if (!$supported): ?>
<section class="card"><p class="muted">Custom domains are for GhostParse Desk cloud sites (Deployments → application preset).</p></section>
<?php else: ?>
<section class="card">
  <header class="card-head"><h3><?= icon('globe') ?> Addresses</h3></header>
  <dl class="kv kv-wide">
    <dt>Organisations</dt><dd><code>{slug}.<?= e($domain) ?></code>: one DNS record, one certificate and nginx's <code>*.<?= e($domain) ?></code> cover every one</dd>
    <dt>Billing, sign-up, console</dt><dd><code><?= e((string) $billingHost) ?></code> (desk-cloud's own web app)</dd>
    <dt>Own domains point at</dt><dd><code class="copyable" data-copy="<?= e((string) $fallback) ?>"><?= e((string) $fallback) ?></code> (Cloudflare for SaaS fallback origin)</dd>
  </dl>
  <p class="muted small">An organisation's own domain needs two things: add it here (Cloudflare starts checking it, and issues its certificate once the customer's records are in place), and tell desk-cloud whose it is: <code>desk-cloud org:domain &lt;slug&gt; &lt;domain&gt;</code>. Names go live by themselves; this page checks every couple of minutes.</p>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('plus') ?> Add a domain</h3></header>
  <form method="post" action="/sites/<?= $id ?>/hostnames" class="grid-2">
    <?= csrf_field() ?>
    <label class="field"><span>Domain</span><input name="hostname" value="<?= e((string) ($old['hostname'] ?? '')) ?>" placeholder="desk.example.com" spellcheck="false" autocomplete="off" required><?= field_error($errors, 'hostname') ?></label>
    <label class="field"><span>Note <span class="muted">(whose it is)</span></span><input name="note" value="<?= e((string) ($old['note'] ?? '')) ?>" placeholder="acme" maxlength="255"><?= field_error($errors, 'note') ?></label>
    <div class="actions"><button class="btn btn-primary">Add domain</button></div>
  </form>
</section>

<?php if ($hostnames === []): ?>
<section class="card"><p class="muted">No organisation has its own domain yet.</p></section>
<?php endif; ?>
<?php foreach ($hostnames as $h): ?>
<section class="card" id="hostname-<?= (int) $h['id'] ?>">
  <header class="card-head">
    <h3><code><?= e($h['hostname']) ?></code><?= $h['note'] ? ' <span class="muted small">' . e($h['note']) . '</span>' : '' ?></h3>
    <?= $badge($h) ?>
  </header>
  <p class="small muted">
    Cloudflare: hostname <?= e($h['status']) ?>, certificate <?= e(str_replace('_', ' ', $h['ssl_status'])) ?>.
    Added <?= e(time_ago((string) $h['created_at'])) ?><?= $h['checked_at'] ? ', checked ' . e(time_ago((string) $h['checked_at'])) : '' ?><?= $h['active_at'] ? ', live since ' . e(time_ago((string) $h['active_at'])) : '' ?>.
  </p>
  <?php if ($h['error']): ?><p class="small field-error"><?= e($h['error']) ?></p><?php endif; ?>
  <?php if (!$h['live'] || count($h['records']) > 1): ?>
  <p class="small">The customer adds these at their DNS host:</p>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Type</th><th>Name</th><th>Value</th><th>For</th></tr></thead>
    <tbody>
    <?php foreach ($h['records'] as $r): ?>
      <tr>
        <td><?= e($r['type']) ?></td>
        <td class="small"><code class="copyable" data-copy="<?= e($r['name']) ?>"><?= e($r['name']) ?></code></td>
        <td class="small"><code class="copyable" data-copy="<?= e($r['value']) ?>"><?= e(mb_strimwidth($r['value'], 0, 80, '…')) ?></code></td>
        <td class="small muted"><?= e(match ($r['purpose']) { 'traffic' => 'Visitors reach Desk', 'ownership' => 'Proves they own it', 'certificate' => 'Its certificate', default => $r['purpose'] }) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
  <div class="actions">
    <form method="post" action="/sites/<?= $id ?>/hostnames/<?= (int) $h['id'] ?>/check"><?= csrf_field() ?><button class="btn btn-sm">Check now</button></form>
    <form method="post" action="/sites/<?= $id ?>/hostnames/<?= (int) $h['id'] ?>/remove" data-confirm="Stop answering for <?= e($h['hostname']) ?>? Visitors to it get an error from Cloudflare."><?= csrf_field() ?><button class="btn btn-sm btn-danger">Remove</button></form>
  </div>
</section>
<?php endforeach; ?>
<?php endif; ?>
