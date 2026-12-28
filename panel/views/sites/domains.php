<?php /** @var array $site @var array{route: ?string, why: ?string} $route @var array $domains @var string $fallback @var array $errors @var array $old */
$id = (int) $site['id'];
$domain = (string) $site['domain'];
$badge = static function (array $d): string {
    if ($d['live']) {
        return $d['status'] === 'active' ? status_badge('active', 'Live') : status_badge('degraded', 'Live, check failing');
    }
    return $d['error'] ? status_badge('pending', 'Waiting: see below') : status_badge('pending', 'Waiting for DNS');
};
$purpose = static fn (string $p): string => match ($p) {
    'traffic' => 'Visitors reach the site',
    'ownership' => 'Proves you own it',
    'certificate' => 'Its certificate',
    default => $p,
};
$oldMode = (string) ($old['mode'] ?? 'redirect');
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Other domains that reach this site']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'hostnames']) ?>

<section class="card">
  <header class="card-head"><h3><?= icon('globe') ?> Extra domains</h3></header>
  <p>Another domain can send its visitors to <strong><?= e($domain) ?></strong>, keeping the page they asked for (a permanent redirect, best for search engines), or show the same site under its own name. Each one gets its own certificate.</p>
  <?php if ($route['route'] === 'edge'): ?>
    <p class="muted small">This site is on the WILDYE firewall: an extra domain points at the edge servers, which get its certificate from Let's Encrypt. When we host its DNS, we add the records ourselves and it goes live in a minute or two. Otherwise add the records shown below at its DNS provider: they're checked every couple of minutes.</p>
  <?php elseif ($route['route'] === 'cloudflare'): ?>
    <p class="muted small">This site is on Cloudflare: an extra domain is a CNAME to <code class="copyable" data-copy="<?= e($fallback) ?>"><?= e($fallback) ?></code>, and Cloudflare checks you own it and issues its certificate (two TXT records). A domain at the top of its zone (example.org.uk, not www.example.org.uk) needs a DNS provider that allows a CNAME there (often called ALIAS, ANAME or CNAME flattening).</p>
  <?php else: ?>
    <p class="field-error"><?= e((string) $route['why']) ?></p>
  <?php endif; ?>
</section>

<?php if ($route['route'] !== null): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('plus') ?> Add a domain</h3></header>
  <form method="post" action="/sites/<?= $id ?>/hostnames" class="grid-2">
    <?= csrf_field() ?>
    <label class="field"><span>Domain</span><input name="hostname" value="<?= e((string) ($old['hostname'] ?? '')) ?>" placeholder="example.org.uk" spellcheck="false" autocomplete="off" required><?= field_error($errors, 'hostname') ?></label>
    <div class="field">
      <span>Visitors to it</span>
      <label class="check"><input type="radio" name="mode" value="redirect"<?= $oldMode !== 'serve' ? ' checked' : '' ?>><span>Go to <?= e($domain) ?> (redirect, recommended)</span></label>
      <label class="check"><input type="radio" name="mode" value="serve"<?= $oldMode === 'serve' ? ' checked' : '' ?>><span>See the same site under this name</span></label>
      <?= field_error($errors, 'mode') ?>
    </div>
    <label class="check"><input type="checkbox" name="www" value="1"<?= !empty($old['www']) || !isset($old['hostname']) ? ' checked' : '' ?>><span>Add its www. name too</span></label>
    <div class="actions"><button class="btn btn-primary">Add domain</button></div>
  </form>
</section>
<?php endif; ?>

<?php if ($domains === []): ?>
<section class="card"><p class="muted">No extra domains yet.</p></section>
<?php endif; ?>
<?php foreach ($domains as $d): ?>
<section class="card" id="hostname-<?= (int) $d['id'] ?>">
  <header class="card-head">
    <h3><code><?= e($d['hostname']) ?></code> <span class="muted small"><?= $d['mode'] === 'redirect' ? '→ ' . e($domain) : 'same site' ?></span></h3>
    <?= $badge($d) ?>
  </header>
  <p class="small muted">
    <?= $d['route'] === 'edge' ? 'Through the WILDYE edge' : 'Through Cloudflare: hostname ' . e((string) $d['status']) . ', certificate ' . e(str_replace('_', ' ', (string) $d['ssl_status'])) ?>.
    <?= $d['ours'] ? 'We host its DNS (' . e((string) $d['zone_name']) . '), so its records are added for you.' : '' ?>
    Added <?= e(time_ago((string) $d['created_at'])) ?><?= $d['checked_at'] ? ', checked ' . e(time_ago((string) $d['checked_at'])) : '' ?><?= $d['active_at'] ? ', live since ' . e(time_ago((string) $d['active_at'])) : '' ?>.
  </p>
  <?php if ($d['error']): ?><p class="small field-error"><?= e((string) $d['error']) ?></p><?php endif; ?>
  <?php if ($d['records'] !== [] && (!$d['live'] || $d['status'] !== 'active' || !$d['ours'])): ?>
  <p class="small"><?= $d['ours'] ? 'Its records:' : 'Add these at its DNS provider' . ($d['live'] ? ' (keep them)' : '') . ':' ?></p>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Type</th><th>Name</th><th>Value</th><th>For</th></tr></thead>
    <tbody>
    <?php foreach ($d['records'] as $r): ?>
      <tr>
        <td><?= e((string) $r['type']) ?></td>
        <td class="small"><code class="copyable" data-copy="<?= e((string) $r['name']) ?>"><?= e((string) $r['name']) ?></code></td>
        <td class="small"><code class="copyable" data-copy="<?= e((string) $r['value']) ?>"><?= e(mb_strimwidth((string) $r['value'], 0, 80, '…')) ?></code></td>
        <td class="small muted"><?= e($purpose((string) $r['purpose'])) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php if ($d['route'] === 'edge' && !$d['ours']): ?>
    <p class="small muted">For a name like www.example.org.uk, one CNAME to <code><?= e($domain) ?></code> works instead of the A and AAAA records. Remove any other A, AAAA or CNAME records for the name.</p>
  <?php endif; ?>
  <?php endif; ?>
  <div class="actions">
    <form method="post" action="/sites/<?= $id ?>/hostnames/<?= (int) $d['id'] ?>/check"><?= csrf_field() ?><button class="btn btn-sm">Check now</button></form>
    <form method="post" action="/sites/<?= $id ?>/hostnames/<?= (int) $d['id'] ?>/remove" data-confirm="Stop answering for <?= e($d['hostname']) ?>?<?= $d['ours'] ? ' Its records in our DNS are removed too.' : '' ?>"><?= csrf_field() ?><button class="btn btn-sm btn-danger">Remove</button></form>
  </div>
</section>
<?php endforeach; ?>
