<?php /** @var array $site @var list<array{name: string, type: string, content: string}> $records */
$ok = $site['dns_check_ok'] ?? null; ?>
<section class="card" id="own-dns">
  <header class="card-head">
    <h3><?= icon('globe') ?> Your DNS records</h3>
    <?= $ok === null ? status_badge('pending', 'Not checked yet') : ((int) $ok === 1 ? status_badge('active', 'Pointing at the WILDYE edge') : status_badge('error', 'Not pointing at the WILDYE edge')) ?>
  </header>
  <p class="small">You keep this domain's DNS with your own provider. Set these records there, and remove any other A, AAAA or CNAME record for these names. Visitors then reach the site through the WILDYE firewall, which gets the site's certificate by itself and sends each request on to the site's servers.</p>
  <?php if ($records === []): ?>
    <p class="muted">No WILDYE edge server is in service right now.</p>
  <?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Name</th><th>Type</th><th>Value</th><th>TTL</th></tr></thead>
      <tbody>
      <?php foreach ($records as $r): ?>
        <tr><td><code><?= e($r['name']) ?></code></td><td><?= e($r['type']) ?></td><td><code class="copyable" data-copy="<?= e($r['content']) ?>"><?= e($r['content']) ?></code></td><td class="muted">300 or less</td></tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php endif; ?>
  <p class="hint">
    <?php if (!empty($site['dns_check_at'])): ?>Checked <?= e(substr((string) $site['dns_check_at'], 0, 16)) ?> UTC: <?= e((string) $site['dns_check_message']) ?><?php else: ?>Public DNS is checked every 10 minutes.<?php endif; ?>
    Set every record: if one edge server fails, browsers use the other. For the domain itself, a provider that offers ALIAS, ANAME or CNAME flattening still needs these addresses, so use A and AAAA records.
  </p>
  <form method="post" action="/sites/<?= (int) $site['id'] ?>/dns-check" class="inline"><?= csrf_field() ?><button class="btn btn-sm"><?= icon('refresh') ?> Check now</button></form>
</section>
