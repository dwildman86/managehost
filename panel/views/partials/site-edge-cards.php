<?php
// The SSL / TLS and DNS cards on a site's page. Needs: site, zone, ownDns, busy.
?>
  <?php
    // Who answers visitors: the WILDYE firewall (unless its edges are all down and Cloudflare
    // stands in for now), or Cloudflare.
    $onWildye = ($site['edge'] ?? 'cloudflare') === 'wildye';
    $fallback = !empty($site['edge_fallback_at']);
    $moving = !$onWildye && ($site['edge_target'] ?? null) === 'wildye';
    $issuer = (string) ($site['cert_issuer'] ?? '');
    $certName = match (true) {
        $issuer === 'letsencrypt' => 'Let\'s Encrypt',
        $issuer === 'platform' => 'WILDYE origin CA (trusted by the edges)',
        $issuer === 'cloudflare' || !empty($site['cf_cert_id']) => 'Cloudflare Origin CA',
        default => '',
    };
  ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('lock') ?> SSL / TLS</h3></header>
    <dl class="kv">
      <?php if ($onWildye): ?>
        <dt>Edge</dt><dd>WILDYE Firewall<?= $fallback ? ' <span class="chip chip-cf">Cloudflare standing in</span>' : '' ?></dd>
        <?php if (!$fallback): ?>
          <dt>Visitors get</dt><dd>Let's Encrypt · TLS 1.3, post-quantum</dd>
          <dt>Edge to server</dt><dd><span class="chip chip-ok">Encrypted, verified</span></dd>
        <?php endif; ?>
      <?php else: ?>
        <dt>Edge</dt><dd>Cloudflare Universal SSL<?= $moving ? ' <span class="chip">Moving to WILDYE Firewall</span>' : '' ?></dd>
        <dt>Mode</dt><dd><?= $zone ? '<span class="chip chip-ok">Full (strict)</span>' : '<span class="muted">set during provisioning</span>' ?></dd>
      <?php endif; ?>
      <dt>Server cert</dt><dd><?= $certName !== '' ? e($certName) : '<span class="muted">not issued</span>' ?></dd>
      <dt>Expires</dt><dd><?= $site['cert_expires_at'] ? e(date('M j, Y', strtotime($site['cert_expires_at']))) : '—' ?></dd>
      <?php if ($onWildye && !$fallback): ?>
        <dt>Server accepts</dt><dd><span class="chip chip-ok">The edges only</span></dd>
      <?php else: ?>
        <dt>Origin pulls</dt><dd><?= ($zone['aop_enabled'] ?? 0) ? '<span class="chip chip-ok">Authenticated</span>' : '<span class="muted">off</span>' ?></dd>
      <?php endif; ?>
    </dl>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/action" data-confirm="Issue a new certificate for this site?">
      <?= csrf_field() ?><input type="hidden" name="action" value="reissue">
      <button class="btn btn-sm" <?= $busy || $site['status'] === 'pending' ? 'disabled' : '' ?>><?= icon('refresh') ?> Reissue certificate</button>
    </form>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('cloud') ?> <?= $ownDns || $onWildye || ($zone['dns_provider'] ?? 'cloudflare') !== 'cloudflare' ? 'DNS' : 'Cloudflare' ?></h3></header>
    <?php if ($ownDns): ?>
      <dl class="kv">
        <dt>DNS</dt><dd>Your own provider</dd>
        <dt>In front</dt><dd><span class="chip chip-ok">WILDYE firewall</span></dd>
      </dl>
      <a class="btn btn-sm" href="#own-dns">Records to set</a>
    <?php elseif ($zone): ?>
      <dl class="kv">
        <dt>Zone</dt><dd><?= e($zone['name']) ?></dd>
        <dt>DNS</dt><dd><?= ($zone['dns_provider'] ?? 'cloudflare') === 'katapult' ? 'Katapult' : 'Cloudflare' ?></dd>
        <dt>Status</dt><dd><?= status_badge($zone['status']) ?></dd>
        <?php if ($onWildye && !$fallback): ?>
          <dt>In front</dt><dd><span class="chip chip-ok">WILDYE Firewall</span></dd>
        <?php elseif ($onWildye): ?>
          <dt>In front</dt><dd><span class="chip chip-cf">Cloudflare, until an edge answers</span></dd>
        <?php else: ?>
          <dt>Proxy</dt><dd><span class="chip chip-cf">Proxied by Cloudflare</span></dd>
        <?php endif; ?>
      </dl>
      <a class="btn btn-sm" href="/dns/<?= (int) $zone['id'] ?>">Manage DNS</a>
    <?php else: ?>
      <p class="muted">The zone is linked during provisioning.</p>
    <?php endif; ?>
  </section>
