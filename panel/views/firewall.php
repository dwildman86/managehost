<?php /** @var array $bans @var array $counts @var array $zones @var array $probePaths @var array $loginPaths @var array $errors @var array $old */ ?>
<section class="hero">
  <div>
    <h2>Edge firewall</h2>
    <p class="muted">Bans are enforced by Cloudflare before traffic reaches this server. fail2ban (login brute force, exploit probes) and each site's web application firewall (repeat attackers) add offenders automatically; every zone's <code>managehost_blocklist</code> rule blocks them on all sites at once. <a class="link" href="/security/edge">What the edge is stopping</a></p>
  </div>
  <div class="site-actions">
    <form method="post" action="/firewall/sync-zones"><?= csrf_field() ?><button class="btn"><?= icon('refresh') ?> Re-apply rules to all zones</button></form>
    <form method="post" action="/firewall/reconcile"><?= csrf_field() ?><button class="btn"><?= icon('cloud') ?> Sync list</button></form>
  </div>
</section>

<section class="stats">
  <div class="stat"><span class="stat-icon"><?= icon('shield') ?></span><span class="stat-label">Blocked</span><strong><?= (int) $counts['total'] ?></strong><small>addresses / ranges</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('zap') ?></span><span class="stat-label">Automatic</span><strong><?= (int) $counts['f2b'] ?></strong><small>fail2ban and WAF, temporary</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('user') ?></span><span class="stat-label">Manual</span><strong><?= (int) $counts['manual'] ?></strong><small>by administrators</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">Last 24 hours</span><strong><?= (int) $counts['today'] ?></strong><small>new bans</small></div>
</section>

<div class="grid-side">
  <section class="card flush">
    <div class="toolbar pad"><input type="search" class="search" placeholder="Filter…" data-filter="#bans-table"></div>
    <div class="table-wrap mt">
    <table class="table" id="bans-table">
      <thead><tr><th>Address</th><th>Source</th><th>Reason</th><th>Expires</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($bans as $b): ?>
        <tr>
          <td class="mono"><strong><?= e($b['ip']) ?></strong><small class="muted block"><?= e(time_ago($b['created_at'])) ?><?= $b['email'] ? ' · ' . e($b['email']) : '' ?></small></td>
          <td><span class="chip <?= $b['source'] !== 'manual' ? 'chip-cf' : '' ?>"><?= e($b['source']) ?></span></td>
          <td class="small"><?= e($b['reason']) ?></td>
          <td class="small muted nowrap"><?= $b['expires_at'] ? e(date('M j, H:i', strtotime($b['expires_at']))) . ' UTC' : 'never' ?></td>
          <td class="right"><form method="post" action="/firewall/unban" data-confirm="Unblock <?= e($b['ip']) ?>?"><?= csrf_field() ?><input type="hidden" name="ip" value="<?= e($b['ip']) ?>"><button class="btn btn-sm">Unblock</button></form></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$bans): ?><tr><td colspan="5" class="muted center">No blocked addresses.</td></tr><?php endif; ?>
      </tbody>
    </table>
    </div>
  </section>

  <div class="stack">
    <section class="card">
      <header class="card-head"><h3>Block an address</h3></header>
      <form method="post" action="/firewall/ban" class="stack">
        <?= csrf_field() ?>
        <label class="field"><span>IP or CIDR</span><input name="ip" value="<?= e($old['ip'] ?? '') ?>" placeholder="203.0.113.7 or 203.0.113.0/24" required><?= field_error($errors, 'ip') ?></label>
        <label class="field"><span>Reason</span><input name="reason" maxlength="200" placeholder="Credential stuffing"></label>
        <label class="field"><span>Duration</span>
          <select name="duration"><option value="1d">1 day</option><option value="7d">7 days</option><option value="30d">30 days</option><option value="1h">1 hour</option><option value="forever">Permanent</option></select>
        </label>
        <button class="btn btn-danger"><?= icon('shield') ?> Block on every site</button>
        <p class="hint">IPv6 addresses are blocked as their /64. Private ranges, this server, Cloudflare and <code>firewall.allowlist</code> are refused.</p>
      </form>
    </section>
    <section class="card">
      <header class="card-head"><h3>Zone rule status</h3></header>
      <ul class="list">
        <?php foreach ($zones as $z): ?>
          <li class="list-row"><a class="grow link" href="/dns/<?= (int) $z['id'] ?>#security"><?= e($z['name']) ?></a>
            <?= $z['security_message'] ? '<span class="badge badge-warning" title="' . e($z['security_message']) . '">warnings</span>' : ($z['security_synced_at'] ? '<span class="badge badge-success">applied</span>' : '<span class="badge badge-neutral">not yet</span>') ?></li>
        <?php endforeach; ?>
        <?php if (!$zones): ?><li class="muted">No zones yet.</li><?php endif; ?>
      </ul>
    </section>
  </div>
</div>
