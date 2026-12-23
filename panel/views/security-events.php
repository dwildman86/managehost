<?php /** @var list<array<string, mixed>> $events */
$kinds = ['site_shell' => 'Program from site PHP', 'destructive' => 'Destructive command', 'table_dropped' => 'Tables dropped', 'canary_db' => 'Decoy used (database)', 'canary_http' => 'Decoy used (storage/admin link)', 'canary_panel' => 'Decoy used (panel sign-in)', 'attack_tool' => 'Attack tool found', 'bulk_read_db' => 'Bulk database read', 'bulk_download' => 'Bulk download', 'decoy_mail' => 'Mail to a decoy customer', 'decoy_seen' => 'Decoy customer in a request', 'cloudflare_change' => 'Cloudflare changed outside the panel', 'admin_sign_in' => 'Admin sign-in from a new country', 'account_change' => 'Admin account change', 'export_volume' => 'Many exports downloaded', 'unusual_address' => 'Change from an unfamiliar address', 'domain_change' => 'Domain moved', 'certificate_issued' => 'Certificate issued elsewhere', 'log_review' => 'Found in the logs'];
?>
<section class="hero">
  <div>
    <h2>Security events</h2>
    <p class="muted">What the servers reported in the last 30 days. None of these happen in normal running. <a class="link" href="/security">Security checkup</a></p>
  </div>
</section>

<section class="card flush">
  <?php if ($events === []): ?>
    <p class="pad muted">Nothing reported.</p>
  <?php else: ?>
  <div class="toolbar pad"><input type="search" class="search" placeholder="Filter events…" data-filter="#events-table"></div>
  <div class="table-wrap">
  <table class="table" id="events-table">
    <thead><tr><th>When (UTC)</th><th>Where</th><th>What</th><th>Action</th></tr></thead>
    <tbody>
    <?php foreach ($events as $ev): ?>
      <tr>
        <td class="nowrap small"><?= e($ev['occurred_at']) ?><small class="block"><span class="badge <?= $ev['severity'] === 'critical' ? 'badge-danger' : 'badge-warning' ?>"><?= e($ev['severity']) ?></span></small></td>
        <td class="small"><?= e($ev['server_name'] ?? 'server #' . $ev['server_id']) ?><?php if ($ev['domain']): ?><small class="muted block"><a class="link" href="/sites/<?= (int) $ev['site_id'] ?>"><?= e($ev['domain']) ?></a></small><?php endif; ?></td>
        <td><small class="muted block"><?= e($kinds[$ev['kind']] ?? $ev['kind']) ?></small><strong><?= e($ev['summary']) ?></strong><?php if ($ev['detail']): ?><details><summary class="small muted">Details</summary><small class="muted mono"><?= e($ev['detail']) ?></small></details><?php endif; ?></td>
        <td class="small"><?= $ev['action'] === 'banned' ? 'Address banned' . ($ev['client_ip'] ? ': <span class="mono">' . e($ev['client_ip']) . '</span>' : '') : ($ev['client_ip'] ? '<span class="mono">' . e($ev['client_ip']) . '</span>' : '') ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  </div>
  <?php endif; ?>
</section>
