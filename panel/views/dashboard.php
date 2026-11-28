<?php /** @var array $stats @var array $sites @var array $jobs @var array $server @var array $user */
$memPct = $server['mem_total'] ? round($server['mem_used'] / $server['mem_total'] * 100) : 0;
$diskPct = $server['disk_total'] ? round($server['disk_used'] / $server['disk_total'] * 100) : 0;
$loadPct = min(100, round($server['load'][0] / max(1, $server['cpus']) * 100));
?>
<?php $update = ($user['role'] ?? '') === 'admin' ? update_status() : null; ?>
<?php if ($update && $update['available']): ?>
  <div class="alert alert-info">ManageHost v<?= e($update['latest']) ?> is available (running v<?= e(MH_VERSION) ?>). <a class="link" href="/settings#updates">How to update</a></div>
<?php endif; ?>
<section class="hero">
  <div>
    <h2>Welcome back, <?= e(explode(' ', $user['name'])[0]) ?></h2>
    <p class="muted">Sites are served by Nginx + PHP-FPM, backed by Percona Server, behind Cloudflare with Origin CA certificates.</p>
  </div>
  <div class="site-actions">
    <?php if (($user['role'] ?? '') === 'admin'): ?><a class="btn" href="/customers"><?= icon('users') ?> Customers</a><?php endif; ?>
    <a class="btn btn-primary" href="/sites/new"><?= icon('plus') ?> New site</a>
  </div>
</section>

<section class="stats">
  <a class="stat" href="/sites"><span class="stat-icon"><?= icon('globe') ?></span><span class="stat-label">Sites</span><strong><?= $stats['sites'] ?></strong><small><?= $stats['sites_active'] ?> active</small></a>
  <a class="stat" href="/databases"><span class="stat-icon"><?= icon('database') ?></span><span class="stat-label">Databases</span><strong><?= $stats['databases'] ?></strong><small>Percona Server</small></a>
  <?php if (($user['role'] ?? '') === 'admin'): ?>
  <a class="stat" href="/customers"><span class="stat-icon"><?= icon('users') ?></span><span class="stat-label">Customers</span><strong><?= $stats['customers'] ?></strong><small><?= $stats['zones'] ?> DNS zones</small></a>
  <?php else: ?>
  <a class="stat" href="/dns"><span class="stat-icon"><?= icon('cloud') ?></span><span class="stat-label">DNS zones</span><strong><?= $stats['zones'] ?></strong><small>on Cloudflare</small></a>
  <?php endif; ?>
  <a class="stat" href="/jobs"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">Jobs in progress</span><strong><?= $stats['jobs_pending'] ?></strong><small class="<?= $stats['jobs_failed'] ? 'text-danger' : '' ?>"><?= $stats['jobs_failed'] ?> failed today</small></a>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3>Recent sites</h3><a href="/sites" class="link">View all</a></header>
    <?php if (!$sites): ?>
      <div class="empty small"><p>No sites yet.</p><a class="btn btn-primary" href="/sites/new"><?= icon('plus') ?> Create your first site</a></div>
    <?php else: ?>
      <ul class="list">
        <?php foreach ($sites as $s): ?>
          <li><a href="/sites/<?= (int) $s['id'] ?>" class="list-row">
            <span class="favicon"><?= e(strtoupper($s['domain'][0])) ?></span>
            <span class="grow"><strong><?= e($s['domain']) ?></strong><small class="muted">PHP <?= e($s['php_version']) ?></small></span>
            <?= status_badge($s['status']) ?>
          </a></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
  </section>

  <section class="card">
    <header class="card-head"><h3>Server health</h3></header>
    <div class="meters">
      <div class="meter"><div class="meter-top"><span>CPU load</span><span><?= number_format($server['load'][0], 2) ?> / <?= $server['cpus'] ?> cores</span></div><div class="bar"><span data-width="<?= $loadPct ?>"></span></div></div>
      <div class="meter"><div class="meter-top"><span>Memory</span><span><?= format_bytes($server['mem_used']) ?> / <?= format_bytes($server['mem_total']) ?></span></div><div class="bar"><span data-width="<?= $memPct ?>"></span></div></div>
      <div class="meter"><div class="meter-top"><span>Disk</span><span><?= $server['disk_total'] ? format_bytes($server['disk_used']) . ' / ' . format_bytes($server['disk_total']) : 'n/a' ?></span></div><div class="bar"><span data-width="<?= $diskPct ?>"></span></div></div>
    </div>
  </section>
</div>

<section class="card">
  <header class="card-head"><h3>Recent activity</h3><a href="/jobs" class="link">View all</a></header>
  <?= \ManageHost\Core\View::capture('partials/jobs-table', ['jobs' => $jobs]) ?>
</section>
