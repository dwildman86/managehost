<?php
/**
 * @var array $stats @var array $sites @var array $server @var array $user @var bool $admin @var string $greeting
 * @var array $attacks @var array $served @var array $backups @var array $attention @var array $feed
 * @var ?array $customers @var ?int $servers
 */
use ManageHost\Reports\Dashboard;

$first = explode(' ', trim((string) $user['name']))[0] ?: 'there';
$change = Dashboard::change($attacks['total'], $attacks['previous']);
$attackSpark = Dashboard::sparkPath(array_values($attacks['daily']));
$memPct = $server['mem_total'] ? round($server['mem_used'] / $server['mem_total'] * 100) : 0;
$diskPct = $server['disk_total'] ? round($server['disk_used'] / $server['disk_total'] * 100) : 0;
$loadPct = min(100, round($server['load'][0] / max(1, $server['cpus']) * 100));
$feedIcon = ['deploy' => 'git', 'job' => 'activity', 'alert' => 'bell'];
$update = $admin ? update_status() : null;
?>
<?php if ($update && $update['available']): ?>
  <div class="alert alert-info">ManageHost v<?= e($update['latest']) ?> is available (running v<?= e(MH_VERSION) ?>). <a class="link" href="/settings#updates">How to update</a></div>
<?php endif; ?>

<section class="dash-head">
  <div>
    <h1 class="dash-title"><?= e($greeting) ?>, <?= e($first) ?>.</h1>
    <p class="muted dash-sub">
      <?= $stats['sites'] === 1 ? '1 site' : $stats['sites'] . ' sites' ?><?= $admin && $servers ? ' on ' . ($servers === 1 ? '1 server' : $servers . ' servers') : '' ?>.
      <?= $attention ? '' : 'Nothing needs you right now.' ?>
    </p>
  </div>
  <div class="site-actions">
    <?php if ($admin): ?><a class="btn" href="/hud" title="The whole platform on one screen, for a wall screen or second monitor"><?= icon('zap') ?> Heads-up display</a><a class="btn" href="/customers"><?= icon('users') ?> Customers</a><?php endif; ?>
    <a class="btn btn-primary" href="/sites/new"><?= icon('plus') ?> New site</a>
  </div>
</section>

<?php if ($attention): ?>
  <section class="needs card" aria-label="Needs attention">
    <h2 class="needs-title"><?= count($attention) === 1 ? '1 thing needs you' : count($attention) . ' things need you' ?></h2>
    <ul>
      <?php foreach ($attention as $a): ?>
        <li><a href="<?= e($a['url']) ?>"><span class="dot dot-<?= e($a['level']) ?>"></span><span class="grow"><?= e($a['text']) ?></span><span class="muted" aria-hidden="true">›</span></a></li>
      <?php endforeach; ?>
    </ul>
  </section>
<?php else: ?>
  <p class="all-clear"><span class="dot dot-good live"></span>All systems normal</p>
<?php endif; ?>

<section class="kpis">
  <a class="card kpi" href="<?= $admin ? '/security/edge' : '/reports' ?>">
    <span class="kpi-label"><?= icon('shield', 15) ?> Attacks stopped · 7 days</span>
    <strong class="kpi-value" data-count="<?= (int) $attacks['total'] ?>"><?= number_format($attacks['total']) ?></strong>
    <span class="kpi-detail">
      <?php if ($change !== null): ?><span class="trend" title="Compared with the 7 days before"><?= $change >= 0 ? '↑' : '↓' ?> <?= abs($change) ?>%</span> · <?php endif; ?>
      <?= number_format($attacks['edge']) ?> at the edge, <?= number_format($attacks['firewall']) ?> on servers
    </span>
    <?php if ($attackSpark !== ''): ?>
      <svg class="spark" viewBox="0 0 200 34" preserveAspectRatio="none" aria-hidden="true"><path class="spark-fill" d="<?= e($attackSpark) ?> L200 34 L0 34 Z"/><path class="spark-line" d="<?= e($attackSpark) ?>"/></svg>
    <?php endif; ?>
  </a>

  <a class="card kpi" href="/sites">
    <span class="kpi-label"><?= icon('activity', 15) ?> Served without errors · 7 days</span>
    <strong class="kpi-value"><?= $served['pct'] === null ? '—' : e(rtrim(rtrim(number_format(floor($served['pct'] * 100) / 100, 2), '0'), '.')) . '%' ?></strong>
    <span class="kpi-detail"><?= $served['requests'] ? number_format($served['errors']) . ' server ' . ($served['errors'] === 1 ? 'error' : 'errors') . ' in ' . number_format($served['requests']) . ' requests' : 'No traffic recorded yet' ?></span>
    <span class="day-bars" aria-hidden="true">
      <?php foreach ($served['daily'] as $day => $pct): ?>
        <i class="<?= $pct === null ? 'none' : ($pct >= 99.9 ? 'good' : ($pct >= 99 ? 'warn' : 'bad')) ?>" title="<?= e(gmdate('D j M', strtotime($day))) ?>: <?= $pct === null ? 'no traffic' : e(number_format($pct, 2)) . '%' ?>"></i>
      <?php endforeach; ?>
    </span>
  </a>

  <a class="card kpi" href="<?= $admin ? '/backups' : '/sites' ?>">
    <span class="kpi-label"><?= icon('download', 15) ?> Backups</span>
    <strong class="kpi-value"><?= $backups['sites'] ? $backups['fresh'] . ' of ' . $backups['sites'] : '—' ?></strong>
    <span class="kpi-detail"><?= !$backups['sites'] ? 'No active sites yet' : ($backups['stale'] ? count($backups['stale']) . ' without one from the last day' : 'Every site backed up in the last day') ?></span>
    <span class="kpi-meter" aria-hidden="true"><i class="<?= $backups['stale'] ? 'warn' : '' ?>" data-width="<?= $backups['sites'] ? (int) round($backups['fresh'] / $backups['sites'] * 100) : 0 ?>"></i></span>
  </a>

  <?php if ($admin && $customers !== null): ?>
    <a class="card kpi" href="/customers">
      <span class="kpi-label"><?= icon('users', 15) ?> Customers</span>
      <strong class="kpi-value"><?= number_format($customers['active']) ?></strong>
      <span class="kpi-detail"><?= $customers['paying'] ?> paying<?= $customers['trialing'] ? ' · ' . $customers['trialing'] . ' on trial' : '' ?><?php if ($customers['past_due']): ?> · <span class="down"><?= $customers['past_due'] ?> past due</span><?php endif; ?></span>
      <span class="kpi-sub muted"><?= $stats['zones'] ?> DNS <?= $stats['zones'] === 1 ? 'zone' : 'zones' ?> · <?= $stats['databases'] ?> <?= $stats['databases'] === 1 ? 'database' : 'databases' ?></span>
    </a>
  <?php else: ?>
    <a class="card kpi" href="/databases">
      <span class="kpi-label"><?= icon('database', 15) ?> Databases and DNS</span>
      <strong class="kpi-value"><?= $stats['databases'] ?></strong>
      <span class="kpi-detail"><?= $stats['databases'] === 1 ? 'database' : 'databases' ?> · <?= $stats['zones'] ?> DNS <?= $stats['zones'] === 1 ? 'zone' : 'zones' ?> on Cloudflare</span>
    </a>
  <?php endif; ?>
</section>

<div class="dash-cols">
  <section class="card dash-sites">
    <header class="card-head"><h3>Sites</h3><a href="/sites" class="link"><?= $stats['sites'] > count($sites) ? 'All ' . $stats['sites'] . ' sites' : 'View all' ?> →</a></header>
    <?php if (!$sites): ?>
      <div class="empty small"><p>No sites yet.</p><a class="btn btn-primary" href="/sites/new"><?= icon('plus') ?> Create your first site</a></div>
    <?php else: ?>
      <ul class="site-rows">
        <?php foreach ($sites as $s):
            $h = $s['hour'];
            $bits = array_filter([$s['app_type'] ? ucfirst((string) $s['app_type']) : null, 'PHP ' . $s['php_version'], $s['status'] !== 'active' ? ucfirst((string) $s['status']) : null]);
            ?>
          <li><a href="/sites/<?= (int) $s['id'] ?>">
            <span class="dot dot-<?= e($s['health']) ?>" title="<?= e(['good' => 'Healthy', 'warn' => 'Needs a look', 'bad' => 'Problem'][$s['health']]) ?>"></span>
            <span class="grow"><strong><?= e($s['domain']) ?></strong><small class="muted"><?= e(implode(' · ', $bits)) ?></small></span>
            <span class="mono small muted site-rel" title="<?= e((string) ($s['release']['commit_message'] ?? 'Not deployed from git')) ?>"><?= $s['release'] && $s['release']['commit_sha'] ? e(substr((string) $s['release']['commit_sha'], 0, 7)) : '' ?></span>
            <span class="mono small site-p95 <?= $s['health'] === 'good' ? '' : 'is-' . e($s['health']) ?>" title="95% of requests in the last hour were faster than this"><?= $h && $h['p95'] !== null ? number_format($h['p95']) . ' ms' : '—' ?></span>
          </a></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
  </section>

  <section class="card feed">
    <header class="card-head"><h3>Activity</h3><a href="/jobs" class="link">See all →</a></header>
    <?php if (!$feed): ?>
      <div class="empty small"><p>Nothing has happened yet.</p></div>
    <?php else: ?>
      <ul>
        <?php foreach ($feed as $f): ?>
          <li><a href="<?= e($f['url']) ?>">
            <span class="feed-ic tone-<?= e($f['tone']) ?>"><?= icon($feedIcon[$f['kind']] ?? 'activity', 14) ?></span>
            <span class="grow"><?= e($f['title']) ?><?php if ($f['target'] !== ''): ?> <strong><?= str_replace('.', '.<wbr>', e($f['target'])) ?></strong><?php endif; ?>
              <?php if ($f['detail'] !== ''): ?><small class="muted"><?= e($f['detail']) ?></small><?php endif; ?></span>
            <time class="muted small" datetime="<?= e(str_replace(' ', 'T', $f['at'])) ?>Z"><?= e(time_ago($f['at'])) ?></time>
          </a></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
  </section>
</div>

<?php if ($admin): ?>
  <section class="card control-health">
    <header class="card-head"><h3>Control server</h3><a href="/servers" class="link">All servers →</a></header>
    <div class="meters meters-row">
      <div class="meter"><div class="meter-top"><span>CPU load</span><span><?= number_format($server['load'][0], 2) ?> / <?= $server['cpus'] ?> cores</span></div><div class="bar"><span data-width="<?= $loadPct ?>"></span></div></div>
      <div class="meter"><div class="meter-top"><span>Memory</span><span><?= format_bytes($server['mem_used']) ?> / <?= format_bytes($server['mem_total']) ?></span></div><div class="bar"><span data-width="<?= $memPct ?>"></span></div></div>
      <div class="meter"><div class="meter-top"><span>Disk</span><span><?= $server['disk_total'] ? format_bytes($server['disk_used']) . ' / ' . format_bytes($server['disk_total']) : 'n/a' ?></span></div><div class="bar"><span data-width="<?= $diskPct ?>"></span></div></div>
    </div>
  </section>
<?php endif; ?>
