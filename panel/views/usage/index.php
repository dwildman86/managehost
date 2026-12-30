<?php /** @var list<array<string, mixed>> $sites @var bool $admin @var int $mailPerHour */
use ManageHost\Reports\Usage;
$pct = static fn (?int $used, ?int $limit): ?int => $used !== null && $limit ? (int) round($used / $limit * 100) : null;
$tone = static fn (?int $p): string => $p === null ? '' : ($p >= 100 ? 'error' : ($p >= 90 ? 'degraded' : 'active'));
?>
<section class="hero">
  <div>
    <h2>Usage</h2>
    <p class="muted">What each site uses this month. Disk and database sizes are measured every hour; traffic is what your sites sent to visitors. On shared hosting each site has a fair share of its server, so one busy site can't slow the others; if a site needs more, ask us and we'll raise it or suggest a plan that fits. Traffic isn't capped.</p>
  </div>
</section>

<?php if ($sites === []): ?>
  <section class="card"><p class="muted">No sites yet.</p></section>
<?php else: ?>
  <section class="card">
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Site</th><?php if ($admin): ?><th>Customer</th><?php endif; ?><th>Disk</th><th>Files</th><th>Databases</th><th>Traffic this month</th><th>Its share</th></tr></thead>
      <tbody>
      <?php foreach ($sites as $s): ?>
        <?php $dp = $pct($s['disk_bytes'], $s['disk_limit_bytes']); $fp = $pct($s['disk_files'], $s['files_limit']); ?>
        <tr>
          <td><a class="link" href="/sites/<?= (int) $s['id'] ?>"><?= e($s['domain']) ?></a><?= $s['status'] === 'suspended' ? ' ' . status_badge('suspended', 'Suspended') : '' ?></td>
          <?php if ($admin): ?><td><?= e($s['customer']) ?></td><?php endif; ?>
          <td><?= e(Usage::bytes($s['disk_bytes'])) ?><?php if ($s['disk_limit_bytes']): ?> <span class="muted small">of <?= e(Usage::bytes($s['disk_limit_bytes'])) ?></span> <?= status_badge($tone($dp), $dp . '%') ?><?php endif; ?>
            <?php if ($s['checked_at'] === null): ?><br><span class="muted small">Not measured yet</span><?php endif; ?></td>
          <td><?= $s['disk_files'] !== null ? number_format($s['disk_files']) : '–' ?><?php if ($s['files_limit'] && $fp !== null && $fp >= 50): ?> <span class="muted small"><?= $fp ?>% of <?= number_format($s['files_limit']) ?></span><?php endif; ?></td>
          <td><?= $s['db_count'] ? e(Usage::bytes((int) round($s['db_mb'] * 1048576))) . ' <span class="muted small">in ' . (int) $s['db_count'] . '</span>' : '<span class="muted">None</span>' ?></td>
          <td><?= e(Usage::bytes($s['bytes_out'])) ?> <span class="muted small"><?= number_format($s['requests']) ?> requests</span></td>
          <td class="small"><?php if ($s['shared']): ?><?= (int) $s['workers'] ?> PHP workers, <?= (int) $s['db_connections'] ?> database connections, <?= $mailPerHour ?> emails an hour<?php else: ?><span class="muted">Its own server</span><?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  </section>
<?php endif; ?>
