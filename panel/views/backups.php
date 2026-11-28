<?php /** @var bool $enabled @var string $schedule @var int $retention @var string $storage @var array $backups @var array $stats */ ?>
<?php if (!$enabled): ?>
  <div class="alert alert-warning">Off-site backups are not configured. Add S3 credentials to <code>/etc/managehost/secrets.php</code> and set <code>backups.enabled</code> — see docs/OPERATIONS.md.</div>
<?php endif; ?>
<section class="stats">
  <div class="stat"><span class="stat-icon"><?= icon('cloud') ?></span><span class="stat-label">Destination</span><strong class="small-strong"><?= e($storage ?: '—') ?></strong><small>encrypted before upload</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">Schedule</span><strong class="small-strong"><?= e($schedule) ?></strong><small>keep <?= $retention ?> days</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('database') ?></span><span class="stat-label">Stored</span><strong><?= format_bytes((int) $stats['bytes']) ?></strong><small><?= (int) $stats['total'] ?> backups</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('server') ?></span><span class="stat-label">Last server backup</span><strong class="small-strong"><?= e(time_ago($stats['last_server'])) ?></strong><small class="<?= $stats['failed_today'] ? 'text-danger' : '' ?>"><?= (int) $stats['failed_today'] ?> failed today</small></div>
</section>
<section class="card flush">
  <div class="toolbar pad">
    <input type="search" class="search" placeholder="Filter backups…" data-filter="#backups-table">
    <form method="post" action="/backups/server" data-confirm="Back up all databases and server configuration now?"><?= csrf_field() ?><button class="btn btn-primary" <?= $enabled ? '' : 'disabled' ?>><?= icon('server') ?> Back up server now</button></form>
  </div>
  <div class="table-wrap mt">
  <table class="table" id="backups-table">
    <thead><tr><th>Target</th><th>Started</th><th>Trigger</th><th>Size</th><th>Status</th><th>Object</th></tr></thead>
    <tbody>
    <?php foreach ($backups as $b): ?>
      <tr>
        <td><?= $b['kind'] === 'server' ? '<span class="chip">' . icon('server', 12) . ' server</span>' : ($b['site_id'] ? '<a class="link" href="/sites/' . (int) $b['site_id'] . '#backups">' . e($b['label']) . '</a>' : e($b['label']) . ' <span class="muted small">(deleted)</span>') ?></td>
        <td class="small" title="<?= e($b['started_at']) ?> UTC"><?= e(time_ago($b['started_at'])) ?></td>
        <td><span class="chip"><?= e($b['trigger_type']) ?></span></td>
        <td class="muted"><?= $b['size_bytes'] ? format_bytes((int) $b['size_bytes']) : '—' ?></td>
        <td><?= status_badge($b['status']) ?><?= $b['error'] ? '<small class="text-danger block truncate" title="' . e($b['error']) . '">' . e($b['error']) . '</small>' : '' ?></td>
        <td class="mono small muted truncate" title="<?= e($b['storage_key'] ?? '') ?>"><?= e($b['storage_key'] ?? '') ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$backups): ?><tr><td colspan="6" class="center muted">No backups yet.</td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
</section>
