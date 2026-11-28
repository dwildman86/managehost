<?php /** @var array $jobs */ ?>
<?php if (!$jobs): ?>
  <div class="empty small"><p>Nothing has happened yet.</p></div>
<?php else: ?>
<div class="table-wrap">
<table class="table">
  <thead><tr><th>Job</th><th>Target</th><th>Status</th><th>Started</th><th></th></tr></thead>
  <tbody>
  <?php foreach ($jobs as $j): $payload = json_decode((string) $j['payload'], true) ?: []; ?>
    <tr data-job-row="<?= (int) $j['id'] ?>" data-status="<?= e($j['status']) ?>">
      <td><strong><?= e(job_label($j['type'])) ?></strong><small class="muted block">#<?= (int) $j['id'] ?></small></td>
      <td class="mono small"><?= e($j['domain'] ?? (isset($payload['database_id']) ? 'database #' . (int) $payload['database_id'] : (isset($payload['site_id']) ? 'site #' . (int) $payload['site_id'] : '—'))) ?></td>
      <td data-job-status><?= status_badge($j['status']) ?></td>
      <td class="muted"><?= e(time_ago($j['created_at'])) ?></td>
      <td class="right"><a class="link" href="/jobs/<?= (int) $j['id'] ?>">Log</a></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table>
</div>
<?php endif; ?>
