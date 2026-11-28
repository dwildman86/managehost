<?php /** @var array $entries */ ?>
<section class="card flush">
<div class="table-wrap">
<table class="table">
  <thead><tr><th>When</th><th>User</th><th>Action</th><th>Details</th><th>IP</th></tr></thead>
  <tbody>
  <?php foreach ($entries as $a): ?>
    <tr>
      <td class="muted small nowrap" title="<?= e($a['created_at']) ?> UTC"><?= e(time_ago($a['created_at'])) ?></td>
      <td class="small"><?= e($a['email'] ?? 'system') ?></td>
      <td><span class="chip mono"><?= e($a['action']) ?></span></td>
      <td class="small"><?= e($a['details']) ?></td>
      <td class="mono small muted"><?= e($a['ip']) ?></td>
    </tr>
  <?php endforeach; ?>
  <?php if (!$entries): ?><tr><td colspan="5" class="muted center">No entries yet.</td></tr><?php endif; ?>
  </tbody>
</table>
</div>
</section>
