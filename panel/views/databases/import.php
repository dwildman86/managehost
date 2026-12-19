<?php /** @var array $database @var ?string $server @var array $imports @var int $maxBytes @var int $chunk @var array $user */
use ManageHost\Services\ImportService;
$active = array_values(array_filter($imports, static fn ($i) => in_array($i['status'], ImportService::ACTIVE, true)));
$labels = ['uploading' => 'Uploading', 'queued' => 'Waiting to start', 'downloading' => 'Copying to the database server', 'importing' => 'Importing', 'done' => 'Imported', 'failed' => 'Failed', 'cancelled' => 'Cancelled'];
$badge = ['uploading' => 'pending', 'queued' => 'pending', 'downloading' => 'pending', 'importing' => 'pending', 'done' => 'active', 'failed' => 'failed', 'cancelled' => 'neutral'];
?>
<section class="hero">
  <div>
    <h2>Import into <span class="mono"><?= e($database['name']) ?></span></h2>
    <p class="muted">Upload a <code>.sql</code> or <code>.sql.gz</code> dump of one database (up to <?= e(ImportService::human($maxBytes)) ?>). It goes up in <?= e(ImportService::human($chunk)) ?> pieces, so large files are fine and a dropped connection carries on where it stopped. It is then imported on <?= e((string) ($server ?? 'its server')) ?>, into this database only.</p>
  </div>
  <div class="site-actions"><a class="btn" href="/databases"><?= icon('database') ?> All databases</a></div>
</section>

<section class="card" data-sql-import data-start="/databases/<?= (int) $database['id'] ?>/import" data-resume="<?= $active && $active[0]['status'] === 'uploading' ? (int) $active[0]['id'] : '' ?>" data-resume-name="<?= $active ? e((string) $active[0]['filename']) : '' ?>" data-resume-size="<?= $active ? (int) $active[0]['size_bytes'] : '' ?>" data-watch="<?= $active && $active[0]['status'] !== 'uploading' ? (int) $active[0]['id'] : '' ?>">
  <header class="card-head"><h3><?= icon('upload') ?> Upload</h3></header>
  <form class="stack" data-import-form <?= $active ? 'hidden' : '' ?>>
    <label class="field"><span>SQL file</span><input type="file" name="file" required><?php /* no accept=: iOS has no file type for .sql and greys those files out; the name is checked when the upload starts */ ?></label>
    <label class="check"><input type="checkbox" name="drop_existing" value="1"> <span><strong>Empty the database first</strong> – drop every table, view, routine and event in <span class="mono"><?= e($database['name']) ?></span> before importing</span></label>
    <div><button class="btn btn-primary"><?= icon('upload', 15) ?> Upload and import</button></div>
  </form>
  <?php if ($active && $active[0]['status'] === 'uploading'): ?>
    <div class="alert alert-info small" data-import-resume-note>An upload of <strong><?= e((string) $active[0]['filename']) ?></strong> stopped at <?= e(ImportService::human((int) $active[0]['received_bytes'])) ?> of <?= e(ImportService::human((int) $active[0]['size_bytes'])) ?>. Choose the same file to carry on, or cancel it.
      <form method="post" action="/imports/<?= (int) $active[0]['id'] ?>/cancel" class="inline"><?= csrf_field() ?><button class="link">Cancel it</button></form></div>
    <form class="stack" data-import-resume>
      <label class="field"><span>The same file</span><input type="file" name="file" required></label>
      <div><button class="btn btn-primary">Carry on uploading</button></div>
    </form>
  <?php endif; ?>
  <div class="stack" data-import-progress hidden>
    <div class="space-between small"><strong data-import-stage>Uploading</strong><span class="muted" data-import-figures></span></div>
    <div class="bar"><span data-import-bar></span></div>
    <p class="hint" data-import-hint>Keep this page open while the file uploads. Once it is up, the import carries on by itself even if you leave.</p>
    <div class="alert alert-error small" data-import-error hidden></div>
  </div>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('list') ?> Recent imports</h3></header>
  <?php if ($imports): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>File</th><th>Size</th><th>Status</th><th>When</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($imports as $i): ?>
        <tr>
          <td class="small mono"><?= e((string) $i['filename']) ?><?= (int) $i['drop_existing'] ? '<br><span class="muted">emptied first</span>' : '' ?></td>
          <td class="small nowrap"><?= e(ImportService::human((int) $i['size_bytes'])) ?></td>
          <td><?= status_badge($badge[$i['status']] ?? 'neutral', $labels[$i['status']] ?? $i['status']) ?><?php if ($i['status'] === 'done'): ?><br><span class="small muted">about <?= number_format((int) $i['statements']) ?> statements</span><?php endif; ?><?php if ($i['error']): ?><br><span class="small muted"><?= e(mb_strimwidth((string) $i['error'], 0, 300, '…')) ?></span><?php endif; ?></td>
          <td class="small nowrap"><?= e(substr((string) $i['created_at'], 0, 16)) ?><?= $i['user_name'] ? '<br><span class="muted">' . e((string) $i['user_name']) . '</span>' : '' ?></td>
          <td class="right small"><?= $i['job_id'] ? '<a class="link" href="/jobs/' . (int) $i['job_id'] . '">Log</a>' : '' ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php else: ?>
    <p class="muted">No imports yet.</p>
  <?php endif; ?>
  <p class="hint">Only lines that act on this database are run: <code>USE</code>, <code>CREATE DATABASE</code>, replication settings (<code>SQL_LOG_BIN</code>, <code>GTID_PURGED</code>) and <code>DEFINER</code> clauses are left out, and the import runs as a temporary user that can reach this database alone. Views, triggers and routines end up owned by <span class="mono"><?= e((string) $database['db_user']) ?></span>. An import stops at the first SQL error; what ran before it stays.</p>
</section>
