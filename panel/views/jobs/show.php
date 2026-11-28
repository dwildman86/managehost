<?php /** @var array $job */ ?>
<section class="card">
  <header class="card-head">
    <h3><?= e(job_label($job['type'])) ?> <span class="muted">#<?= (int) $job['id'] ?></span></h3>
    <span data-job-status><?= status_badge($job['status']) ?></span>
  </header>
  <dl class="kv kv-wide">
    <dt>Target</dt><dd><?= $job['site_id'] && $job['domain'] ? '<a class="link" href="/sites/' . (int) $job['site_id'] . '">' . e($job['domain']) . '</a>' : '—' ?></dd>
    <dt>Queued</dt><dd><?= e($job['created_at']) ?> UTC</dd>
    <dt>Started</dt><dd><?= e($job['started_at'] ?? '—') ?></dd>
    <dt>Finished</dt><dd><?= e($job['finished_at'] ?? '—') ?></dd>
    <dt>Attempts</dt><dd><?= (int) $job['attempts'] ?></dd>
  </dl>
  <pre class="log" data-job-log="<?= (int) $job['id'] ?>" data-job-live="<?= in_array($job['status'], ['queued', 'running'], true) ? '1' : '0' ?>"><?= e($job['log'] ?: 'Waiting for the worker to pick this job up…') ?></pre>
</section>
