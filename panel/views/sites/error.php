<?php /** @var array $site @var array $issue @var array $hourly @var int $now @var ?array $deploy @var array $since @var array $user */
use ManageHost\Core\Chart;
$id = (int) $site['id'];
$times = [];
$start = intdiv($now, 3600) * 3600 - (count($hourly) - 1) * 3600;
foreach ($hourly as $i => $_) {
    $times[] = $start + $i * 3600;
}
$status = (string) $issue['status'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Error']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'errors']) ?>

<p><a href="/sites/<?= $id ?>/errors" class="small">← All errors</a></p>
<?php if ($advice = \ManageHost\Apm\Tracing::setupAdvice((string) $issue['message'])): ?>
  <div class="alert alert-info"><strong>How to fix this.</strong> <?= e($advice) ?> <a class="link" href="/sites/<?= $id ?>/traces">Go to Traces</a></div>
<?php endif; ?>

<section class="card">
  <header class="card-head">
    <h3 class="issue-title"><?= e((string) $issue['message']) ?></h3>
    <?= $status === 'open' ? status_badge('error', 'Open') : ($status === 'resolved' ? status_badge('active', 'Resolved') : status_badge('off', 'Ignored')) ?>
  </header>
  <dl class="kv kv-wide">
    <dt>Level</dt><dd><?= e(ucfirst((string) $issue['level'])) ?> · <?= $issue['source'] === 'laravel' ? 'Laravel log' : 'PHP error log' ?></dd>
    <?php if ($issue['file']): ?><dt>Where</dt><dd><code><?= e((string) $issue['file']) ?><?= $issue['line'] !== null ? ':' . (int) $issue['line'] : '' ?></code></dd><?php endif; ?>
    <?php if ($issue['last_url']): ?><dt>Page</dt><dd><code><?= e((string) $issue['last_url']) ?></code></dd><?php endif; ?>
    <dt>Occurrences</dt><dd><?= number_format((int) $issue['occurrences']) ?></dd>
    <dt>First seen</dt><dd><?= e((string) $issue['first_seen']) ?> UTC (<?= e(time_ago((string) $issue['first_seen'])) ?>)</dd>
    <dt>Last seen</dt><dd><?= e((string) $issue['last_seen']) ?> UTC (<?= e(time_ago((string) $issue['last_seen'])) ?>)</dd>
    <?php if ($issue['resolved_at']): ?><dt>Resolved</dt><dd><?= e((string) $issue['resolved_at']) ?> UTC</dd><?php endif; ?>
    <?php if ($issue['regressed_at']): ?><dt>Came back</dt><dd><?= e((string) $issue['regressed_at']) ?> UTC, after it was marked resolved</dd><?php endif; ?>
    <?php if ($deploy): ?>
      <dt>Release</dt><dd>
        <?= (int) $issue['new_in_release'] ? '<strong>New in this release.</strong> ' : 'Live when first seen: ' ?>
        <a href="/deployments/<?= (int) $deploy['id'] ?>"><code><?= e(substr((string) $deploy['commit_sha'], 0, 7)) ?></code></a>
        <?= e(mb_strimwidth((string) $deploy['commit_message'], 0, 80, '…')) ?>, live <?= e(time_ago((string) $deploy['finished_at'])) ?>
      </dd>
    <?php endif; ?>
  </dl>
  <form method="post" action="/sites/<?= $id ?>/errors/<?= (int) $issue['id'] ?>/status" class="actions actions-start mt">
    <?= csrf_field() ?>
    <?php if ($status !== 'resolved'): ?><button class="btn btn-sm" name="status" value="resolved">Resolve</button><?php endif; ?>
    <?php if ($status !== 'ignored'): ?><button class="btn btn-sm btn-ghost" name="status" value="ignored">Ignore</button><?php endif; ?>
    <?php if ($status !== 'open'): ?><button class="btn btn-sm btn-ghost" name="status" value="open">Reopen</button><?php endif; ?>
  </form>
</section>

<section class="card"><?= Chart::line($times, [['name' => 'Occurrences', 'values' => $hourly]], ['title' => 'Occurrences an hour, last 48 hours']) ?></section>

<?php if ($issue['trace']): ?>
<section class="card">
  <h3>Stack trace</h3>
  <pre class="log-pre"><?= e((string) $issue['trace']) ?></pre>
</section>
<?php endif; ?>

<?php if ($since !== []): ?>
<section class="card">
  <h3>Releases since it first happened</h3>
  <ul class="plain-list small">
    <?php foreach ($since as $d): ?>
      <li><a href="/deployments/<?= (int) $d['id'] ?>"><code><?= e(substr((string) $d['commit_sha'], 0, 7)) ?></code></a> <?= e(mb_strimwidth((string) $d['commit_message'], 0, 90, '…')) ?> <span class="muted">· <?= e((string) $d['finished_at']) ?> UTC<?= $d['status'] === 'active' ? ' · live now' : '' ?></span></li>
    <?php endforeach; ?>
  </ul>
</section>
<?php endif; ?>
