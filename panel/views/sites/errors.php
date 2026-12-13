<?php /** @var array $site @var string $status @var array $issues @var array $counts @var ?string $tracking @var array $user */
$id = (int) $site['id'];
$levelBadge = static fn (string $l): string => match ($l) {
    'fatal' => status_badge('error', 'Fatal'),
    'error' => status_badge('error', 'Error'),
    'warning' => status_badge('degraded', 'Warning'),
    'deprecated' => status_badge('off', 'Deprecated'),
    default => status_badge('off', 'Notice'),
};
$tabs = ['open' => 'Open', 'resolved' => 'Resolved', 'ignored' => 'Ignored'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'PHP and Laravel errors, grouped into issues']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'errors']) ?>

<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">Open issues</div><div class="stat-value"><?= number_format($counts['open']) ?></div><div class="stat-sub">to look at</div></div>
  <div class="stat-tile"><div class="stat-label">Occurrences</div><div class="stat-value"><?= e(\ManageHost\Core\Chart::compact((float) $counts['last_24h'])) ?></div><div class="stat-sub">last 24 hours</div></div>
  <div class="stat-tile"><div class="stat-label">Resolved</div><div class="stat-value"><?= number_format($counts['resolved']) ?></div><div class="stat-sub">reopen if they happen again</div></div>
  <div class="stat-tile"><div class="stat-label">Ignored</div><div class="stat-value"><?= number_format($counts['ignored']) ?></div><div class="stat-sub">counted, never alerted</div></div>
</div>

<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Status">
    <?php foreach ($tabs as $k => $label): ?>
      <a href="?status=<?= $k ?>" class="seg-link<?= $k === $status ? ' is-on' : '' ?>"<?= $k === $status ? ' aria-current="true"' : '' ?>><span><?= e($label) ?> (<?= (int) $counts[$k] ?>)</span></a>
    <?php endforeach; ?>
  </div>
  <span class="muted small">Times in UTC</span>
</div>

<?php if ($issues === []): ?>
  <section class="card">
    <p class="muted"><?= $status === 'open' ? 'No open errors. ' : 'Nothing here. ' ?><?= $tracking ? 'Errors have been collected since ' . e(substr($tracking, 0, 16)) . ' UTC.' : '' ?></p>
  </section>
<?php else: ?>
  <section class="card">
    <div class="table-wrap"><table class="table issues">
      <thead><tr><th>Error</th><th class="right">Last 24h</th><th class="right">Total</th><th>Last seen</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($issues as $i): ?>
        <tr>
          <td>
            <?= $levelBadge((string) $i['level']) ?>
            <?php if ((int) $i['new_in_release'] && $i['commit_sha']): ?><span class="badge badge-info" title="First seen after this release went live">New in <?= e(substr((string) $i['commit_sha'], 0, 7)) ?></span><?php endif; ?>
            <?php if ($i['regressed_at']): ?><span class="badge badge-warning">Came back</span><?php endif; ?>
            <a href="/sites/<?= $id ?>/errors/<?= (int) $i['id'] ?>" class="issue-message"><?= e(mb_strimwidth((string) $i['message'], 0, 160, '…')) ?></a>
            <div class="small muted">
              <?php if ($i['file']): ?><code><?= e($i['file']) ?><?= $i['line'] !== null ? ':' . (int) $i['line'] : '' ?></code><?php endif; ?>
              <?php if ($i['last_url']): ?> · <code><?= e(mb_strimwidth((string) $i['last_url'], 0, 80, '…')) ?></code><?php endif; ?>
              · first seen <?= e(time_ago((string) $i['first_seen'])) ?>
            </div>
            <?php if ($advice = \ManageHost\Apm\Tracing::setupAdvice((string) $i['message'])): ?><div class="small issue-advice"><?= e($advice) ?> <a class="link" href="/sites/<?= $id ?>/traces">Traces</a></div><?php endif; ?>
          </td>
          <td class="right" data-label="Last 24h"><?= number_format((int) $i['last_24h']) ?></td>
          <td class="right" data-label="Total"><?= number_format((int) $i['occurrences']) ?></td>
          <td class="small" data-label="Last seen"><?= e(time_ago((string) $i['last_seen'])) ?></td>
          <td class="right issue-actions">
            <form method="post" action="/sites/<?= $id ?>/errors/<?= (int) $i['id'] ?>/status" class="inline-actions">
              <?= csrf_field() ?><input type="hidden" name="back" value="list">
              <?php if ($status !== 'resolved'): ?><button class="btn btn-sm" name="status" value="resolved">Resolve</button><?php endif; ?>
              <?php if ($status !== 'ignored'): ?><button class="btn btn-sm btn-ghost" name="status" value="ignored">Ignore</button><?php endif; ?>
              <?php if ($status !== 'open'): ?><button class="btn btn-sm btn-ghost" name="status" value="open">Reopen</button><?php endif; ?>
            </form>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  </section>
<?php endif; ?>
<p class="hint">Read every minute from the site's PHP error log and, for Laravel, <code>storage/logs</code>. Repeats of the same problem are one issue, whatever the values in the message. Fatal errors and errors are emailed to administrators when they first appear, when a resolved one comes back, and when one suddenly happens far more than usual; warnings and notices are only listed. The page is the request that failed with a 5xx at that moment.</p>
