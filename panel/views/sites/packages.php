<?php /** @var array $site @var array $findings @var array $summary @var array $fixed @var bool $wordfence @var array $user */
$sevBadge = static fn (string $s): string => match ($s) {
    'critical' => status_badge('error', 'Critical'),
    'high' => status_badge('error', 'High'),
    'medium' => status_badge('degraded', 'Medium'),
    'low' => status_badge('off', 'Low'),
    default => status_badge('off', 'Unrated'),
};
$labels = ['Packagist' => 'Composer', 'npm' => 'npm', 'wordpress-core' => 'WordPress', 'wordpress-plugin' => 'WordPress plugins', 'wordpress-theme' => 'WordPress themes'];
$runtime = array_values(array_filter($findings, static fn ($f) => !(int) $f['dev']));
$dev = array_values(array_filter($findings, static fn ($f) => (int) $f['dev']));
$bySev = array_count_values(array_column($runtime, 'severity'));
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Known vulnerabilities in the packages this site runs']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'packages']) ?>

<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">Critical and high</div><div class="stat-value"><?= number_format(($bySev['critical'] ?? 0) + ($bySev['high'] ?? 0)) ?></div><div class="stat-sub">fix these first</div></div>
  <div class="stat-tile"><div class="stat-label">Medium and low</div><div class="stat-value"><?= number_format(($bySev['medium'] ?? 0) + ($bySev['low'] ?? 0) + ($bySev['unknown'] ?? 0)) ?></div><div class="stat-sub">in packages it runs</div></div>
  <div class="stat-tile"><div class="stat-label">Packages</div><div class="stat-value"><?= number_format($summary['packages']) ?></div><div class="stat-sub"><?= e(implode(', ', array_map(static fn ($k, $n) => ($labels[$k] ?? $k) . " {$n}", array_keys($summary['by_ecosystem']), $summary['by_ecosystem'])) ?: 'none found yet') ?></div></div>
  <div class="stat-tile"><div class="stat-label">Fixed</div><div class="stat-value"><?= number_format(count($fixed)) ?></div><div class="stat-sub">last 90 days</div></div>
</div>

<?php $table = static function (array $rows) use ($sevBadge, $labels): string { ob_start(); ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Package</th><th>Severity</th><th>Vulnerability</th><th>Fixed in</th><th>Since</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $f): ?>
      <tr>
        <td><strong><?= e($f['name']) ?></strong> <span class="muted small"><?= e($f['version']) ?></span><br><small class="muted"><?= e($labels[$f['ecosystem']] ?? $f['ecosystem']) ?></small></td>
        <td><?= $sevBadge((string) $f['severity']) ?></td>
        <td><?= e($f['summary']) ?><br><small><?php if ($f['url']): ?><a class="link" href="<?= e($f['url']) ?>" rel="noopener noreferrer" target="_blank"><?= e($f['vuln_id']) ?></a><?php else: ?><?= e($f['vuln_id']) ?><?php endif; ?><?= $f['aliases'] ? ' <span class="muted">· ' . e($f['aliases']) . '</span>' : '' ?></small></td>
        <td><?= $f['fixed'] ? '<code>' . e($f['fixed']) . '</code>' : '<span class="muted">No fix yet</span>' ?></td>
        <td class="nowrap small"><?= e(substr((string) $f['first_seen'], 0, 10)) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
<?php return (string) ob_get_clean(); }; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('package') ?> Vulnerabilities</h3><?= $runtime ? status_badge(($bySev['critical'] ?? 0) + ($bySev['high'] ?? 0) > 0 ? 'error' : 'degraded', count($runtime) . ' found') : status_badge('active', 'None known') ?></header>
  <?php if ($runtime): ?>
    <?= $table($runtime) ?>
  <?php elseif ($summary['packages'] === 0): ?>
    <p class="muted">No packages found yet. ManageHost reads <code>composer.lock</code> and <code>package-lock.json</code> from the live release<?= $wordfence ? ', and WordPress core, plugins and themes,' : '' ?> within a few minutes of each deploy.</p>
  <?php else: ?>
    <p class="muted">No known vulnerabilities in the <?= number_format($summary['packages']) ?> packages this site runs.</p>
  <?php endif; ?>
  <p class="hint">Composer and npm packages are checked against <a class="link" href="https://osv.dev" rel="noopener noreferrer" target="_blank">OSV</a> after each deploy and again every day<?= $wordfence ? '; WordPress against Wordfence Intelligence' : '' ?>. Update the package (<code>composer update vendor/name</code>), commit the lockfile and deploy: the finding clears on the next check.<?= $summary['checked_at'] ? ' Last full check ' . e(substr((string) $summary['checked_at'], 0, 16)) . ' UTC.' : '' ?></p>
</section>

<?php if ($dev): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('package') ?> In development packages only</h3><span class="muted small">Not loaded in production; never alerted</span></header>
  <?= $table($dev) ?>
</section>
<?php endif; ?>

<?php if ($fixed): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('check') ?> Fixed recently</h3></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Package</th><th>Vulnerability</th><th>Severity</th><th>Fixed</th></tr></thead>
    <tbody>
    <?php foreach ($fixed as $f): ?>
      <tr><td><?= e($f['name']) ?></td><td><?= e($f['vuln_id']) ?></td><td><?= $sevBadge((string) $f['severity']) ?></td><td class="nowrap small"><?= e(substr((string) $f['fixed_at'], 0, 10)) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
<?php endif; ?>
