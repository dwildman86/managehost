<?php /** @var array $sections @var array $counts */
$badge = [
    'fail' => ['badge-danger', 'Fix now'],
    'warn' => ['badge-warning', 'Worth fixing'],
    'info' => ['badge-info', 'Consider'],
    'ok' => ['badge-success', 'Good'],
];
?>
<section class="hero">
  <div>
    <h2>Security checkup</h2>
    <p class="muted">The platform's hygiene, worked out from what the panel knows and what each server reports. Fix the red items first. Servers report their own settings with their update check, every six hours.</p>
  </div>
</section>

<section class="stats">
  <div class="stat"><span class="stat-icon"><?= icon('shield') ?></span><span class="stat-label">Fix now</span><strong><?= (int) $counts['fail'] ?></strong><small>serious gaps</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">Worth fixing</span><strong><?= (int) $counts['warn'] ?></strong><small>weaker than it should be</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('list') ?></span><span class="stat-label">Consider</span><strong><?= (int) $counts['info'] ?></strong><small>extra hardening</small></div>
  <div class="stat"><span class="stat-icon"><?= icon('lock') ?></span><span class="stat-label">Good</span><strong><?= (int) $counts['ok'] ?></strong><small>checks passed</small></div>
</section>

<?php foreach ($sections as $section): ?>
<section class="card mt">
  <header class="card-head"><h3><?= e($section['title']) ?></h3></header>
  <ul class="list checkup">
  <?php
    $order = ['fail' => 0, 'warn' => 1, 'info' => 2, 'ok' => 3];
    $checks = $section['checks'];
    usort($checks, static fn ($a, $b) => $order[$a['status']] <=> $order[$b['status']]);
    foreach ($checks as $c): [$class, $label] = $badge[$c['status']];
  ?>
    <li class="list-row checkup-row" data-check="<?= e($c['key']) ?>">
      <span class="badge <?= $class ?> nowrap"><?= e($label) ?></span>
      <div class="grow">
        <strong><?= $c['link'] ? '<a class="link" href="' . e($c['link']) . '">' . e($c['title']) . '</a>' : e($c['title']) ?></strong>
        <?php if ($c['detail'] !== ''): ?><small class="muted"><?= e($c['detail']) ?></small><?php endif; ?>
        <?php if ($c['items']): ?>
          <small class="checkup-items"><?= e(implode(' · ', array_slice($c['items'], 0, 25))) ?><?= count($c['items']) > 25 ? e(' · and ' . (count($c['items']) - 25) . ' more') : '' ?></small>
        <?php endif; ?>
      </div>
    </li>
  <?php endforeach; ?>
  </ul>
</section>
<?php endforeach; ?>
