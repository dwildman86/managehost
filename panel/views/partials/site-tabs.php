<?php /** @var array $site @var string $active */
$base = '/sites/' . (int) $site['id'];
$tabs = [
    'overview' => [$base, 'globe', 'Overview'],
    'deploy' => ["{$base}/deploy", 'git', 'Deployments'],
    'app' => ["{$base}/app", 'layers', 'Application'],
    'environment' => ["{$base}/environment", 'key', 'Environment'],
    'waf' => ["{$base}/waf", 'shield', 'Firewall'],
    'metrics' => ["{$base}/metrics", 'chart', 'Metrics'],
    'logs' => ["{$base}/logs", 'file', 'Logs'],
];
if (\ManageHost\Core\Auth::isAdmin()) {
    $tabs['console'] = ["{$base}/console", 'terminal', 'Console'];
}
?>
<nav class="site-tabs" aria-label="Site sections">
  <?php foreach ($tabs as $key => [$href, $ic, $label]): ?>
    <a href="<?= e($href) ?>"<?= $key === $active ? ' aria-current="page"' : '' ?>><?= icon($ic, 16) ?> <?= e($label) ?></a>
  <?php endforeach; ?>
</nav>
