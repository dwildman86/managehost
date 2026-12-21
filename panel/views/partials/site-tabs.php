<?php /** @var array $site @var string $active */
$base = '/sites/' . (int) $site['id'];
$tabs = [
    'overview' => [$base, 'globe', 'Overview'],
    'deploy' => ["{$base}/deploy", 'git', 'Deployments'],
    'app' => ["{$base}/app", 'layers', 'Application'],
    'environment' => ["{$base}/environment", 'key', 'Environment'],
    'wordpress' => ["{$base}/wordpress", 'wordpress', 'WordPress'],
    'waf' => ["{$base}/waf", 'shield', 'Firewall'],
    'checkout' => ["{$base}/checkout", 'lock', 'Checkout'],
    'metrics' => ["{$base}/metrics", 'chart', 'Metrics'],
    'errors' => ["{$base}/errors", 'bug', 'Errors'],
    'traces' => ["{$base}/traces", 'trace', 'Traces'],
    'packages' => ["{$base}/packages", 'package', 'Packages'],
    'logs' => ["{$base}/logs", 'file', 'Logs'],
];
if (!\ManageHost\Provisioning\AppPresets::isWordPress($site) && (!empty($site['deploy_repo']) || \ManageHost\Provisioning\AppPresets::of($site) !== null)) {
    unset($tabs['wordpress']); // offered on sites that can become WordPress sites
}
if (\ManageHost\Core\Auth::isAdmin()) {
    if (\ManageHost\Provisioning\AppPresets::of($site) === \ManageHost\Provisioning\AppPresets::DESK_CLOUD) {
        $tabs['desk-cloud'] = ["{$base}/desk-cloud", 'layers', 'Desk cloud'];
        $tabs['hostnames'] = ["{$base}/hostnames", 'globe', 'Domains'];
    }
    $tabs['console'] = ["{$base}/console", 'terminal', 'Console'];
    $tabs['incident'] = ["{$base}/incident", 'lock', 'Incident'];
}
?>
<nav class="site-tabs" aria-label="Site sections">
  <?php foreach ($tabs as $key => [$href, $ic, $label]): ?>
    <a href="<?= e($href) ?>"<?= $key === $active ? ' aria-current="page"' : '' ?>><?= icon($ic, 16) ?> <?= e($label) ?></a>
  <?php endforeach; ?>
</nav>
