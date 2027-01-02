<?php /** @var string $content @var string $title */ ?>
<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#06080b">
<meta name="robots" content="noindex">
<meta name="csrf-token" content="<?= e(\ManageHost\Core\Csrf::token()) ?>">
<title><?= e($title) ?> · <?= e(config('app.name', 'ManageHost')) ?></title>
<link rel="stylesheet" href="/assets/app.css?v=<?= MH_VERSION ?>">
<link rel="stylesheet" href="/assets/hud.css?v=<?= MH_VERSION ?>">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
<?php foreach ($hudScripts ?? ['threat-map', 'hud'] as $script): ?>
<script src="/assets/<?= e($script) ?>.js?v=<?= MH_VERSION ?>" defer></script>
<?php endforeach; ?>
<script src="/assets/hud-nav.js?v=<?= MH_VERSION ?>" defer></script>
</head>
<body class="hud-body">
<?= $content ?>
</body>
</html>
