<?php /** @var string $content @var string $title @var array $flash */ ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="csrf-token" content="<?= e(\ManageHost\Core\Csrf::token()) ?>">
<title><?= e($title) ?> · <?= e(config('app.name', 'ManageHost')) ?></title>
<link rel="stylesheet" href="/assets/app.css?v=<?= MH_VERSION ?>">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
<?php require __DIR__ . '/../partials/pwa-head.php'; ?>
<script src="/assets/app.js?v=<?= MH_VERSION ?>" defer></script>
<script src="/assets/human-check.js?v=<?= MH_VERSION ?>" defer></script>
</head>
<body class="guest">
<main class="auth-wrap">
  <div class="auth-card">
    <div class="brand brand-center"><span class="brand-mark"><?= icon('zap', 20) ?></span><span><?= e(config('app.name', 'ManageHost')) ?></span></div>
    <?php foreach ($flash as $f): ?>
      <div class="alert alert-<?= e($f['type']) ?>"><?= e($f['message']) ?></div>
    <?php endforeach; ?>
    <?= $content ?>
  </div>
  <p class="auth-foot">Protected by WILDYE Firewall</p>
  <?php require __DIR__ . '/../partials/legal-links.php'; ?>
</main>
</body>
</html>
