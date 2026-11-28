<?php
// Placeholder page created by ManageHost. Replace it with your application.
$domain = htmlspecialchars($_SERVER['HTTP_HOST'] ?? 'your site', ENT_QUOTES);
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= $domain ?></title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 16px/1.5 system-ui, sans-serif; background: #f6f7fb; color: #1d2433; }
  @media (prefers-color-scheme: dark) { body { background: #0f131a; color: #e5e9f0; } }
  main { text-align: center; padding: 24px; }
  h1 { font-size: 28px; margin: 0 0 8px; }
  p { opacity: .7; margin: 0; }
</style>
</head>
<body>
<main>
  <h1><?= $domain ?> is live</h1>
  <p>Hosted on ManageHost · PHP <?= PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION ?></p>
</main>
</body>
</html>
