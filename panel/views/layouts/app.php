<?php
/** @var string $content @var string $title @var array $user @var array $flash @var string $currentPath */
$navGroups = \ManageHost\Core\Navigation::groups($user);
$activeHref = \ManageHost\Core\Navigation::active($navGroups, $currentPath);
$tabs = \ManageHost\Core\Navigation::tabs($user);
?>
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
<?php foreach (($scripts ?? []) as $src): ?><script src="<?= e($src) ?>?v=<?= MH_VERSION ?>" defer></script>
<?php endforeach; ?>
</head>
<?php $pushKey = \ManageHost\Core\Auth::isAdmin() && \ManageHost\Alerts\WebPush::enabled() ? \ManageHost\Alerts\WebPush::publicKey() : null; ?>
<body<?= \ManageHost\Core\Auth::viewOnly() ? ' class="view-only"' : '' ?><?= $pushKey ? ' data-push-sync="' . e($pushKey) . '"' : '' ?>>
<div class="shell">
  <aside class="sidebar" id="sidebar">
    <a class="brand" href="/">
      <span class="brand-mark"><?= icon('zap', 18) ?></span>
      <span><?= e(config('app.name', 'ManageHost')) ?></span>
    </a>
    <button type="button" class="nav-search" data-palette-open aria-haspopup="dialog"><?= icon('search', 15) ?><span>Search</span><kbd data-palette-key>⌘K</kbd></button>
    <nav class="nav" aria-label="Main">
      <?php foreach ($navGroups as [$group, $items]): ?>
        <?php if ($group !== ''): ?><div class="nav-section"><?= e($group) ?></div><?php endif; ?>
        <?php foreach ($items as [$href, $label, $ico]): ?>
          <a href="<?= $href ?>" class="nav-link<?= $href === $activeHref ? ' active' : '' ?>"<?= $href === $activeHref ? ' aria-current="page"' : '' ?>><?= icon($ico) ?><span><?= e($label) ?></span></a>
        <?php endforeach; ?>
      <?php endforeach; ?>
    </nav>
    <div class="sidebar-foot">
      <span class="dot dot-ok"></span> <?= e(config('app.company', 'WILDYE LIMITED')) ?>
    </div>
  </aside>

  <div class="main">
    <header class="topbar">
      <button class="icon-btn mobile-only" data-toggle-sidebar aria-label="Menu"><?= icon('menu') ?></button>
      <h1 class="page-title"><?= e($title) ?></h1>
      <div class="topbar-actions">
        <button class="icon-btn" data-theme-toggle aria-label="Toggle theme"><?= icon('moon') ?></button>
        <a class="user-chip" href="/account">
          <span class="avatar"><?= e(strtoupper(mb_substr($user['name'] ?? '?', 0, 1))) ?></span>
          <span class="user-meta"><strong><?= e($user['name'] ?? '') ?></strong><small><?= e($user['role'] ?? '') ?></small></span>
        </a>
        <form method="post" action="/logout"><?= csrf_field() ?><button class="icon-btn" aria-label="Sign out" title="Sign out"><?= icon('logout') ?></button></form>
      </div>
    </header>

    <main class="content">
      <div class="alert alert-info biometric-nudge" data-biometric-nudge hidden>
        <span class="grow"><strong>Sign in with <span data-biometric-label>a passkey</span> on this device.</strong> Faster than a password and code, and it can't be phished.</span>
        <a class="btn btn-sm btn-primary" href="/account#passkeys">Set it up</a>
        <button type="button" class="icon-btn" data-dismiss-nudge aria-label="Not now" title="Not now">×</button>
      </div>
      <?php if (\ManageHost\Core\Auth::viewOnly()): ?>
        <div class="alert alert-info" role="status"><strong>View only.</strong> You can see everything about your sites here; WILDYE makes any changes. Contact us if something needs doing.</div>
      <?php endif; ?>
      <?php if (($user['role'] ?? '') === 'customer' && !empty($user['billing_past_due_since']) && !str_starts_with($currentPath, '/billing')): ?>
        <div class="alert alert-error" role="status"><strong>A payment has failed.</strong> Your sites keep running. <a class="link" href="/billing">Pay or update your payment details</a>.</div>
      <?php endif; ?>
      <?php if (!empty($user['password_breached_at']) && !str_starts_with($currentPath, '/account')): ?>
        <div class="alert alert-error" role="status"><strong>Your password has appeared in a known data breach.</strong> Attackers try these first. <a class="link" href="/account">Change it now</a>.</div>
      <?php elseif (!empty($user['password_breached_at'])): ?>
        <div class="alert alert-error" role="status"><strong>Your password has appeared in a known data breach.</strong> Choose a new one below (it's checked against breaches too).</div>
      <?php endif; ?>
      <?php foreach ($flash as $f): ?>
        <div class="alert alert-<?= e($f['type']) ?>" role="status"><?= e($f['message']) ?></div>
      <?php endforeach; ?>
      <?php if (!empty($errors) && isset($errors['site'])): ?>
        <div class="alert alert-error"><?= e($errors['site']) ?></div>
      <?php endif; ?>
      <?= $content ?>
      <?php require __DIR__ . '/../partials/legal-links.php'; ?>
    </main>
  </div>
</div>
<nav class="tabbar" aria-label="Quick">
  <?php foreach ($tabs as [$href, $label, $ico]): ?>
    <a href="<?= $href ?>"<?= $href === $activeHref ? ' aria-current="page"' : '' ?>><?= icon($ico, 22) ?><span><?= e($label) ?></span></a>
  <?php endforeach; ?>
  <button type="button" data-toggle-sidebar><?= icon('more', 22) ?><span>More</span></button>
</nav>
<dialog class="palette" data-palette aria-label="Search the panel">
  <div class="palette-box">
    <label class="palette-field"><?= icon('search', 18) ?><input type="search" placeholder="Go to…" autocomplete="off" spellcheck="false" data-palette-input aria-controls="palette-list"></label>
    <ul class="palette-list" id="palette-list" role="listbox" data-palette-list>
      <?php foreach ($navGroups as [$group, $items]): ?>
        <?php foreach ($items as [$href, $label, $ico]): ?>
          <li role="option"><a href="<?= $href ?>" data-palette-item><?= icon($ico, 16) ?><span><?= e($label) ?></span><small><?= e($group === '' ? 'Overview' : $group) ?></small></a></li>
        <?php endforeach; ?>
      <?php endforeach; ?>
      <li role="option"><a href="/account" data-palette-item><?= icon('user', 16) ?><span>Your account</span><small>Passkeys, password, alerts</small></a></li>
    </ul>
    <p class="palette-empty muted small" data-palette-empty hidden>Nothing matches. Sites are on the <a class="link" href="/sites">Sites</a> page.</p>
  </div>
</dialog>
</body>
</html>
