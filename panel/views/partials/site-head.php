<?php /** @var array $site @var string $subtitle @var string $actions */ ?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= e(strtoupper($site['domain'][0])) ?></span>
    <div>
      <h2><?= e($site['domain']) ?> <?= status_badge($site['status']) ?><?= ($site['environment'] ?? '') === 'staging' ? ' <span class="chip">staging</span>' : '' ?><?= ($site['environment'] ?? '') === 'restore_test' ? ' <span class="chip">restore test</span>' : '' ?></h2>
      <p class="muted"><?= $subtitle ?? '' ?></p>
    </div>
  </div>
  <div class="site-actions"><?= $actions ?? '' ?></div>
</section>
