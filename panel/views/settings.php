<?php /** @var array $settings */ ?>
<div class="narrow-wide">
<section class="card">
  <header class="card-head"><h3><?= icon('server') ?> Server configuration</h3>
    <form method="post" action="/settings/verify"><?= csrf_field() ?><button class="btn btn-sm"><?= icon('cloud') ?> Test Cloudflare token</button></form>
  </header>
  <dl class="kv kv-wide">
    <?php foreach ($settings as $k => $v): ?><dt><?= e($k) ?></dt><dd><?= e($v) ?></dd><?php endforeach; ?>
  </dl>
  <p class="hint">Edit <code>/etc/managehost/config.php</code> on the server to change these, then run <code>systemctl restart managehost-worker</code>.</p>
</section>
</div>
