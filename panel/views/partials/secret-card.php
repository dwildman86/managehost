<?php /** @var array{title: string, user: string, password: string} $secret @var string $note */ ?>
<section class="card secret-card" id="secret" tabindex="-1">
  <header class="card-head"><h3><?= icon('key') ?> <?= e($secret['title']) ?></h3></header>
  <p class="muted"><?= e($note) ?> It isn't stored and won't be shown again; this page won't refresh until you say you've saved it.</p>
  <dl class="kv kv-wide">
    <dt>Username</dt>
    <dd class="inline-form"><code class="copyable" data-copy="<?= e($secret['user']) ?>"><?= e($secret['user']) ?></code> <button type="button" class="btn btn-sm" data-copy="<?= e($secret['user']) ?>" data-copy-label>Copy</button></dd>
    <dt>Password</dt>
    <dd class="inline-form"><code class="copyable secret" data-copy="<?= e($secret['password']) ?>"><?= e($secret['password']) ?></code> <button type="button" class="btn btn-sm btn-primary" data-copy="<?= e($secret['password']) ?>" data-copy-label>Copy password</button></dd>
  </dl>
  <div class="mt"><button type="button" class="btn btn-sm" data-secret-done>I've saved it</button></div>
</section>
