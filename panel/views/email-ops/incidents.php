<?php
/** @var array $status @var array $old @var array $errors */
$components = $status['components'] ?? [];
$statuses = $status['statuses'] ?? ['investigating', 'identified', 'monitoring', 'resolved'];
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/incidents']) ?>
<?= field_error($errors, 'ops') ?>
<section class="card">
  <header class="card-head"><h3><?= icon('zap') ?> Post an incident</h3></header>
  <p class="small muted">Shown on GhostParse's public status page until it's resolved.</p>
  <form method="post" action="/admin/email/incidents" class="stack">
    <?= csrf_field() ?>
    <div class="grid-2 tight">
      <label class="field"><span>Title</span><input name="title" value="<?= e($old['title'] ?? '') ?>" maxlength="200" required><?= field_error($errors, 'title') ?></label>
      <label class="field"><span>Impact</span><select name="impact"><?php foreach (['minor' => 'Minor', 'major' => 'Major', 'maintenance' => 'Planned maintenance'] as $k => $label): ?><option value="<?= $k ?>" <?= ($old['impact'] ?? '') === $k ? 'selected' : '' ?>><?= $label ?></option><?php endforeach; ?></select></label>
    </div>
    <fieldset class="field"><span>Affects</span><?php foreach ($components as $k => $label): ?><label class="check"><input type="checkbox" name="components[]" value="<?= e((string) $k) ?>"> <?= e((string) $label) ?></label><?php endforeach; ?></fieldset>
    <label class="field"><span>What's happening</span><textarea name="message" rows="3" maxlength="4000" required><?= e($old['message'] ?? '') ?></textarea></label>
    <div><button class="btn btn-primary">Post</button></div>
  </form>
</section>
<?php foreach ($status['incidents'] ?? [] as $i): ?>
  <section class="card">
    <header class="card-head"><h3><?= e($i['title']) ?></h3><?= status_badge($i['status'] === 'resolved' ? 'active' : ($i['impact'] === 'major' ? 'failed' : 'suspended'), ucfirst((string) $i['status'])) ?></header>
    <p class="small muted"><?= e(ucfirst((string) $i['impact'])) ?> · <?= e(implode(', ', array_map(fn ($c) => (string) ($components[$c] ?? $c), (array) $i['components']))) ?> · opened <?= e(date('j M Y H:i', strtotime((string) $i['created_at']))) ?> UTC</p>
    <ul class="list"><?php foreach ($i['updates'] ?? [] as $u): ?><li class="list-row small"><strong><?= e(ucfirst((string) $u['status'])) ?></strong>&nbsp;<?= e(date('j M H:i', strtotime((string) $u['created_at']))) ?>: <?= e((string) $u['body']) ?></li><?php endforeach; ?></ul>
    <?php if ($i['status'] !== 'resolved'): ?>
      <form method="post" action="/admin/email/incidents/<?= e($i['id']) ?>" class="stack">
        <?= csrf_field() ?>
        <div class="grid-2 tight">
          <label class="field"><span>Now</span><select name="status"><?php foreach ($statuses as $s): ?><option value="<?= e($s) ?>" <?= $s === $i['status'] ? 'selected' : '' ?>><?= e(ucfirst($s)) ?></option><?php endforeach; ?></select></label>
          <label class="field"><span>Update</span><input name="message" maxlength="4000" required><?= field_error($errors, 'update_' . $i['id']) ?></label>
        </div>
        <div><button class="btn btn-sm">Post update</button></div>
      </form>
    <?php endif; ?>
  </section>
<?php endforeach; ?>
