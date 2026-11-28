<?php /** @var array $zone @var array $records @var ?string $error @var array $nameServers @var array $types @var array $managedIds @var array $errors @var array $old */
$short = static function (string $name) use ($zone): string {
    return $name === $zone['name'] ? '@' : (string) preg_replace('/\.' . preg_quote($zone['name'], '/') . '$/', '', $name);
};
?>
<section class="card zone-head">
  <div>
    <h2><?= e($zone['name']) ?> <?= status_badge($zone['status']) ?></h2>
    <p class="muted">Nameservers: <?php foreach ($nameServers as $ns): ?><code class="copyable" data-copy="<?= e($ns) ?>"><?= e($ns) ?></code> <?php endforeach; ?></p>
  </div>
  <div class="site-actions">
    <form method="post" action="/dns/<?= (int) $zone['id'] ?>/refresh"><?= csrf_field() ?><button class="btn"><?= icon('refresh') ?> Check status</button></form>
    <form method="post" action="/dns/<?= (int) $zone['id'] ?>/purge" data-confirm="Purge everything from Cloudflare's cache for <?= e($zone['name']) ?>?"><?= csrf_field() ?><button class="btn"><?= icon('zap') ?> Purge cache</button></form>
  </div>
</section>

<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<section class="card">
  <header class="card-head"><h3>Add record</h3></header>
  <form method="post" action="/dns/<?= (int) $zone['id'] ?>/records" class="record-form" data-record-form>
    <?= csrf_field() ?>
    <label class="field"><span>Type</span>
      <select name="type" data-record-type>
        <?php foreach ($types as $t): ?><option <?= ($old['type'] ?? 'A') === $t ? 'selected' : '' ?>><?= $t ?></option><?php endforeach; ?>
      </select>
    </label>
    <label class="field"><span>Name</span><input name="name" value="<?= e($old['name'] ?? '') ?>" placeholder="@ or www" required><?= field_error($errors, 'name') ?></label>
    <label class="field grow"><span>Content</span><input name="content" value="<?= e($old['content'] ?? '') ?>" placeholder="IPv4 address" data-record-content required><?= field_error($errors, 'content') ?></label>
    <label class="field" data-only="MX"><span>Priority</span><input name="priority" type="number" min="0" max="65535" value="<?= e($old['priority'] ?? '10') ?>"><?= field_error($errors, 'priority') ?></label>
    <label class="field"><span>TTL</span>
      <select name="ttl"><option value="1">Auto</option><option value="300">5 min</option><option value="3600">1 hour</option><option value="86400">1 day</option></select>
    </label>
    <label class="check proxied" data-only="A AAAA CNAME"><input type="checkbox" name="proxied" value="1" checked><span class="cf-toggle">Proxied</span></label>
    <button class="btn btn-primary"><?= icon('plus') ?> Add</button>
  </form>
</section>

<section class="card flush">
  <div class="toolbar pad"><input type="search" class="search" placeholder="Filter records…" data-filter="#records-table"></div>
  <div class="table-wrap">
  <table class="table" id="records-table">
    <thead><tr><th>Type</th><th>Name</th><th>Content</th><th>Proxy</th><th>TTL</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($records as $r): $managed = in_array($r['id'], $managedIds, true); ?>
      <tr>
        <td><span class="chip mono"><?= e($r['type']) ?></span></td>
        <td class="mono"><?= e($short($r['name'])) ?><?= $managed ? ' <span class="chip chip-ok" title="Points a hosted site at this server">site</span>' : '' ?></td>
        <td class="mono small truncate" title="<?= e($r['content'] ?? '') ?>"><?= isset($r['priority']) && $r['type'] === 'MX' ? '<span class="muted">' . (int) $r['priority'] . '</span> ' : '' ?><?= e($r['content'] ?? '') ?></td>
        <td>
          <?php if (!empty($r['proxiable'])): ?>
            <form method="post" action="/dns/<?= (int) $zone['id'] ?>/records/<?= e($r['id']) ?>/proxy">
              <?= csrf_field() ?><input type="hidden" name="proxied" value="<?= $r['proxied'] ? '0' : '1' ?>">
              <button class="proxy-pill <?= $r['proxied'] ? 'on' : '' ?>" title="Toggle Cloudflare proxy"><?= icon('cloud', 14) ?> <?= $r['proxied'] ? 'Proxied' : 'DNS only' ?></button>
            </form>
          <?php else: ?><span class="muted small">DNS only</span><?php endif; ?>
        </td>
        <td class="muted small"><?= (int) $r['ttl'] === 1 ? 'Auto' : (int) $r['ttl'] . 's' ?></td>
        <td class="right">
          <form method="post" action="/dns/<?= (int) $zone['id'] ?>/records/<?= e($r['id']) ?>/delete" data-confirm="<?= $managed ? 'This record serves a hosted site. Delete it anyway?' : 'Delete this ' . e($r['type']) . ' record?' ?>">
            <?= csrf_field() ?><?php if ($managed): ?><input type="hidden" name="force" value="1"><?php endif; ?>
            <button class="icon-btn danger" aria-label="Delete"><?= icon('trash', 16) ?></button>
          </form>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$records && !$error): ?><tr><td colspan="6" class="muted center">No records.</td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
</section>
