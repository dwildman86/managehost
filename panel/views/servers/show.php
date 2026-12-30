<?php /** @var array $server @var string $range @var array $m @var array $sites @var array $runs @var array $customers @var bool $busy @var ?array $email @var array $user @var array $errors @var array $old */
use ManageHost\Core\Chart;
$id = (int) $server['id'];
$days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
$isEmail = ($server['kind'] ?? 'web') === 'email';
$isEdge = ($server['kind'] ?? 'web') === 'edge';
$isWeb = $isWeb && !$isEdge;
$ranges = ['1h' => 'Last hour', '24h' => '24 hours', '7d' => '7 days', '30d' => '30 days'];
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= icon($isEmail ? 'mail' : 'server') ?></span>
    <div>
      <h2><?= e($server['name']) ?> <?= status_badge($server['status'] === 'offline' ? 'failed' : ($server['status'] === 'pending' ? 'pending' : 'active'), ucfirst($server['status'])) ?></h2>
      <p class="muted"><?= $isEdge ? 'WILDYE edge server (managed from Edge)' : ($isEmail ? 'API email server (GhostParse)' : ($server['role'] === 'control' ? 'Control plane' : ($server['customer'] ? 'Belongs to ' . e($server['customer']) : 'Shared node'))) ?> · <?= e($server['os_release'] ?: 'OS unknown') ?><?= $server['kernel'] ? ' · kernel ' . e($server['kernel']) : '' ?></p>
    </div>
  </div>
  <div class="site-actions">
    <a class="btn btn-sm" href="/servers/<?= $id ?>/logs"><?= icon('list', 15) ?> Logs</a>
    <form method="post" action="/servers/<?= $id ?>/check"><?= csrf_field() ?><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>><?= icon('refresh', 15) ?> Check for updates</button></form>
    <?php if ($server['role'] === 'node' && $isWeb && empty($server['isolated_at'])): ?>
    <form method="post" action="/servers/<?= $id ?>/isolate" data-confirm="Isolate <?= e($server['name']) ?>? It can no longer connect anywhere but the control server, sites that have other servers stop being sent here, deploys to its sites stop, and in two minutes its control database account is locked. Use this when you think someone has got into it."><?= csrf_field() ?><button class="btn btn-sm" title="Contain a break-in"><?= icon('lock', 15) ?> Isolate</button></form>
    <?php endif; ?>
  </div>
</section>
<?php if (!empty($server['isolated_at'])): ?>
<div class="alert alert-error" id="isolated">
  <strong>This server is isolated</strong> (since <?= e($server['isolated_at']) ?> UTC): <?= e((string) $server['isolated_reason']) ?>.
  It can connect only to the control server; sites with other servers aren't sent here; deploys and console commands for its sites are refused.
  <?= $server['isolated_locked_at'] ? 'Its control database account has been locked since ' . e($server['isolated_locked_at']) . ' UTC, so it can no longer read or report anything.' : 'Its control database account will be locked shortly.' ?>
  Sites placed only here still answer visitors: freeze them if they're affected. The steps are in docs/INCIDENT-RESPONSE.md.
  <form method="post" action="/servers/<?= $id ?>/release" class="inline" data-confirm="Release <?= e($server['name']) ?>? Do this only once it's been rebuilt or you're sure it's clean."><?= csrf_field() ?><button class="btn btn-sm">Release</button></form>
</div>
<?php endif; ?>
<?php if ($busy): ?><div class="alert alert-info" data-autorefresh="5000">Patching or checking is in progress…</div><?php endif; ?>

<?php if ($server['role'] === 'node' && !$server['public_key']): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('key') ?> Approve this server</h3></header>
  <p class="muted">After running the installer with its join bundle, the new server prints a public key. Paste it here: the platform then seals certificates, deploy keys and environment files to that key only.</p>
  <form method="post" action="/servers/<?= $id ?>/approve" class="inline-form">
    <?= csrf_field() ?>
    <input name="public_key" placeholder="Base64 public key" spellcheck="false" autocomplete="off" class="textarea-code min-w-420">
    <button class="btn btn-primary btn-sm">Approve</button>
  </form>
  <?= field_error($errors, 'public_key') ?>
</section>
<?php endif; ?>

<?php if ($isEmail && $email !== null) { require __DIR__ . '/_email.php'; } ?>

<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">Load (1 min)</div><div class="stat-value"><?= $server['load1'] !== null ? e($server['load1']) : '—' ?></div><div class="stat-sub"><?= (int) $server['cpu_count'] ?> CPU core(s)</div></div>
  <div class="stat-tile"><div class="stat-label">Memory</div><div class="stat-value"><?= $server['mem_total_mb'] ? e(format_bytes((int) $server['mem_used_mb'] * 1048576)) : '—' ?></div><div class="stat-sub">of <?= $server['mem_total_mb'] ? e(format_bytes((int) $server['mem_total_mb'] * 1048576)) : '—' ?></div></div>
  <div class="stat-tile"><div class="stat-label">Disk</div><div class="stat-value"><?= $server['disk_total_gb'] ? e($server['disk_used_gb']) . ' GB' : '—' ?></div><div class="stat-sub">of <?= e($server['disk_total_gb'] ?: '—') ?> GB</div></div>
  <div class="stat-tile"><div class="stat-label">Updates</div><div class="stat-value"><?= $server['updates_checked_at'] ? (int) $server['pending_updates'] : '—' ?></div><div class="stat-sub"><?= (int) $server['security_updates'] ?> security<?= (int) $server['reboot_required'] ? ' · reboot required' : '' ?></div></div>
  <div class="stat-tile"><div class="stat-label">Last seen</div><div class="stat-value stat-value-sm"><?= $server['last_seen_at'] ? e(time_ago($server['last_seen_at'])) : 'never' ?></div><div class="stat-sub"><?= $server['agent_version'] ? 'agent v' . e($server['agent_version']) : '' ?></div></div>
</div>

<div class="toolbar">
  <div class="segmented" role="tablist" aria-label="Time range">
    <?php foreach ($ranges as $k => $label): ?><a href="?range=<?= $k ?>" class="seg-link<?= $k === $range ? ' is-on' : '' ?>"><span><?= e($label) ?></span></a><?php endforeach; ?>
  </div>
</div>
<div class="charts-grid">
  <section class="card"><?= Chart::line($m['times'], [['name' => 'CPU', 'values' => $m['cpu']]], ['title' => 'CPU', 'unit' => '%', 'decimals' => 1]) ?></section>
  <section class="card"><?= Chart::line($m['times'], [['name' => 'Load', 'values' => $m['load']]], ['title' => 'Load average (1 min)', 'decimals' => 2]) ?></section>
  <section class="card"><?= Chart::line($m['times'], [['name' => 'Memory', 'values' => $m['mem']]], ['title' => 'Memory in use', 'unit' => ' MB']) ?></section>
  <section class="card"><?= Chart::line($m['times'], [['name' => 'Disk', 'values' => $m['disk']]], ['title' => 'Disk used', 'unit' => ' GB', 'decimals' => 1]) ?></section>
</div>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('shield') ?> Patching</h3></header>
    <form method="post" action="/servers/<?= $id ?>/settings" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Automatic updates</span>
        <select name="auto_patch">
          <?php foreach (['security' => 'Security updates only (recommended)', 'all' => 'All updates', 'off' => 'Off – I patch manually'] as $k => $l): ?><option value="<?= $k ?>" <?= $server['auto_patch'] === $k ? 'selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?>
        </select></label>
      <div class="grid-2 tight">
        <label class="field"><span>Window (UTC)</span>
          <select name="patch_day"><?php foreach ($days as $i => $d): ?><option value="<?= $i ?>" <?= (int) $server['patch_day'] === $i ? 'selected' : '' ?>><?= $d ?></option><?php endforeach; ?></select></label>
        <label class="field"><span>&nbsp;</span>
          <select name="patch_hour"><?php for ($h = 0; $h < 24; $h++): ?><option value="<?= $h ?>" <?= (int) $server['patch_hour'] === $h ? 'selected' : '' ?>><?= sprintf('%02d:00', $h) ?></option><?php endfor; ?></select></label>
      </div>
      <label class="check"><input type="checkbox" name="auto_reboot" value="1" <?= (int) $server['auto_reboot'] ? 'checked' : '' ?>> <span>Reboot when an update requires it (kernel, libc)</span></label>
      <?php if ($isWeb): ?>
      <label class="field"><span>Network storage mount point</span>
        <input name="shared_storage_path" value="<?= e($old['shared_storage_path'] ?? (string) $server['shared_storage_path']) ?>" placeholder="/mnt/managehost-files" spellcheck="false">
        <small class="hint"><?= $server['shared_storage_path'] ? ((int) $server['shared_storage_ok'] === 1 ? '<span class="badge badge-success">Mounted</span> ' : '<span class="badge badge-danger">Not mounted</span> ') : '' ?>Where the shared NFS volume (e.g. Krystal File Storage) is mounted: <code>sudo mh storage mount --source=&lt;server:/export&gt;</code> on the server.</small>
        <?= field_error($errors, 'shared_storage_path') ?></label>
      <label class="check"><input type="checkbox" name="shared_host" value="1" <?= (int) $server['shared_host'] ? 'checked' : '' ?>> <span>New sites can go here – a shared host; new sites go to the shared host with the most room</span></label>
      <?php endif; ?>
      <?php if ($server['role'] === 'node' && $isWeb): ?>
      <label class="check"><input type="checkbox" name="autoscale_pool" value="1" <?= (int) $server['autoscale_pool'] ? 'checked' : '' ?>> <span>In the autoscaling pool – busy sites may grow onto this server</span></label>
      <label class="field"><span>Belongs to</span>
        <select name="user_id"><option value="">Nobody – shared node</option>
          <?php foreach ($customers as $c): ?><option value="<?= (int) $c['id'] ?>" <?= (int) $server['user_id'] === (int) $c['id'] ? 'selected' : '' ?>><?= e($c['company'] ?: $c['name']) ?></option><?php endforeach; ?>
        </select><small class="hint">New sites for this customer go here by default; other customers' sites can't be placed on it.</small></label>
      <?php endif; ?>
      <div><button class="btn btn-sm">Save</button></div>
    </form>
    <div class="danger-row mt">
      <form method="post" action="/servers/<?= $id ?>/patch" data-confirm="Install security updates on <?= e($server['name']) ?> now?"><?= csrf_field() ?><input type="hidden" name="mode" value="security"><input type="hidden" name="reboot" value="<?= (int) $server['auto_reboot'] ?>"><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Install security updates</button></form>
      <form method="post" action="/servers/<?= $id ?>/patch" data-confirm="Install all updates on <?= e($server['name']) ?> now?"><?= csrf_field() ?><input type="hidden" name="mode" value="all"><input type="hidden" name="reboot" value="<?= (int) $server['auto_reboot'] ?>"><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Install all updates</button></form>
    </div>
    <?php if ($isEmail): ?>
    <p class="hint">Mail keeps arriving while packages install: senders retry anything refused for a moment. A reboot takes inbound mail and the API away for a minute or two, so it's off by default here: reboot in a quiet hour with <em>Install all updates</em> once the box above is ticked.</p>
    <?php else: ?>
    <p class="hint">Sites also served by another server are taken out of rotation first and return once this server is patched (and back from any reboot). Single-server sites stay online; services restart briefly.</p>
    <?php endif; ?>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('activity') ?> Patch history</h3></header>
    <?php if (!$runs): ?><p class="muted">No patch runs yet.</p><?php else: ?>
      <ul class="list">
        <?php foreach ($runs as $r): ?>
          <li class="list-row"><span class="grow"><strong><?= $r['mode'] === 'all' ? 'All updates' : 'Security updates' ?></strong>
            <small class="muted"><?= e(time_ago($r['started_at'])) ?> · <?= $r['trigger_type'] === 'schedule' ? 'scheduled' : e($r['user_name'] ?? 'manual') ?> · <?= (int) $r['package_count'] ?> package(s)<?= (int) $r['rebooted'] ? ' · rebooted' : '' ?><?= $r['error'] ? ' · ' . e($r['error']) : '' ?></small></span>
            <?= status_badge(in_array($r['status'], ['draining', 'waiting'], true) ? 'running' : $r['status'], ucfirst($r['status'])) ?></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
  </section>
</div>

<?php if ($isWeb): ?>
<section class="card" id="sites">
  <header class="card-head"><h3><?= icon('globe') ?> Sites on this server</h3></header>
  <?php if (!$sites): ?><p class="muted">No sites yet.</p><?php else: ?>
    <ul class="list">
      <?php foreach ($sites as $s): ?>
        <li class="list-row"><span class="grow"><a class="link" href="/sites/<?= (int) $s['id'] ?>"><?= e($s['domain']) ?></a>
          <small class="muted"><?= (int) $s['servers'] > 1 ? 'highly available · ' . (int) $s['servers'] . ' servers' : 'this server only' ?><?= $s['release_id'] ? ' · release ' . e($s['release_id']) : '' ?></small></span>
          <?= (int) $s['in_rotation'] ? status_badge($s['placement_status']) : status_badge('pending', ['warm' => 'Warm standby', 'warming' => 'Preparing warm standby'][$s['rotation_hold']] ?? ('Out of rotation' . ($s['rotation_hold'] ? " ({$s['rotation_hold']})" : ''))) ?></li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
</section>
<?php endif; ?>
