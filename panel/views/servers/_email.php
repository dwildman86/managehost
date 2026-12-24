<?php
/** The API email server (GhostParse) part of a server's page. @var array $server @var array $email @var int $id @var array $errors */
use ManageHost\Email\EmailAgent;

$st = $email['status'];
$fresh = $st !== null && isset($st['at']) && strtotime($st['at'] . ' UTC') > time() - 600;
$health = $st['health'] ?? null;
$services = (array) ($st['services'] ?? []);
$firewall = (array) ($st['firewall'] ?? []);
$mysql = $st['mysql'] ?? null;
$queue = $st['queue'] ?? null;
$jails = $st['fail2ban'] ?? null;
$labels = ['emailparser' => 'GhostParse', 'nginx' => 'Nginx', 'mysql' => 'MySQL', 'postfix' => 'Postfix', 'fail2ban' => 'fail2ban', 'ufw' => 'Firewall (ufw)', 'rspamd' => 'Rspamd', 'clamav-daemon' => 'ClamAV', 'clamav-freshclam' => 'ClamAV updates', 'ghostparse-turn' => 'Meetings relay', 'ghostparse-sfu' => 'Media server', 'ghostparse-voice' => 'Voice gateway', 'chrony' => 'Time sync', 'auditd' => 'Audit'];
$runBadge = ['queued' => 'pending', 'running' => 'running', 'done' => 'active', 'failed' => 'failed', 'rolled_back' => 'failed'];
$runLabel = ['queued' => 'Queued', 'running' => 'Installing', 'done' => 'Installed', 'failed' => 'Failed', 'rolled_back' => 'Rolled back'];
?>
<?php if ($email['busy']): ?><div class="alert alert-info" data-autorefresh="5000">A GhostParse release is being installed…</div><?php endif; ?>
<?php if (!$fresh && $server['public_key']): ?>
<div class="alert alert-warning">No report from the email agent <?= $st !== null ? 'since ' . e(time_ago((string) $st['at'])) : 'yet' ?>. On the server: <code>systemctl status managehost-email-agent</code>.</div>
<?php endif; ?>

<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">GhostParse</div>
    <div class="stat-value stat-value-sm"><?= $health === null ? '—' : ($health['ok'] ? status_badge('active', 'Healthy') : status_badge('failed', 'Not answering')) ?></div>
    <div class="stat-sub"><?= $health !== null && isset($health['ms']) ? (int) $health['ms'] . ' ms' : (isset($health['code']) && $health['code'] ? 'HTTP ' . (int) $health['code'] : '') ?></div></div>
  <div class="stat-tile"><div class="stat-label">Release</div>
    <div class="stat-value stat-value-sm"><?= e($st['release']['version'] ?? $st['release']['revision'] ?? '—') ?></div>
    <div class="stat-sub"><?= isset($st['release']['built']) ? 'built ' . e($st['release']['built']) : (isset($st['release']['revision']) ? e($st['release']['revision']) : '') ?></div></div>
  <div class="stat-tile"><div class="stat-label">Mail queue</div>
    <div class="stat-value"><?= $queue === null ? '—' : (int) $queue['total'] ?></div>
    <div class="stat-sub"><?= $queue === null ? 'Postfix not reporting' : (int) $queue['deferred'] . ' deferred' ?></div></div>
  <div class="stat-tile"><div class="stat-label">MySQL</div>
    <div class="stat-value stat-value-sm"><?= $mysql === null ? '—' : ($mysql['ok'] ? status_badge('active', 'Up') : status_badge('failed', 'Down')) ?></div>
    <div class="stat-sub"><?= isset($mysql['size_mb']) ? e(format_bytes((int) $mysql['size_mb'] * 1048576)) . ' of data' : '' ?><?= isset($mysql['threads']) ? ' · ' . (int) $mysql['threads'] . ' connections' : '' ?></div></div>
  <div class="stat-tile"><div class="stat-label">Firewall</div>
    <div class="stat-value stat-value-sm"><?= ($firewall['active'] ?? null) === null ? '—' : ($firewall['active'] ? status_badge('active', 'On') : status_badge('failed', 'Off')) ?></div>
    <div class="stat-sub"><?= is_array($jails) ? array_sum($jails) . ' address(es) banned' : '' ?></div></div>
</div>

<div class="grid-2">
  <section class="card" id="services">
    <header class="card-head"><h3><?= icon('activity') ?> Services</h3>
      <form method="post" action="/servers/<?= $id ?>/email/check"><?= csrf_field() ?><button class="btn btn-sm"><?= icon('refresh', 15) ?> Check now</button></form></header>
    <?php if ($services === []): ?><p class="muted">Waiting for the agent's first report.</p><?php else: ?>
      <ul class="list">
        <?php foreach ($services as $unit => $state): ?>
          <li class="list-row"><span class="grow"><strong><?= e($labels[$unit] ?? $unit) ?></strong> <small class="muted mono"><?= e($unit) ?></small></span>
            <?= status_badge($state === 'active' ? 'active' : ($state === 'failed' ? 'failed' : 'pending'), ucfirst((string) $state)) ?>
            <?php if (in_array($unit, EmailAgent::RESTARTABLE, true)): ?>
              <form method="post" action="/servers/<?= $id ?>/email/restart" data-confirm="Restart <?= e($labels[$unit] ?? $unit) ?> on <?= e($server['name']) ?>?<?= in_array($unit, ['emailparser', 'postfix', 'nginx'], true) ? ' Mail and the API pause for a few seconds; senders retry.' : '' ?>"><?= csrf_field() ?><input type="hidden" name="service" value="<?= e($unit) ?>"><button class="btn btn-sm btn-ghost">Restart</button></form>
            <?php endif; ?></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
    <?php if (isset($st['nginx'])): ?>
      <div class="list-row mt"><span class="grow"><strong>Nginx configuration</strong> <small class="muted"><?= $st['nginx']['config_ok'] ? 'passes nginx -t' : e((string) $st['nginx']['detail']) ?></small></span>
        <?= $st['nginx']['config_ok'] ? status_badge('active', 'Valid') : status_badge('failed', 'Error') ?>
        <form method="post" action="/servers/<?= $id ?>/email/nginx-reload"><?= csrf_field() ?><button class="btn btn-sm btn-ghost" <?= $st['nginx']['config_ok'] ? '' : 'disabled' ?>>Reload</button></form></div>
    <?php endif; ?>
    <?php foreach ($email['jobs'] as $j): $p = json_decode((string) $j['payload'], true) ?: []; ?>
      <p class="small muted"><?= $j['type'] === 'email.nginx_reload' ? 'Nginx reload' : 'Restart of ' . e((string) ($p['service'] ?? '')) ?> · <?= e(time_ago((string) $j['created_at'])) ?> · <a class="link" href="/jobs/<?= (int) $j['id'] ?>"><?= e($j['status']) ?></a></p>
    <?php endforeach; ?>
    <p class="hint">Checked every minute<?= $st !== null ? ', last ' . e(time_ago((string) $st['at'])) : '' ?>. GhostParse's own installer manages these services' settings; the panel watches them, restarts them and alerts you when one stops.</p>
  </section>

  <section class="card" id="release">
    <header class="card-head"><h3><?= icon('upload') ?> GhostParse releases</h3></header>
    <p class="muted">Upload a package made by <code>sh deploy/package.sh</code>, then install it here. The server checks it against its checksum, backs up the code it replaces, installs it with the package's own updater and rolls back by itself if GhostParse isn't healthy within two minutes. Mail keeps arriving while it restarts (senders retry).</p>
    <form class="stack" data-release-upload data-chunk="<?= ManageHost\Email\EmailServers::CHUNK ?>">
      <label class="field"><span>Package</span><input type="file" name="file" accept=".gz,.tar.gz,application/gzip" required></label>
      <label class="field"><span>Checksum <small class="muted">(from its .sha256 file — recommended)</small></span><input name="sha256" placeholder="64 hex characters" spellcheck="false" autocomplete="off" class="mono"></label>
      <div><button class="btn btn-sm"><?= icon('upload', 15) ?> Upload</button></div>
      <div class="bar" hidden data-release-bar><span></span></div>
      <p class="small muted" data-release-note hidden></p>
    </form>
    <?= field_error($errors, 'release') ?><?= field_error($errors, 'file') ?><?= field_error($errors, 'sha256') ?>
    <?php if ($email['releases']): ?>
      <ul class="list mt">
        <?php foreach ($email['releases'] as $r): ?>
          <li class="list-row"><span class="grow"><strong class="mono small"><?= e($r['name']) ?></strong>
            <small class="muted"><?= e(format_bytes((int) $r['size_bytes'])) ?> · <?= e(time_ago((string) $r['created_at'])) ?><?= $r['user_name'] ? ' · ' . e((string) $r['user_name']) : '' ?> · <span class="mono" title="<?= e((string) $r['sha256']) ?>">sha256 <?= e(substr((string) $r['sha256'], 0, 12)) ?>…</span></small></span>
            <form method="post" action="/servers/<?= $id ?>/email/install" data-confirm="Install <?= e($r['name']) ?> on <?= e($server['name']) ?>? GhostParse restarts once; if it isn't healthy afterwards, the current code goes back."><?= csrf_field() ?><input type="hidden" name="release_id" value="<?= (int) $r['id'] ?>"><button class="btn btn-sm btn-primary" <?= $email['busy'] || !$server['public_key'] ? 'disabled' : '' ?>>Install</button></form></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
    <?php if ($email['runs']): ?>
      <h4 class="mt">History</h4>
      <ul class="list">
        <?php foreach ($email['runs'] as $r): ?>
          <li class="list-row"><span class="grow"><strong class="small mono"><?= e((string) ($r['release_name'] ?? 'release #' . $r['release_id'])) ?></strong>
            <small class="muted"><?= e(time_ago((string) $r['created_at'])) ?><?= $r['user_name'] ? ' · ' . e((string) $r['user_name']) : '' ?><?= $r['from_version'] ? ' · from ' . e((string) $r['from_version']) : '' ?><?= $r['to_version'] ? ' → ' . e((string) $r['to_version']) : '' ?></small>
            <?php if ($r['output']): ?><details class="small"><summary>Output</summary><pre class="log"><?= e((string) $r['output']) ?></pre></details><?php endif; ?></span>
            <?= status_badge($runBadge[$r['status']] ?? 'pending', $runLabel[$r['status']] ?? $r['status']) ?></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
  </section>
</div>

<?php if (!empty($firewall['rules']) || is_array($jails)): ?>
<section class="card" id="firewall">
  <header class="card-head"><h3><?= icon('shield') ?> Firewall</h3></header>
  <div class="grid-2">
    <div>
      <h4>Open ports (ufw)</h4>
      <?php if (!empty($firewall['rules'])): ?><pre class="log small"><?= e(implode("\n", $firewall['rules'])) ?></pre><?php else: ?><p class="muted">No rules reported.</p><?php endif; ?>
    </div>
    <div>
      <h4>fail2ban</h4>
      <?php if (is_array($jails) && $jails !== []): ?>
        <ul class="list"><?php foreach ($jails as $jail => $n): ?><li class="list-row"><span class="grow mono small"><?= e((string) $jail) ?></span><span><?= (int) $n ?> banned</span></li><?php endforeach; ?></ul>
      <?php else: ?><p class="muted">No jails reported.</p><?php endif; ?>
    </div>
  </div>
  <p class="hint">Shown as GhostParse's installer set them up. Change rules on the server itself (<code>ufw</code>); the panel alerts you if the firewall is ever switched off.</p>
</section>
<?php endif; ?>
