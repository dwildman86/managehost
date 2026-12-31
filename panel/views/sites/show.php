<?php /** @var array $autoscaleEvents @var int $poolServers @var array $placements @var ?array $recovery @var array $candidateServers @var ?array $secret @var array $sshKeys @var string $sshHost @var int $sshPort @var array $backups @var array $downloads @var array $restoreTests @var bool $backupsEnabled @var array|null|false $backupTarget @var array $site @var ?array $zone @var array $nameServers @var array $databases @var array $jobs @var array $phpVersions @var string $home @var bool $busy @var array $user @var array $errors */
$isAdmin = $user['role'] === 'admin';
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= e(strtoupper($site['domain'][0])) ?></span>
    <div>
      <h2><?= e($site['domain']) ?> <?= status_badge($site['status']) ?></h2>
      <p class="muted">PHP <?= e($site['php_version']) ?> · <?= e($site['system_user']) ?><?php if ($isAdmin): ?> · <?= ($owner['role'] ?? '') === 'customer' ? '<a class="link" href="/customers/' . (int) $owner['id'] . '">' . e($owner['company'] ?: $owner['name']) . '</a>' : 'Internal' ?><?php endif; ?></p>
    </div>
  </div>
  <div class="site-actions">
    <?php if ($site['status'] === 'active' || $site['status'] === 'suspended'): ?>
      <a class="btn" href="https://<?= e($site['domain']) ?>" target="_blank" rel="noopener"><?= icon('external') ?> Visit</a>
    <?php endif; ?>
    <?php if (($user['role'] ?? '') === 'admin' && empty($site['frozen_at']) && in_array($site['status'], ['active', 'suspended'], true)): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/freeze" class="inline-form" data-confirm="Freeze <?= e($site['domain']) ?>? It goes offline behind a holding page, its processes stop and its databases become read-only until you unfreeze it. Use this when you think someone has got in."><?= csrf_field() ?><button class="btn" title="Contain a break-in: holding page, processes stopped, databases read-only"><?= icon('lock') ?> Freeze</button></form>
    <?php endif; ?>
    <?php if ($site['status'] === 'error'): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/action" class="inline-form"><?= csrf_field() ?><input type="hidden" name="action" value="retry">
        <?php if (str_contains((string) $site['status_message'], 'DNS records') || str_contains((string) $site['status_message'], 'record with that host already exists') || (int) ($site['dns_replace'] ?? 0)): ?>
          <label class="check small" title="Delete A, AAAA and CNAME records ManageHost didn't create for <?= e($site['domain']) ?><?= (int) $site['include_www'] ? ' and www' : '' ?>, so the site can take over the name. The job log lists what was removed."><input type="checkbox" name="replace_dns" value="1" <?= (int) ($site['dns_replace'] ?? 0) ? 'checked' : '' ?>> <span>Replace existing DNS records</span></label>
        <?php endif; ?>
        <?php if (str_contains((string) $site['status_message'], 'zone settings') || str_contains((string) $site['status_message'], 'SSL mode') || ($site['zone_settings'] ?? 'ask') !== 'ask'): ?>
          <select name="zone_settings" class="small" title="The Cloudflare zone already serves other names: ManageHost's zone-wide settings would apply to them too.">
            <option value="">Zone settings: choose…</option>
            <option value="apply" <?= ($site['zone_settings'] ?? '') === 'apply' ? 'selected' : '' ?>>Apply ManageHost's settings to the whole zone</option>
            <option value="keep" <?= ($site['zone_settings'] ?? '') === 'keep' ? 'selected' : '' ?>>Leave the zone's settings as they are</option>
          </select>
        <?php endif; ?>
        <button class="btn btn-primary"><?= icon('refresh') ?> Retry provisioning</button></form>
    <?php endif; ?>
  </div>
</section>

<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'overview']) ?>

<?php if ($secret): ?>
<?= \ManageHost\Core\View::capture('partials/secret-card', ['secret' => $secret, 'note' => 'Copy it now. It takes effect within a few seconds.']) ?>
<?php endif; ?>

<?php if (($site['dns_state'] ?? 'live') === 'pending' && in_array($site['status'], ['active', 'pending', 'provisioning'], true)):
    $msg = (string) ($site['dns_message'] ?? '');
    $records = str_contains($msg, 'DNS records');
    $zoneChoice = str_contains($msg, 'zone settings') || str_contains($msg, 'SSL mode'); ?>
<section class="card" id="go-live">
  <header class="card-head"><h3><?= icon('globe') ?> Not live yet</h3><span class="badge badge-warning">DNS unchanged</span></header>
  <p>The site is being made ready, but <strong><?= e($site['domain']) ?></strong> still points wherever it did before. Set up SFTP, upload files and import databases now; visitors only reach this server once it goes live.</p>
  <?php if ($msg !== ''): ?><p class="small muted"><?= e($msg) ?></p><?php endif; ?>
  <?php if ($user['role'] === 'admin' && $site['status'] === 'active'): ?>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/go-live" class="stack mt" data-confirm="Point <?= e($site['domain']) ?>'s DNS at this site now? Visitors will reach this server within a few seconds.">
      <?= csrf_field() ?>
      <label class="check"><input type="checkbox" name="replace_dns" value="1" <?= $records ? '' : 'disabled' ?>> <span>Replace existing DNS records for <?= e($site['domain']) ?><?= (int) $site['include_www'] ? ' and www' : '' ?> <small class="muted">(the job log lists what was removed)</small></span></label>
      <?php if ($zoneChoice): ?>
        <label class="field"><span>Zone settings</span>
          <select name="zone_settings">
            <option value="apply">Apply ManageHost's settings to the whole zone</option>
            <option value="keep">Leave the zone's settings as they are</option>
          </select></label>
      <?php endif; ?>
      <div><button class="btn btn-primary btn-sm" <?= $busy ? 'disabled' : '' ?>><?= icon('globe') ?> Go live</button></div>
    </form>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php if (!empty($site['frozen_at'])): ?>
  <div class="alert alert-error" id="frozen">
    <strong>This site is frozen</strong> (since <?= e($site['frozen_at']) ?> UTC): <?= e((string) $site['frozen_reason']) ?>.
    Visitors see a holding page, its processes, workers and scheduler are stopped, nobody can sign in as it, and its databases are read-only. Deploys and console commands are refused.
    <?php if (($user['role'] ?? '') === 'admin'): ?>
    <a class="btn btn-sm btn-primary" href="/sites/<?= (int) $site['id'] ?>/incident">Incident response</a>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/unfreeze" class="inline" data-confirm="Unfreeze <?= e($site['domain']) ?>? Do this once the way in is closed and its passwords and keys are changed.">
      <?= csrf_field() ?><button class="btn btn-sm">Unfreeze</button>
    </form>
    <?php endif; ?>
  </div>
<?php endif; ?>
<?php if (!empty($site['compromised_at'])): ?>
  <div class="alert alert-error">
    <strong>This site looks compromised</strong> (since <?= e($site['compromised_at']) ?> UTC): <?= e((string) $site['compromised_reason']) ?>.
    Find how they got in (a web shell, a stolen password, a vulnerable plugin), remove it, and change the site's passwords and keys.
    <?php if (($user['role'] ?? '') === 'admin'): ?>
    <a class="btn btn-sm btn-primary" href="/sites/<?= (int) $site['id'] ?>/incident">Incident response</a>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/compromised/clear" class="inline" data-confirm="Mark <?= e($site['domain']) ?> as clean? Do this once the intruder's way in is closed and the secrets are changed.">
      <?= csrf_field() ?><button class="btn btn-sm">Mark as clean</button>
    </form>
    <?php if (empty($site['frozen_at'])): ?>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/freeze" class="inline" data-confirm="Freeze <?= e($site['domain']) ?>? It goes offline behind a holding page, its processes stop and its databases become read-only until you unfreeze it.">
      <?= csrf_field() ?><input type="hidden" name="reason" value="Frozen while it looks compromised"><button class="btn btn-sm btn-danger">Freeze site</button>
    </form>
    <?php endif; ?>
    <?php endif; ?>
  </div>
<?php endif; ?>
<?php if ($site['status'] === 'error' && $site['status_message']): ?>
  <div class="alert alert-error"><strong>Provisioning failed:</strong> <?= e($site['status_message']) ?></div>
<?php endif; ?>
<?php if ($busy): ?>
  <div class="alert alert-info" data-autorefresh="4000">A change to this site is in progress. This page refreshes automatically.</div>
<?php endif; ?>
<?php $ownDns = $zone !== null && ($zone['dns_provider'] ?? '') === 'external'; ?>
<?php if ($ownDns): ?>
  <?= \ManageHost\Core\View::capture('partials/own-dns', ['site' => $site, 'records' => $ownDnsRecords ?? []]) ?>
<?php endif; ?>
<?php if ($zone && !$ownDns && $zone['status'] === 'pending' && $nameServers): ?>
  <div class="alert alert-warning">
    <strong>Point <?= e($zone['name']) ?> at Cloudflare.</strong> At your domain registrar, set the nameservers to:
    <span class="ns-list"><?php foreach ($nameServers as $ns): ?><code class="copyable" data-copy="<?= e($ns) ?>"><?= e($ns) ?></code><?php endforeach; ?></span>
    The site goes live once Cloudflare sees the change (usually minutes, up to 24 hours).
  </div>
<?php endif; ?>

<div class="grid-3">
  <section class="card">
    <header class="card-head"><h3><?= icon('server') ?> Hosting</h3></header>
    <dl class="kv">
      <?php $docroot = $site['current_release'] ? "{$home}/current/{$site['docroot']}" : "{$home}/public"; ?>
      <dt>Document root</dt><dd><code class="copyable" data-copy="<?= e($docroot) ?>"><?= e($docroot) ?></code></dd>
      <?php if ($site['current_release']): ?><dt>Release</dt><dd><a class="link" href="/sites/<?= (int) $site['id'] ?>/deploy"><?= e($site['current_release']) ?></a></dd><?php endif; ?>
      <dt>Logs</dt><dd><code><?= e($home) ?>/logs</code></dd>
      <dt>Application</dt><dd><?= ($site['app_type'] ?? 'website') === 'api' ? 'API / app backend' : 'Website' ?></dd>
      <dt>Web server</dt><dd>Nginx → PHP-FPM (ondemand)</dd>
      <?php if (empty($site['deploy_repo'])): ?>
        <dt>Files</dt><dd><?php if (($site['shared_storage'] ?? 'local') === 'network'): ?><span class="chip chip-ok">network storage</span><?php elseif ((int) ($site['network_requested'] ?? 0)): ?><span class="chip">network storage</span> <small class="muted">moved there once the site is provisioned</small><?php else: ?>this server's disk<?php endif; ?></dd>
      <?php endif; ?>
      <dt>Created</dt><dd><?= e(date('M j, Y', strtotime($site['created_at']))) ?></dd>
    </dl>
    <?php if ($user['role'] === 'admin' && empty($site['deploy_repo']) && ($site['shared_storage'] ?? 'local') !== 'network' && $site['status'] === 'active'
        && \ManageHost\Core\Database::connection()->scalar("SELECT 1 FROM site_placements p JOIN servers s ON s.id = p.server_id WHERE p.site_id = ? AND s.shared_storage_path IS NOT NULL LIMIT 1", [$site['id']])): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/storage/network" class="mt" data-confirm="Move <?= e($site['domain']) ?>'s public folder to network storage? Its files are copied across, then the site serves them from the storage. The local copy is kept as a backup.">
        <?= csrf_field() ?><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>><?= icon('cloud') ?> Move files to network storage</button>
      </form>
    <?php endif; ?>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/php" class="inline-form">
      <?= csrf_field() ?>
      <select name="php_version" <?= $busy ? 'disabled' : '' ?>>
        <?php foreach ($phpVersions as $v): ?><option value="<?= e($v) ?>" <?= $v === $site['php_version'] ? 'selected' : '' ?>>PHP <?= e($v) ?></option><?php endforeach; ?>
      </select>
      <button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Switch</button>
    </form>
  </section>

  <?= \ManageHost\Core\View::capture('partials/site-edge-cards', ['site' => $site, 'zone' => $zone, 'ownDns' => $ownDns, 'busy' => $busy]) ?>
</div>

<div class="grid-2">
<section class="card" id="access">
  <header class="card-head"><h3><?= icon('key') ?> SFTP / SSH access</h3><?= status_badge($site['ssh_mode'] === 'disabled' ? 'off' : $site['ssh_mode'], ['disabled' => 'Off', 'sftp' => 'SFTP', 'ssh' => 'SFTP + shell'][$site['ssh_mode']] ?? null) ?></header>
  <form method="post" action="/sites/<?= (int) $site['id'] ?>/access" class="stack">
    <?= csrf_field() ?>
    <div class="segmented">
      <label><input type="radio" name="ssh_mode" value="disabled" <?= $site['ssh_mode'] === 'disabled' ? 'checked' : '' ?>><span>Off</span></label>
      <label><input type="radio" name="ssh_mode" value="sftp" <?= $site['ssh_mode'] === 'sftp' ? 'checked' : '' ?>><span>SFTP only</span></label>
      <label title="<?= $isAdmin ? '' : 'Ask an administrator to enable shell access' ?>"><input type="radio" name="ssh_mode" value="ssh" <?= $site['ssh_mode'] === 'ssh' ? 'checked' : '' ?> <?= $isAdmin ? '' : 'disabled' ?>><span>SFTP + shell</span></label>
    </div>
    <?= field_error($errors, 'ssh_mode') ?>
    <div><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Apply</button></div>
  </form>
  <?php if ($site['ssh_mode'] !== 'disabled'): ?>
    <dl class="kv mt">
      <dt>Host</dt><dd><code class="copyable" data-copy="<?= e($sshHost) ?>"><?= e($sshHost) ?></code></dd>
      <dt>Port</dt><dd><?= $sshPort ?></dd>
      <dt>Username</dt><dd><code class="copyable" data-copy="<?= e($site['system_user']) ?>"><?= e($site['system_user']) ?></code></dd>
      <dt>Connect</dt><dd><code class="copyable small" data-copy="sftp -P <?= $sshPort ?> <?= e($site['system_user']) ?>@<?= e($sshHost) ?>">sftp -P <?= $sshPort ?> <?= e($site['system_user']) ?>@<?= e($sshHost) ?></code></dd>
      <dt>Sign-in</dt><dd>SSH keys only</dd>
    </dl>
    <p class="hint"><?= $site['ssh_mode'] === 'sftp' ? 'SFTP sessions are locked to this site: upload into <code>/public</code>.' : 'Shell sessions run as the site user with its own permissions.' ?> Repeated failed logins are banned automatically.</p>
    <?php if ($sshAllow !== null):
      $mine = null;
      foreach ($sshAllow as $a) {
          if (\ManageHost\Cloud\CloudNodes::sameAddress((string) $a['address'], $myIp)) {
              $mine = $a;
          }
      }
      $myV6 = str_contains($myIp, ':'); ?>
    <div class="allow mt" id="ssh-allow">
      <h4>Who can connect</h4>
      <p class="hint">SSH and SFTP only answer the addresses on <?= $isAdmin && $site['user_id'] !== null ? 'this customer\'s' : 'your' ?> list. Add the address you connect from.</p>
      <div class="allow-me">
        <span><small class="muted">Your address now</small><code class="mono"><?= e($myIp) ?></code></span>
        <?php if ($mine): ?>
          <span class="chip <?= $mine['status'] === 'active' ? 'chip-ok' : '' ?>"><?= $mine['status'] === 'active' ? 'Allowed' : ($mine['status'] === 'failed' ? 'Couldn\'t add' : 'Adding…') ?></span>
        <?php else: ?>
          <form method="post" action="/sites/<?= (int) $site['id'] ?>/ssh-allow"><?= csrf_field() ?><input type="hidden" name="address" value="<?= e($myIp) ?>"><input type="hidden" name="label" value="Added from the panel"><button class="btn btn-sm btn-primary"><?= icon('plus', 15) ?> Allow this address</button></form>
        <?php endif; ?>
      </div>
      <?php if ($myV6): ?><p class="hint">Your browser is using IPv6, but SSH connects over IPv4. Add your IPv4 address below as well (search “what is my IPv4”).</p><?php endif; ?>
      <?php if ($sshAllow !== []): ?>
        <ul class="list">
          <?php foreach ($sshAllow as $a): ?>
            <li class="list-row">
              <span class="grow"><code class="mono"><?= e($a['address']) ?></code> <small class="muted"><?= e($a['label']) ?><?= $a['expires_at'] ? ' · until ' . e(gmdate('j M H:i', strtotime($a['expires_at'] . ' UTC'))) . ' UTC' : '' ?></small>
                <?php if ($a['status'] === 'failed'): ?><small class="error block">Couldn't add it: <?= e((string) $a['error']) ?>. Trying again every 10 minutes.</small><?php elseif ($a['status'] === 'adding'): ?><small class="muted block">Adding: ready in a minute or two</small><?php endif; ?></span>
              <form method="post" action="/sites/<?= (int) $site['id'] ?>/ssh-allow/<?= (int) $a['id'] ?>/delete" data-confirm="Stop <?= e($a['address']) ?> connecting? It's removed from every site of <?= $isAdmin && $site['user_id'] !== null ? 'this account' : 'yours' ?>."><?= csrf_field() ?><button class="icon-btn danger" aria-label="Remove address"><?= icon('trash', 16) ?></button></form>
            </li>
          <?php endforeach; ?>
        </ul>
      <?php endif; ?>
      <details class="mt">
        <summary class="small">Add another address</summary>
        <form method="post" action="/sites/<?= (int) $site['id'] ?>/ssh-allow" class="stack mt">
          <?= csrf_field() ?>
          <input name="address" placeholder="203.0.113.7 or 203.0.113.0/24" required spellcheck="false" inputmode="decimal">
          <?= field_error($errors, 'address') ?>
          <input name="label" placeholder="Name (e.g. office)" maxlength="100">
          <select name="days"><?php foreach (\ManageHost\Security\SshAllowlist::DURATIONS as $d => $label): ?><option value="<?= $d ?>"><?= e($label) ?></option><?php endforeach; ?></select>
          <div><button class="btn btn-sm"><?= icon('plus', 15) ?> Add address</button></div>
        </form>
      </details>
    </div>
    <?php endif; ?>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('lock') ?> SSH keys</h3><span class="muted small"><?= count($sshKeys) ?> / 20</span></header>
  <?php if ($sshKeys): ?>
    <ul class="list">
      <?php foreach ($sshKeys as $k): ?>
        <li class="list-row">
          <span class="grow"><strong><?= e($k['name']) ?></strong><small class="muted mono"><?= e(explode(' ', $k['public_key'])[0]) ?> · <?= e($k['fingerprint']) ?></small></span>
          <form method="post" action="/sites/<?= (int) $site['id'] ?>/keys/<?= (int) $k['id'] ?>/delete" data-confirm="Remove the key “<?= e($k['name']) ?>”?"><?= csrf_field() ?><button class="icon-btn danger" aria-label="Remove key"><?= icon('trash', 16) ?></button></form>
        </li>
      <?php endforeach; ?>
    </ul>
  <?php else: ?>
    <p class="muted">No keys yet. SSH and SFTP sign in with keys only: add yours to connect.</p>
  <?php endif; ?>
  <form method="post" action="/sites/<?= (int) $site['id'] ?>/keys" class="stack mt">
    <?= csrf_field() ?>
    <input name="name" placeholder="Name (e.g. laptop)" maxlength="100">
    <textarea name="public_key" rows="3" placeholder="ssh-ed25519 AAAA… you@laptop" spellcheck="false" required></textarea>
    <?= field_error($errors, 'public_key') ?>
    <div><button class="btn btn-sm"><?= icon('plus', 15) ?> Add key</button></div>
  </form>
</section>
</div>

<?php if ($recovery !== null && ($isAdmin || $recovery['state'] !== 'held')):
  $active = in_array($recovery['state'], \ManageHost\Provisioning\Recovery::ACTIVE, true);
  $tone = $active ? 'warning' : ($recovery['state'] === 'failed' ? 'danger' : 'success'); ?>
<div class="alert alert-<?= $tone ?>" id="recovery">
  <strong><?= $active ? 'Recovering from a failed server' : ($recovery['state'] === 'failed' ? 'Automatic recovery stopped' : ($recovery['state'] === 'cancelled' ? 'Recovery not needed' : 'Recovered from a failed server')) ?></strong>
  · <?= e($recovery['from_name']) ?> stopped responding<?= $recovery['to_name'] ? '; now on ' . e($recovery['to_name']) : '' ?>.
  <?= e((string) $recovery['message']) ?>
  <small class="muted">Started <?= e($recovery['started_at']) ?> UTC<?= $recovery['finished_at'] ? ', finished ' . e($recovery['finished_at']) . ' UTC' : '' ?>.</small>
</div>
<?php endif; ?>

<?php if ($move !== null && $isAdmin):
  $moving = in_array($move['state'], \ManageHost\Provisioning\SiteMove::ACTIVE, true);
  $tone = $moving ? 'warning' : ($move['state'] === 'failed' ? 'danger' : 'success'); ?>
<div class="alert alert-<?= $tone ?>" id="move">
  <strong><?= $moving ? 'Moving to ' . e($move['to_name']) : ($move['state'] === 'done' ? 'Moved to ' . e($move['to_name']) : ($move['state'] === 'cancelled' ? 'Move cancelled' : 'Move stopped')) ?></strong>
  · from <?= e($move['from_name']) ?>. <?= e((string) $move['message']) ?>
  <small class="muted">Started <?= e($move['started_at']) ?> UTC<?= $move['finished_at'] ? ', finished ' . e($move['finished_at']) . ' UTC' : '' ?>.</small>
  <?php if ($moving && in_array($move['state'], ['installing', 'copying', 'files', 'databases'], true)): ?>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/move/cancel" class="mt" data-confirm="Cancel the move? Its databases become writable again on <?= e($move['from_name']) ?> and the site comes off <?= e($move['to_name']) ?>."><?= csrf_field() ?><button class="btn btn-sm">Cancel move</button></form>
  <?php endif; ?>
</div>
<?php endif; ?>

<?php if ($isAdmin || count($placements) > 1): ?>
<section class="card" id="servers">
  <header class="card-head"><h3><?= icon('server') ?> Servers</h3><?= count($placements) > 1 ? '<span class="chip chip-ok">Highly available</span>' : '' ?></header>
  <ul class="list">
    <?php foreach ($placements as $i => $p): ?>
      <li class="list-row"><span class="grow"><?= $isAdmin ? '<a class="link" href="/servers/' . (int) $p['server_id'] . '">' . e($p['server_name']) . '</a>' : e($p['server_name']) ?>
        <small class="muted"><?= $i === 0 ? 'first server: databases' : ((int) ($p['autoscaled'] ?? 0) ? 'added by autoscaling' : 'web and workers') ?><?= $p['release_id'] ? ' · release ' . e($p['release_id']) : '' ?></small></span>
        <?php if ($p['status'] === 'removing'): ?><?= status_badge('deleting', $p['rotation_hold'] === 'server_down' ? 'Server failed: moved off' : 'Removing') ?>
        <?php elseif (!(int) $p['in_rotation']): ?><?= status_badge('pending', ['joining' => 'Joining', 'patching' => 'Patching', 'warming' => 'Preparing warm standby', 'warm' => 'Warm standby'][$p['rotation_hold']] ?? 'Out of rotation') ?>
        <?php else: ?><?= status_badge($p['status']) ?><?php endif; ?>
        <?php if ($isAdmin && $i > 0 && $p['status'] !== 'removing'): ?>
          <form method="post" action="/sites/<?= (int) $site['id'] ?>/servers/<?= (int) $p['server_id'] ?>/remove" data-confirm="Take <?= e($site['domain']) ?> off <?= e($p['server_name']) ?>? Traffic moves to the other servers first."><?= csrf_field() ?><button class="icon-btn danger" aria-label="Remove server"><?= icon('trash', 16) ?></button></form>
        <?php endif; ?>
      </li>
    <?php endforeach; ?>
  </ul>
  <?php if ($isAdmin): ?>
    <?php if (!$candidateServers): ?>
      <p class="hint">Add servers on the <a class="link" href="/servers">Servers</a> page to serve this site from several machines.</p>
    <?php elseif (!$site['current_release']): ?>
      <p class="hint">To serve this site from several servers, connect a repository and deploy it once: every server then runs the same release.</p>
    <?php else: ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/servers" class="inline-form mt">
        <?= csrf_field() ?>
        <select name="server_id"><?php foreach ($candidateServers as $c): ?><option value="<?= (int) $c['id'] ?>"><?= e($c['name']) ?></option><?php endforeach; ?></select>
        <button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>><?= icon('plus', 15) ?> Add server</button>
      </form>
      <p class="hint">The site is installed and deployed on the new server before it receives traffic. Apps connect to their databases through <code>DB_HOST</code> and <code>DB_PORT</code>, which the platform sets on every server.</p>
    <?php endif; ?>
    <?php $live = array_values(array_filter($placements, static fn ($p) => $p['status'] !== 'removing'));
      $movingNow = $move !== null && in_array($move['state'], \ManageHost\Provisioning\SiteMove::ACTIVE, true);
      if (count($live) === 1 && $candidateServers && !$movingNow): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/move" class="inline-form mt" data-confirm="Move <?= e($site['domain']) ?> off <?= e($live[0]['server_name']) ?>? It keeps serving; its databases are read-only from the copy until the switch (minutes, depending on their size).">
        <?= csrf_field() ?>
        <select name="server_id" aria-label="Server to move to"><?php foreach ($candidateServers as $c): ?><option value="<?= (int) $c['id'] ?>"><?= e($c['name']) ?></option><?php endforeach; ?></select>
        <button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>><?= icon('external', 15) ?> Move to server</button>
      </form>
      <p class="hint">Moves the whole site, databases included: it's installed on the new server, filled from a fresh backup, switched over, then removed from <?= e($live[0]['server_name']) ?>. Writes to its databases wait from the copy to the switch; pages keep serving.</p>
    <?php endif; ?>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php if ($isAdmin): $warn = \ManageHost\Services\AutoscaleService::storageWarnings($site); ?>
<section class="card" id="autoscaling">
  <header class="card-head"><h3><?= icon('zap') ?> Autoscaling</h3><?= (int) $site['autoscale_enabled'] ? status_badge('active', 'On · ' . (int) $site['autoscale_min'] . '–' . (int) $site['autoscale_max'] . ' servers') : status_badge('off', 'Off') ?></header>
  <?php if ((int) $site['autoscale_enabled'] && $site['autoscale_status']): ?><p class="muted"><?= e($site['autoscale_status']) ?></p><?php endif; ?>
  <?php if ($warn): ?>
    <div class="alert alert-warning"><strong>Files written at runtime aren't shared between servers.</strong> <?= e(implode(', ', $warn)) ?> <?= count($warn) === 1 ? 'is' : 'are' ?> kept separately on each server, so an upload saved on one server won't exist on the others. Store uploads in object storage (S3/R2) before relying on autoscaling – see docs/STORAGE.md.</div>
  <?php endif; ?>
  <form method="post" action="/sites/<?= (int) $site['id'] ?>/autoscale" class="stack">
    <?= csrf_field() ?>
    <label class="check"><input type="checkbox" name="autoscale_enabled" value="1" <?= (int) $site['autoscale_enabled'] ? 'checked' : '' ?>> <span>Add servers from the pool when the site is busy, remove them when it's quiet</span></label>
    <?= field_error($errors, 'autoscale_enabled') ?>
    <div class="grid-3 tight grid-auto-150">
      <label class="field"><span>Minimum servers</span><input type="number" name="autoscale_min" min="1" max="10" value="<?= (int) $site['autoscale_min'] ?>"><?= field_error($errors, 'autoscale_min') ?></label>
      <label class="field"><span>Maximum servers</span><input type="number" name="autoscale_max" min="1" max="20" value="<?= (int) $site['autoscale_max'] ?>"><?= field_error($errors, 'autoscale_max') ?></label>
      <label class="field"><span>Requests/min per server</span><input type="number" name="autoscale_rpm" min="10" value="<?= (int) $site['autoscale_rpm'] ?>"><?= field_error($errors, 'autoscale_rpm') ?></label>
      <label class="field"><span>CPU % per server</span><input type="number" name="autoscale_cpu" min="10" max="3200" value="<?= (int) $site['autoscale_cpu'] ?>"><?= field_error($errors, 'autoscale_cpu') ?></label>
      <label class="field"><span>p95 ms (0 = off)</span><input type="number" name="autoscale_p95_ms" min="0" value="<?= (int) $site['autoscale_p95_ms'] ?>"><?= field_error($errors, 'autoscale_p95_ms') ?></label>
      <label class="field"><span>Cooldown (s)</span><input type="number" name="autoscale_cooldown" min="60" max="3600" value="<?= (int) $site['autoscale_cooldown'] ?>"><?= field_error($errors, 'autoscale_cooldown') ?></label>
    </div>
    <label class="check"><input type="checkbox" name="autoscale_warm" value="1" <?= (int) ($site['autoscale_warm'] ?? 0) ? 'checked' : '' ?>> <span><strong>Keep a warm standby</strong> – the site stays installed and deployed on one more pool server, out of rotation, so scaling out takes seconds and reacts to the last minute rather than three. It uses a pool server (and its memory) all the time.</span></label>
    <p class="hint">Adds a server when the 3-minute average per server is over any threshold; removes servers it added when 15 minutes would stay under half of them. A new server takes traffic only once the live release is deployed on it (usually 1–3 minutes). <?= $poolServers ? $poolServers . ' pool server(s) available.' : 'No servers are in the pool yet – tick “In the autoscaling pool” on a server’s page.' ?></p>
    <div><button class="btn btn-sm">Save</button></div>
  </form>
  <?php if (!empty($burstMinutes)): $hours = $burstMinutes / 60; $included = (\ManageHost\Billing\Catalogue::BURST_INCLUDED_MINUTES[$burstPlan] ?? 0) / 60; ?>
    <p class="small muted mt">Burst this month: <strong><?= e(number_format($hours, 1)) ?> server-hours</strong> on servers autoscaling added<?php if ($burstPlan !== ''): ?> (the customer's plan includes <?= e(number_format($included)) ?> hours across their sites; then £0.15 an hour)<?php endif; ?>. The maximum servers setting is the spend cap.</p>
  <?php endif; ?>
  <?php if ($autoscaleEvents): ?>
    <ul class="list mt"><?php foreach ($autoscaleEvents as $ev): ?>
      <li class="list-row"><span class="grow"><strong><?= (['scale_out' => 'Scaled out', 'scale_in' => 'Scaled in', 'blocked' => 'Could not scale', 'warm' => 'Warm standby'][$ev['action']] ?? e($ev['action'])) ?></strong><?= $ev['server_name'] ? ' · ' . e($ev['server_name']) : '' ?> · <?= (int) $ev['servers'] ?> server(s)<small class="muted"><?= e($ev['reason']) ?> · <?= e(time_ago($ev['created_at'])) ?></small></span></li>
    <?php endforeach; ?></ul>
  <?php endif; ?>
</section>
<?php endif; ?>

<section class="card" id="backups">
  <header class="card-head"><h3><?= icon('cloud') ?> Backups</h3>
    <?php if ($backupsEnabled): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/backups"><?= csrf_field() ?><button class="btn btn-sm" <?= $busy || $site['status'] !== 'active' ? 'disabled' : '' ?>><?= icon('refresh', 15) ?> Back up now</button></form>
    <?php endif; ?>
  </header>
  <?php if (!$backupsEnabled): ?>
    <p class="muted">Off-site backups are not configured on this server.</p>
  <?php elseif (!$backups): ?>
    <p class="muted">No backups yet. Files and linked databases are backed up daily, encrypted, to S3.</p>
  <?php endif; ?>
  <?php if ($backupsEnabled): ?>
    <p class="small muted">Schedule: <?= ($site['backup_frequency'] ?? 'daily') === 'frequent' ? '<strong>frequent</strong> – databases every two hours (kept 48 hours), files and databases every 6 hours (kept 7 days)' : 'daily' ?>; <?= ($site['backup_retention'] ?? 'standard') === 'extended' ? '<strong>extended retention</strong> – 14 daily, 12 weekly and 12 monthly copies' : 'daily copies kept ' . (int) config('backups.retention_days', 14) . ' days' ?>.</p>
    <?php if ($user['role'] === 'admin'): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/backup-schedule" class="inline-form small">
        <?= csrf_field() ?>
        <select name="backup_frequency"><option value="daily" <?= ($site['backup_frequency'] ?? 'daily') === 'daily' ? 'selected' : '' ?>>Daily</option><option value="frequent" <?= ($site['backup_frequency'] ?? '') === 'frequent' ? 'selected' : '' ?>>Frequent</option></select>
        <select name="backup_retention"><option value="standard" <?= ($site['backup_retention'] ?? 'standard') === 'standard' ? 'selected' : '' ?>>Standard retention</option><option value="extended" <?= ($site['backup_retention'] ?? '') === 'extended' ? 'selected' : '' ?>>Extended retention</option></select>
        <button class="btn btn-sm">Save</button>
      </form>
    <?php endif; ?>
  <?php endif; ?>
  <?php if ($backupsEnabled && array_key_exists('backupTarget', get_defined_vars()) && $backupTarget !== false): $bt = $backupTarget; $btOff = \ManageHost\Core\Auth::viewOnly(); ?>
  <div class="store-own" id="backup-storage">
    <h3 class="small">Where backups are kept</h3>
    <?php if ($bt === null): ?>
      <p class="small muted">In WILDYE's storage. You can keep them in your own S3-compatible bucket instead (AWS S3, Backblaze B2, Wasabi, Cloudflare R2…). They're encrypted before they leave the server, so your bucket only ever holds encrypted files. This applies to all of this account's sites.</p>
    <?php else: $live = $bt['status'] === 'ok' && (int) $bt['enabled'] === 1; ?>
      <div class="store-own-now">
        <div>
          <strong><?= e($bt['bucket']) ?></strong><?= $bt['prefix'] !== '' ? '<span class="muted">/' . e($bt['prefix']) . '</span>' : '' ?>
          <div class="small muted"><?= e((string) parse_url((string) $bt['endpoint'], PHP_URL_HOST)) ?> · <?= e($bt['region']) ?><?= $bt['checked_at'] ? ' · checked ' . e(time_ago((string) $bt['checked_at'])) : '' ?></div>
        </div>
        <span class="chip <?= $live ? 'chip-ok' : '' ?>"><?= $live ? 'In use' : ((int) $bt['enabled'] === 0 ? 'Paused' : ($bt['status'] === 'failed' ? 'Check failed' : 'Checking…')) ?></span>
      </div>
      <?php if ($bt['status'] === 'failed' && $bt['last_error']): ?><p class="field-error"><?= e((string) $bt['last_error']) ?></p><?php endif; ?>
      <p class="small muted"><?= $live ? 'New backups of this account\'s sites go to this bucket.' : 'New backups go to WILDYE storage until this bucket is in use.' ?> Keep the bucket's own lifecycle rules off or longer than your retention: backups are deleted when they expire.</p>
      <?php if (!$btOff): ?>
      <div class="actions-row">
        <form method="post" action="/sites/<?= (int) $site['id'] ?>/backup-storage/check"><?= csrf_field() ?><button class="btn btn-sm">Check again</button></form>
        <form method="post" action="/sites/<?= (int) $site['id'] ?>/backup-storage/pause"><?= csrf_field() ?><button class="btn btn-sm"><?= (int) $bt['enabled'] ? 'Pause' : 'Resume' ?></button></form>
        <form method="post" action="/sites/<?= (int) $site['id'] ?>/backup-storage/delete" data-confirm="Stop using <?= e($bt['bucket']) ?>? New backups go to WILDYE storage. You can only remove it once no kept backups are in it: pause it instead to let those expire." data-confirm-action="Remove"><?= csrf_field() ?><button class="btn btn-sm">Remove</button></form>
      </div>
      <?php endif; ?>
    <?php endif; ?>
    <?php if (!$btOff): ?>
    <details class="mt" <?= isset($errors['endpoint']) || isset($errors['bucket']) || isset($errors['access_key']) || isset($errors['secret_key']) ? 'open' : '' ?>>
      <summary class="small"><?= $bt === null ? 'Use my own storage' : 'Change details' ?></summary>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/backup-storage" class="stack mt" data-confirm="Send this account's backups to the bucket you entered? A test file is written, read back and deleted first." data-confirm-action="Save and check">
        <?= csrf_field() ?>
        <label class="small">Endpoint<input name="endpoint" value="<?= e((string) ($bt['endpoint'] ?? '')) ?>" placeholder="https://s3.eu-west-2.amazonaws.com" required spellcheck="false" inputmode="url"></label>
        <?= field_error($errors, 'endpoint') ?>
        <div class="grid-2">
          <label class="small">Bucket<input name="bucket" value="<?= e((string) ($bt['bucket'] ?? '')) ?>" required spellcheck="false"></label>
          <label class="small">Region<input name="region" value="<?= e((string) ($bt['region'] ?? '')) ?>" placeholder="eu-west-2 (or auto)" spellcheck="false"></label>
        </div>
        <?= field_error($errors, 'bucket') ?><?= field_error($errors, 'region') ?>
        <label class="small">Folder in the bucket (optional)<input name="prefix" value="<?= e((string) ($bt['prefix'] ?? '')) ?>" placeholder="backups" spellcheck="false"></label>
        <?= field_error($errors, 'prefix') ?>
        <label class="small">Access key ID<input name="access_key" value="<?= e((string) ($bt['access_key'] ?? '')) ?>" required spellcheck="false" autocomplete="off"></label>
        <?= field_error($errors, 'access_key') ?>
        <label class="small">Secret access key<input type="password" name="secret_key" <?= $bt === null ? 'required' : 'placeholder="Leave empty to keep the saved one"' ?> autocomplete="new-password" spellcheck="false"></label>
        <?= field_error($errors, 'secret_key') ?>
        <label class="small check"><input type="checkbox" name="path_style" value="1" <?= !empty($bt['path_style']) ? 'checked' : '' ?>> Path-style addresses (some providers, e.g. MinIO, need this)</label>
        <p class="small muted">Give the key only what backups need on this bucket: list, read, write and delete objects. The secret is stored encrypted and never shown again.</p>
        <div><button class="btn btn-sm btn-primary">Save and check</button></div>
      </form>
    </details>
    <?php endif; ?>
  </div>
  <?php endif; ?>
  <?php
    $openTest = null;
    foreach ($restoreTests as $t) { if (in_array($t['status'], ['preparing', 'ready'], true)) { $openTest = $t; break; } }
    $canTest = $backupsEnabled && ($site['environment'] ?? 'production') === 'production' && $site['status'] === 'active' && !\ManageHost\Core\Auth::viewOnly();
  ?>
  <?php if ($backupsEnabled && $downloads): ?>
    <h4 class="mt">Downloads</h4>
    <ul class="list" id="backup-downloads">
      <?php foreach ($downloads as $d): ?>
        <li class="list-row">
          <div class="grow">
            <strong class="mono small"><?= e($d['filename']) ?></strong>
            <small class="muted">
              <?php if ($d['status'] === 'ready'): ?>Ready<?= $d['size_bytes'] ? ' · ' . format_bytes((int) $d['size_bytes']) : '' ?> · available until <?= e(date('M j, H:i', strtotime($d['expires_at']))) ?> UTC
              <?php elseif ($d['status'] === 'preparing'): ?>Preparing… refresh in a minute
              <?php elseif ($d['status'] === 'failed'): ?>Couldn't be prepared: <?= e((string) $d['error']) ?>
              <?php else: ?>Expired<?php endif; ?>
              <?= $d['requested_name'] ? ' · asked for by ' . e($d['requested_name']) : '' ?>
            </small>
          </div>
          <?php if ($d['status'] === 'ready' && !\ManageHost\Core\Auth::viewOnly()): ?><a class="btn btn-sm btn-primary" href="/backups/downloads/<?= (int) $d['id'] ?>"><?= icon('download', 14) ?> Download</a><?php endif; ?>
        </li>
      <?php endforeach; ?>
    </ul>
    <p class="hint">A download is a .tar holding <code>files.tar.gz</code> (the public folder), <code>shared.tar.gz</code> when the site has shared files, a <code>.sql</code> dump of each linked database, and <code>manifest.json</code>. It's decrypted for you, so keep it somewhere safe.</p>
  <?php endif; ?>
  <?php if ($backupsEnabled && $backups): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Started</th><th>Type</th><th>Size</th><th>Status</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($backups as $b): ?>
        <tr>
          <td title="<?= e($b['started_at']) ?> UTC"><?= e(date('M j, H:i', strtotime($b['started_at']))) ?> <small class="muted"><?= e(time_ago($b['started_at'])) ?></small></td>
          <td><span class="chip"><?= e($b['trigger_type']) ?></span><?= ($b['scope'] ?? 'full') === 'database' ? ' <span class="chip">databases only</span>' : '' ?><?= $b['encrypted'] ? ' <span class="chip chip-ok">' . icon('lock', 12) . ' encrypted</span>' : '' ?></td>
          <td class="muted"><?= $b['size_bytes'] ? format_bytes((int) $b['size_bytes']) : '—' ?></td>
          <td><?= status_badge($b['status']) ?></td>
          <td class="right"><?php if ($b['status'] === 'done'): ?>
            <?php if (!\ManageHost\Core\Auth::viewOnly()): ?><form method="post" action="/backups/<?= (int) $b['id'] ?>/download"><?= csrf_field() ?><button class="btn btn-sm" title="Prepare a copy you can download: a .tar with the files and database dumps"><?= icon('download', 14) ?> Download</button></form><?php endif; ?>
            <?php if ($canTest && ($b['scope'] ?? 'full') === 'full'): ?><form method="post" action="/backups/<?= (int) $b['id'] ?>/test"><?= csrf_field() ?><button class="btn btn-sm" <?= $openTest ? 'disabled title="A restore test is already open: remove it first"' : 'title="Restore this backup into a temporary copy of the site, to check it works. Your live site is not touched."' ?>><?= icon('shield', 14) ?> Test restore</button></form><?php endif; ?>
            <form method="post" action="/backups/<?= (int) $b['id'] ?>/restore" data-confirm="<?= ($b['scope'] ?? 'full') === 'database' ? 'Restore the linked databases from this backup? Their current contents will be replaced.' : 'Restore this backup? Current files in /public and the linked databases will be replaced.' ?>"><?= csrf_field() ?><button class="btn btn-sm" <?= $busy ? 'disabled' : '' ?>>Restore</button></form>
          <?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php endif; ?>
</section>

<?php if ($backupsEnabled && ($site['environment'] ?? 'production') === 'production'): ?>
<section class="card" id="restore-test">
  <header class="card-head"><h3><?= icon('shield') ?> Restore test</h3></header>
  <?php if ($openTest === null): ?>
    <p class="muted">Check that a backup really brings your site back, without touching the live site: choose <strong>Test restore</strong> next to a backup above. We build a private copy of the site from that backup, with its own copies of your databases, check it, and give you a link to look round it.</p>
  <?php elseif ($openTest['status'] === 'preparing'): ?>
    <p><?= status_badge('running', 'Building the copy') ?> From the backup of <?= e(date('M j, H:i', strtotime((string) $openTest['backup_taken_at']))) ?> UTC, at <span class="mono"><?= e($openTest['domain']) ?></span>. This usually takes a few minutes: refresh to see progress. Your live site is not touched.</p>
    <?php if (!\ManageHost\Core\Auth::viewOnly()): ?><form method="post" action="/restore-tests/<?= (int) $openTest['id'] ?>/remove" data-confirm="Stop this restore test and remove the copy?"><?= csrf_field() ?><button class="btn btn-sm">Cancel</button></form><?php endif; ?>
  <?php else: $checks = \ManageHost\Backup\RestoreTests::checks($openTest); ?>
    <p><?= status_badge('active', 'Ready to check') ?> The backup of <strong><?= e(date('M j, H:i', strtotime((string) $openTest['backup_taken_at']))) ?> UTC</strong> is restored into a private copy. It stays up until <?= e(date('M j, H:i', strtotime((string) $openTest['expires_at']))) ?> UTC, then is removed.</p>
    <dl class="kv">
      <dt>Open the copy</dt><dd><a class="btn btn-sm btn-primary" href="https://<?= e($openTest['domain']) ?>/" target="_blank" rel="noopener"><?= e($openTest['domain']) ?></a></dd>
      <?php if (!\ManageHost\Core\Auth::viewOnly() && $openTest['auth_password'] !== null): ?>
      <dt>Username</dt><dd class="inline-form"><code class="copyable" data-copy="<?= e($openTest['auth_user']) ?>"><?= e($openTest['auth_user']) ?></code></dd>
      <dt>Password</dt><dd class="inline-form"><code class="copyable" data-copy="<?= e((string) $openTest['auth_password']) ?>"><?= e((string) $openTest['auth_password']) ?></code> <button type="button" class="btn btn-sm" data-copy="<?= e((string) $openTest['auth_password']) ?>" data-copy-label>Copy</button></dd>
      <?php endif; ?>
    </dl>
    <h4 class="mt">What we checked</h4>
    <ul class="list">
      <?php foreach ($checks as $c): ?>
        <li class="list-row checkup-row"><?= $c['ok'] === true ? status_badge('done', 'OK') : ($c['ok'] === false ? status_badge('failed', 'Problem') : status_badge('suspended', 'Note')) ?><span class="grow"><?= e((string) $c['detail']) ?></span></li>
      <?php endforeach; ?>
    </ul>
    <h4 class="mt">Now check it yourself</h4>
    <ol class="small">
      <li>Open the copy and sign in with the username and password above (your browser asks for them).</li>
      <li>Look at the home page and two or three pages you know well.</li>
      <li>Find something recent from before <?= e(date('M j', strtotime((string) $openTest['backup_taken_at']))) ?>: an order, a post, a form entry or an uploaded image.</li>
      <li>If the site has a login, sign in to it as you normally do.</li>
    </ol>
    <p class="hint">The copy uses its own copies of your databases, so anything you change there stays there. Scheduled tasks and queue workers don't run on it, and search engines are told not to index it. Links written into your content may still point at your live domain: that's expected.</p>
    <?php if (!\ManageHost\Core\Auth::viewOnly()): ?>
      <div class="inline-form mt">
        <form method="post" action="/restore-tests/<?= (int) $openTest['id'] ?>/verdict"><?= csrf_field() ?><input type="hidden" name="verdict" value="works"><button class="btn btn-primary"><?= icon('check', 15) ?> It works – remove the copy</button></form>
        <form method="post" action="/restore-tests/<?= (int) $openTest['id'] ?>/remove" data-confirm="Remove the copy without recording a result?"><?= csrf_field() ?><button class="btn">Remove without answering</button></form>
      </div>
      <details class="mt"><summary>Something's wrong</summary>
        <form method="post" action="/restore-tests/<?= (int) $openTest['id'] ?>/verdict" class="stack mt">
          <?= csrf_field() ?><input type="hidden" name="verdict" value="problem">
          <label class="field"><span>What's wrong?</span><textarea name="note" rows="3" maxlength="1000" required placeholder="e.g. the shop page shows an error; images from last week are missing"></textarea><?= field_error($errors, 'verdict_note') ?></label>
          <div><button class="btn btn-danger">Report the problem</button></div>
          <p class="hint">We're alerted straight away, and the copy stays up until it expires so we can see what you saw.</p>
        </form>
      </details>
    <?php endif; ?>
  <?php endif; ?>
  <?php $past = array_values(array_filter($restoreTests, static fn ($t) => $openTest === null || (int) $t['id'] !== (int) $openTest['id'])); ?>
  <?php if ($past): ?>
    <h4 class="mt">Earlier tests</h4>
    <ul class="list">
      <?php foreach ($past as $t): ?>
        <li class="list-row checkup-row">
          <?= match (true) {
              $t['verdict'] === 'works' => status_badge('done', 'Worked'),
              $t['verdict'] === 'problem' => status_badge('failed', 'Problem reported'),
              $t['status'] === 'failed' => status_badge('failed', 'Restore failed'),
              default => status_badge('off', 'Not checked'),
          } ?>
          <span class="grow">Backup of <?= e($t['backup_taken_at'] ? date('M j, H:i', strtotime((string) $t['backup_taken_at'])) : '?') ?> UTC, tested <?= e(time_ago((string) $t['created_at'])) ?><?= $t['verdict_name'] ? ' · answered by ' . e($t['verdict_name']) : '' ?>
            <?php if ($t['status'] === 'failed' && $t['error']): ?><small class="muted"><?= e((string) $t['error']) ?></small><?php endif; ?>
            <?php if ($t['verdict_note']): ?><small class="muted">“<?= e((string) $t['verdict_note']) ?>”</small><?php endif; ?>
          </span>
        </li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
</section>
<?php endif; ?>

<section class="card" id="databases">
  <header class="card-head"><h3><?= icon('database') ?> Databases</h3><a class="link" href="/databases">Manage</a></header>
  <?php if (!$databases): ?>
    <p class="muted">No databases are linked to this site. <a class="link" href="/databases">Create one</a>.</p>
  <?php else: ?>
    <ul class="list">
      <?php foreach ($databases as $d): $decoy = $decoys[$d['id']] ?? null; ?>
        <li class="list-row">
          <span class="grow"><span class="mono"><?= e($d['name']) ?></span>
            <?php if ($decoy): ?>
              <small class="muted">
                <?php if ($decoy['status'] === 'planted'): ?>Decoy customer <?= e($decoy['first_name'] . ' ' . $decoy['last_name']) ?> &lt;<?= e($decoy['email']) ?>&gt; in <code><?= e((string) $decoy['table_name']) ?></code><?= (int) $decoy['leaks'] > 0 ? ' · <strong>mail from outside: ' . (int) $decoy['leaks'] . '</strong>' : ($decoy['last_mail_at'] ? ' · the site last emailed it ' . e(substr((string) $decoy['last_mail_at'], 0, 10)) : '') ?>
                <?php elseif ($decoy['status'] === 'failed'): ?>No decoy: <?= e((string) $decoy['error']) ?>
                <?php else: ?>Decoy customer: <?= e($decoy['status']) ?>…<?php endif; ?>
              </small>
            <?php endif; ?>
          </span>
          <?php if (($user['role'] ?? '') === 'admin' && $decoysEnabled && $d['status'] === 'active'): ?>
            <?php if ($decoy === null || $decoy['status'] === 'failed'): ?>
              <form method="post" action="/databases/<?= (int) $d['id'] ?>/decoy" class="inline" data-confirm="Add a made-up customer to <?= e($d['name']) ?>'s users or customers table? Mail to its address from anyone but the site means the table was copied. It shows in the customer's own user lists, so tell them first."><?= csrf_field() ?><button class="btn btn-sm" title="A made-up customer whose address only this database knows"><?= $decoy ? 'Try again' : 'Add decoy customer' ?></button></form>
            <?php if ($decoy): ?><form method="post" action="/databases/<?= (int) $d['id'] ?>/decoy/remove" class="inline"><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Dismiss</button></form><?php endif; ?>
            <?php elseif ($decoy['status'] === 'planted'): ?>
              <form method="post" action="/databases/<?= (int) $d['id'] ?>/decoy/remove" class="inline" data-confirm="Remove the decoy customer from <?= e($d['name']) ?>? Its address stays watched."><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Remove decoy</button></form>
            <?php endif; ?>
          <?php endif; ?>
          <?php if ($d['status'] === 'active'): ?><a class="btn btn-sm" href="/databases/<?= (int) $d['id'] ?>/data"><?= icon('list', 14) ?> Data</a><?php endif; ?>
          <?= status_badge($d['status']) ?>
        </li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Activity</h3></header>
  <?= \ManageHost\Core\View::capture('partials/jobs-table', ['jobs' => $jobs]) ?>
</section>

<?php if ($isAdmin && empty($site['parent_site_id'])): ?>
<section class="card" id="owner">
  <header class="card-head"><h3><?= icon('user') ?> Customer</h3></header>
  <p>This site belongs to <strong><?= ($owner['role'] ?? '') === 'customer' ? e($owner['company'] ?: $owner['name']) : 'WILDYE (internal)' ?></strong>. Administrators keep full access whoever it belongs to; the customer sees it when they sign in.</p>
  <form method="post" action="/sites/<?= (int) $site['id'] ?>/owner" class="inline-form" data-confirm="Move <?= e($site['domain']) ?>, its staging copies, databases and DNS zone to the chosen account?">
    <?= csrf_field() ?>
    <select name="user_id" required>
      <option value="">Choose…</option>
      <option value="<?= (int) $user['id'] ?>">Internal — no customer</option>
      <?php foreach ($customers as $c): if ((int) $c['id'] === (int) $site['user_id']) { continue; } ?>
        <option value="<?= (int) $c['id'] ?>"><?= e($c['company'] ?: $c['name']) ?> (<?= e($c['email']) ?>)<?= $c['view_only'] ? ' · view only' : '' ?></option>
      <?php endforeach; ?>
    </select>
    <button class="btn"><?= icon('user') ?> Change customer</button>
  </form>
  <p class="hint">Moves its staging copies, their databases and the DNS zone too (unless other sites use the zone), and updates both customers' billing. To let a customer see but not change anything, tick “View only” on their account.</p>
</section>
<?php endif; ?>

<section class="card danger-zone">
  <header class="card-head"><h3>Danger zone</h3></header>
  <div class="danger-row">
    <?php if ($isAdmin): ?>
      <form method="post" action="/sites/<?= (int) $site['id'] ?>/action">
        <?= csrf_field() ?>
        <?php if ($site['status'] === 'suspended'): ?>
          <input type="hidden" name="action" value="unsuspend"><button class="btn" <?= $busy ? 'disabled' : '' ?>><?= icon('play') ?> Restore site</button>
        <?php else: ?>
          <input type="hidden" name="action" value="suspend"><button class="btn" <?= $busy || $site['status'] !== 'active' ? 'disabled' : '' ?>><?= icon('pause') ?> Suspend site</button>
        <?php endif; ?>
      </form>
    <?php endif; ?>
    <form method="post" action="/sites/<?= (int) $site['id'] ?>/delete" class="inline-form"
          data-confirm="Delete <?= e($site['domain']) ?>? Its vhost, PHP pool, DNS records and Linux user are removed and its certificate is revoked. Files are archived to the server's backup folder; linked databases are kept."
          data-confirm-type="<?= e($site['domain']) ?>" data-confirm-action="Delete site">
      <?= csrf_field() ?>
      <input name="confirm" placeholder="Type <?= e($site['domain']) ?> to confirm" autocomplete="off" required data-confirm-inline>
      <button class="btn btn-danger" <?= $site['status'] === 'deleting' ? 'disabled' : '' ?>><?= icon('trash') ?> Delete site</button>
    </form>
  </div>
  <p class="hint">Deleting removes the vhost, PHP pool, DNS records and Linux user, revokes the certificate and archives the files to the server's backup folder. Linked databases are kept.</p>
</section>
