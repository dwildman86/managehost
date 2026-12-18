<?php /** @var array $site @var ?array $incident @var array $past @var array $log @var array $parts @var array $servers @var array $events @var array $databases @var bool $wordpress @var bool $wpManaged @var string $defaultAlert @var string $report @var array $secrets @var bool $collecting @var array $errors @var array $old */
$id = (int) $site['id'];
$frozen = !empty($site['frozen_at']);
$open = $incident !== null && $incident['status'] === 'open';
$git = !empty($site['deploy_repo']);
$done = static function (string $kind) use ($log): ?string {
    foreach (array_reverse($log) as $l) {
        if ($l['kind'] === $kind) {
            return substr((string) $l['at'], 0, 16);
        }
    }
    return null;
};
$step = static fn (int $n, string $title, string $anchor) => '<header class="card-head"><h3 id="' . $anchor . '"><span class="muted">Step ' . $n . ' ·</span> ' . e($title) . '</h3></header>';
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Incident response: the steps in docs/INCIDENT-RESPONSE.md, run from here']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'incident']) ?>
<?php if ($collecting): ?><div class="alert alert-info" data-autorefresh="5000">Collecting the evidence on every server holding the site. This page refreshes by itself.</div><?php endif; ?>

<?php foreach ($secrets as $s): ?>
  <?= \ManageHost\Core\View::capture('partials/secret-card', ['secret' => $s, 'note' => 'Nothing in the site\'s settings names this database: put the new password where the app keeps it.']) ?>
<?php endforeach; ?>

<?php if (!$open): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('lock') ?> Start incident response</h3><?= $incident ? status_badge('off', 'Closed') : '' ?></header>
  <p>When you think someone has got in, open an incident. It gets a name (<code>INC-<?= gmdate('Y-m-d') ?>-<?= e($site['domain']) ?></code>), a log of everything done and when, and buttons for the runbook's steps: contain, keep the evidence, rebuild, change every secret, restore, reopen, and the written report.</p>
  <form method="post" action="/sites/<?= $id ?>/incident" class="stack mt">
    <?= csrf_field() ?>
    <label class="field"><span>Time of the first alert or sign (UTC)</span><input name="first_alert_at" type="datetime-local" value="<?= e(str_replace(' ', 'T', $old['first_alert_at'] ?? $defaultAlert)) ?>" required><?= field_error($errors, 'first_alert_at') ?></label>
    <label class="check"><input type="checkbox" name="collect" value="1" checked> <span>Collect the evidence straight away (step 3). It only reads: nothing on the site changes.</span></label>
    <div><button class="btn btn-primary"><?= icon('lock') ?> Open incident</button></div>
  </form>
  <?php if ($past): ?>
    <h4 class="mt">Earlier incidents</h4>
    <ul class="plain-list small">
      <?php foreach ($past as $p): ?><li><a class="link" href="?incident=<?= (int) $p['id'] ?>"><?= e($p['name']) ?></a> · closed <?= e(substr((string) $p['closed_at'], 0, 10)) ?></li><?php endforeach; ?>
    </ul>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php if ($incident !== null): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('file') ?> <?= e($incident['name']) ?></h3><?= $open ? status_badge('failed', 'Open') : status_badge('off', 'Closed') ?></header>
  <p class="small muted">First alert <?= e(substr((string) $incident['first_alert_at'], 0, 16)) ?> UTC · opened <?= e(substr((string) $incident['created_at'], 0, 16)) ?> UTC<?= $frozen ? ' · site frozen' : '' ?><?= !empty($site['compromised_at']) ? ' · marked compromised' : '' ?></p>
</section>

<?php if ($open): ?>
<section class="card" id="contain">
  <?= $step(2, 'Contain', 'contain-h') ?>
  <div class="inline-form">
    <?php if ($frozen): ?>
      <?= status_badge('active', 'Frozen since ' . substr((string) $site['frozen_at'], 0, 16)) ?>
    <?php else: ?>
      <form method="post" action="/sites/<?= $id ?>/freeze" data-confirm="Freeze <?= e($site['domain']) ?>? It goes offline behind a holding page, its processes stop and its databases become read-only."><?= csrf_field() ?><input type="hidden" name="back" value="incident"><input type="hidden" name="reason" value="Incident <?= e($incident['name']) ?>"><button class="btn btn-danger"><?= icon('lock') ?> Freeze the site</button></form>
    <?php endif; ?>
    <?php foreach ($servers as $srv): ?>
      <?php if ($srv['isolated_at']): ?>
        <?= status_badge('failed', e($srv['name']) . ' isolated') ?>
      <?php else: ?>
        <form method="post" action="/servers/<?= (int) $srv['id'] ?>/isolate" data-confirm="Isolate <?= e($srv['name']) ?>? It can only reach the control server, other sites stop being sent to it, and its database account is locked. Do this if root on it may have been taken."><?= csrf_field() ?><input type="hidden" name="reason" value="Incident <?= e($incident['name']) ?>"><button class="btn">Isolate <?= e($srv['name']) ?></button></form>
      <?php endif; ?>
    <?php endforeach; ?>
  </div>
  <form method="post" action="/sites/<?= $id ?>/incident/ban" class="mt">
    <?= csrf_field() ?>
    <label for="ban-ip" class="small"><strong>Ban an address at the edge, on every site, for 30 days</strong></label>
    <div class="inline-form" style="margin-top:6px"><input id="ban-ip" name="ip" placeholder="203.0.113.7 or 203.0.113.0/24" spellcheck="false" required><button class="btn">Ban</button></div>
    <?= field_error($errors, 'ip') ?>
  </form>
  <?php if ($events): ?>
    <details class="mt"><summary class="small">This site's security events (<?= count($events) ?>)</summary>
      <ul class="plain-list small">
        <?php foreach ($events as $ev): ?><li><?= e(substr((string) $ev['occurred_at'], 0, 16)) ?> · <?= status_badge($ev['severity'] === 'critical' ? 'failed' : 'pending', $ev['severity']) ?> <?= e($ev['summary']) ?><?= $ev['client_ip'] ? ' · <code>' . e($ev['client_ip']) . '</code>' : '' ?></li><?php endforeach; ?>
      </ul>
    </details>
  <?php endif; ?>
  <p class="hint">A stolen panel sign-in: deactivate the account under Team, which signs it out everywhere.</p>
</section>
<?php endif; ?>

<section class="card" id="evidence">
  <?= $step(3, 'Keep the evidence', 'evidence-h') ?>
  <p class="small muted">Records what's running and what's on disk, before anything is cleaned: processes, connections, crontabs, timers, sign-ins, every file of the site with its times and owner, checksums of recent files, copies of files that look planted, audit records, the site's logs, the intrusion detector's, the firewall's and nginx's; and on the control server, security events, the audit log and the logs each server sent off as they were written. From 48 hours before the first alert. Each part has a checksum manifest. It only reads.</p>
  <?php if ($open): ?>
    <form method="post" action="/sites/<?= $id ?>/incident/evidence" class="mt"<?= $incident['evidence_status'] === 'ready' ? ' data-confirm="Collect the evidence again? The new collection replaces the archive offered here; the earlier one stays on the control server."' : '' ?>><?= csrf_field() ?><button class="btn<?= $incident['evidence_status'] === 'none' ? ' btn-primary' : '' ?>" <?= $collecting ? 'disabled' : '' ?>><?= icon('download') ?> <?= $incident['evidence_status'] === 'none' ? 'Collect evidence' : 'Collect again' ?></button></form>
  <?php endif; ?>
  <?php if ($parts): ?>
    <div class="table-wrap mt"><table class="table">
      <thead><tr><th>Where</th><th>Status</th><th>What it found</th></tr></thead>
      <tbody>
      <?php foreach ($parts as $p): $sm = $p['summary']; ?>
        <tr>
          <td><?= (int) $p['server_id'] === 0 ? 'Control server (panel records)' : e((string) ($p['server_name'] ?? 'server ' . $p['server_id'])) ?></td>
          <td><?= status_badge(['done' => 'active', 'failed' => 'failed', 'running' => 'pending', 'queued' => 'pending'][$p['status']] ?? 'pending', $p['status']) ?><?= $p['error'] ? '<br><span class="small">' . e((string) $p['error']) . '</span>' : '' ?></td>
          <td class="small"><?php if ((int) $p['server_id'] > 0 && $p['status'] === 'done'): ?>
            <?= (int) ($sm['files'] ?? 0) ?> files listed, <?= (int) ($sm['recent'] ?? 0) ?> recent ones checksummed, <strong><?= (int) ($sm['suspicious_total'] ?? 0) ?> look planted</strong>.
            <?php if (!empty($sm['kept_at'])): ?><br>Kept on that server at <code><?= e((string) $sm['kept_at']) ?></code><?= empty($sm['sent']) ? ' (too large to send: copy it from there)' : '' ?>.<?php endif; ?>
            <?php foreach ((array) ($sm['errors'] ?? []) as $er): ?><br><span class="muted"><?= e((string) $er) ?></span><?php endforeach; ?>
          <?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
    <?php $planted = array_merge(...array_map(static fn ($p) => (array) ($p['summary']['suspicious'] ?? []), $parts ?: [[]])); ?>
    <?php if ($planted): ?>
      <h4 class="mt" id="planted">Files that look planted</h4>
      <p class="small muted">Code or server configuration where the app keeps data (uploads, <code>shared/</code>), code added to a release after it was built, and code changed in the window. Copies are in the evidence (<code>planted.tar.gz</code>). Don't open them in a browser or upload them to public scanners. The first request to each one, and the one just before that wrote it, is usually the way in (step 4).</p>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Changed (UTC)</th><th>File</th><th>Why</th></tr></thead>
        <tbody>
        <?php foreach (array_slice($planted, 0, 200) as $f): ?>
          <tr><td class="small nowrap"><?= e((string) $f['changed']) ?></td><td class="small"><code><?= e((string) $f['path']) ?></code> <span class="muted"><?= (int) $f['size'] ?> B</span></td><td class="small"><?= e((string) $f['why']) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php endif; ?>
  <?php endif; ?>
  <?php if ($incident['evidence_status'] === 'ready'): ?>
    <p class="mt"><a class="btn" href="/sites/<?= $id ?>/incident/<?= (int) $incident['id'] ?>/evidence.tar.gz"><?= icon('download') ?> Download the evidence (<?= e(number_format((int) $incident['evidence_size'] / 1048576, 1)) ?> MB)</a></p>
    <p class="small muted">Kept on the control server at <code><?= e((string) $incident['evidence_path']) ?></code>, sha256 <code class="small"><?= e((string) $incident['evidence_sha256']) ?></code>. Keep one encrypted copy outside the platform and note in the log where it is and who made it.</p>
  <?php elseif ($incident['evidence_status'] === 'failed'): ?>
    <div class="alert alert-error mt">Collecting the evidence failed: <?= e((string) $incident['evidence_error']) ?></div>
  <?php endif; ?>
</section>

<section class="card" id="wayin">
  <?= $step(4, 'Find the way in', 'wayin-h') ?>
  <p class="small muted">Work backwards from the first thing you know happened. Write what you find in the log below.</p>
  <div class="inline-form">
    <a class="btn btn-sm" href="/sites/<?= $id ?>/logs">Site logs</a>
    <a class="btn btn-sm" href="/sites/<?= $id ?>/waf#events">Firewall events</a>
    <a class="btn btn-sm" href="/sites/<?= $id ?>/deploy">Deploys</a>
    <a class="btn btn-sm" href="/sites/<?= $id ?>/packages">Vulnerable packages</a>
    <?php if ($wordpress): ?><a class="btn btn-sm" href="/sites/<?= $id ?>/wordpress">WordPress files and users</a><?php endif; ?>
    <a class="btn btn-sm" href="/sites/<?= $id ?>#access">SSH keys and SFTP</a>
  </div>
</section>

<?php if ($open): ?>
<section class="card" id="rebuild">
  <?= $step(5, 'Rebuild from a clean release', 'rebuild-h') ?>
  <?php if ($git): ?>
    <p class="small muted">Close the way in, then deploy the last known-good commit (or the fix on top of it): every deploy builds a fresh release, nothing is copied from the old one. Clean <code>shared/</code> using the planted files above, and remove releases from before the incident.</p>
    <div class="inline-form">
      <a class="btn btn-sm btn-primary" href="/sites/<?= $id ?>/deploy">Deploy a clean commit</a>
      <?php if (empty($site['code_lock'])): ?><form method="post" action="/sites/<?= $id ?>/waf/code-lock"><?= csrf_field() ?><button class="btn btn-sm" name="code_lock" value="1"><?= icon('lock') ?> Turn on the code lock</button></form><?php else: ?><?= status_badge('active', 'Code lock on') ?><?php endif; ?>
    </div>
  <?php elseif ($wordpress): ?>
    <p class="small muted">Clean copies of WordPress, then of every plugin and theme from WordPress.org, each into an empty folder so nothing planted inside survives. Which ones are switched on doesn't change. Plugins and themes WordPress.org doesn't have (premium, custom) are left as they are and listed in the job's log: reinstall those from their vendor. Then remove PHP from <code>wp-content/uploads</code> using the planted files above, and check WordPress → Users for administrators nobody recognises.</p>
    <?php if ($wpManaged): ?>
      <form method="post" action="/sites/<?= $id ?>/incident/wordpress" data-confirm="Reinstall WordPress, every plugin and every theme from WordPress.org on <?= e($site['domain']) ?>?"><?= csrf_field() ?><button class="btn btn-primary"><?= icon('refresh') ?> Reinstall WordPress, plugins and themes</button></form>
    <?php endif; ?>
  <?php else: ?>
    <p class="small muted">Restore the site's files from the last backup before the first sign, then apply the fix for the way in.</p>
    <a class="btn btn-sm" href="/sites/<?= $id ?>#backups">Backups</a>
  <?php endif; ?>
  <?php if (!empty($site['php_lock'])): ?>
    <form method="post" action="/sites/<?= $id ?>/waf/php-lock" class="mt"><?= csrf_field() ?><button class="btn btn-sm" name="php_lock" value="refresh"><?= icon('refresh') ?> Refresh the PHP lock (once the clean code is live)</button></form>
  <?php endif; ?>
</section>

<section class="card" id="rotate">
  <?= $step(6, 'Change every secret', 'rotate-h') ?>
  <p class="small muted">After the rebuild and before reopening. Assume everything within reach was read. The app's own keys (<code>APP_KEY</code>, JWT and encryption keys) and third-party keys (payments, email, storage) are changed on the <a class="link" href="/sites/<?= $id ?>/environment">Environment</a> tab, after revoking the old ones at each provider. The decoy credentials stay as they are.</p>
  <form method="post" action="/sites/<?= $id ?>/incident/rotate" class="stack mt" data-confirm="Change the secrets ticked for <?= e($site['domain']) ?>?">
    <?= csrf_field() ?>
    <?php foreach (\ManageHost\Security\Incidents::ROTATE as $k => $label):
        $applies = match ($k) { 'wordpress_salts' => $wordpress, 'deploy_key', 'webhook' => $git, 'databases' => $databases !== [], default => true };
        if (!$applies) { continue; } ?>
      <label class="check"><input type="checkbox" name="rotate[]" value="<?= e($k) ?>" checked> <span><?= e($label) ?><?= $k === 'databases' ? ' <span class="muted small">(' . e(implode(', ', array_column($databases, 'name'))) . ')</span>' : '' ?></span></label>
    <?php endforeach; ?>
    <?= field_error($errors, 'rotate') ?>
    <div><button class="btn btn-primary"><?= icon('key') ?> Change them</button> <?php if ($t = $done('rotate')): ?><span class="small muted">last done <?= e($t) ?> UTC</span><?php endif; ?></div>
  </form>
</section>

<section class="card" id="restore">
  <?= $step(7, 'Restore damaged data', 'restore-h') ?>
  <p class="small muted">Agree the moment with the customer, then put each database back to one second before the first damaging change (any second of the last 7 days). A backup of the database as it is now is kept first. Uploaded files come back from the last backup before the moment.</p>
  <div class="inline-form">
    <a class="btn btn-sm" href="/databases">Databases → Restore to a moment</a>
    <a class="btn btn-sm" href="/sites/<?= $id ?>#backups">Backups → Restore files</a>
  </div>
</section>

<section class="card" id="reopen">
  <?= $step(8, 'Reopen', 'reopen-h') ?>
  <p class="small muted">Once the way in is closed, the site is rebuilt and every secret is changed. Tighten what would have stopped it (PHP lock, code lock, firewall blocking, outbound allowlist) and watch its events closely for 72 hours.</p>
  <div class="inline-form">
    <a class="btn btn-sm" href="/sites/<?= $id ?>/waf">Firewall and locks</a>
    <?php if ($frozen): ?><form method="post" action="/sites/<?= $id ?>/unfreeze" data-confirm="Unfreeze <?= e($site['domain']) ?>? Do this once the way in is closed and its passwords and keys are changed."><?= csrf_field() ?><input type="hidden" name="back" value="incident"><button class="btn btn-sm btn-primary">Unfreeze</button></form><?php endif; ?>
    <?php if (!empty($site['compromised_at'])): ?><form method="post" action="/sites/<?= $id ?>/compromised/clear" data-confirm="Mark <?= e($site['domain']) ?> as clean?"><?= csrf_field() ?><input type="hidden" name="back" value="incident"><button class="btn btn-sm">Mark as clean</button></form><?php endif; ?>
    <form method="post" action="/sites/<?= $id ?>/incident/close" data-confirm="Close <?= e($incident['name']) ?>? Its log and evidence are kept."><?= csrf_field() ?><button class="btn btn-sm">Close the incident</button></form>
  </div>
</section>
<?php endif; ?>

<section class="card" id="log">
  <header class="card-head"><h3><?= icon('file') ?> Incident log</h3><span class="muted small">times in UTC; it becomes the report's timeline</span></header>
  <?php if ($open): ?>
    <form method="post" action="/sites/<?= $id ?>/incident/note" class="inline-form">
      <?= csrf_field() ?>
      <input name="text" aria-label="Note" placeholder="What you saw, did or decided, and why" maxlength="5000" required>
      <button class="btn">Add</button>
    </form>
    <?= field_error($errors, 'text') ?>
  <?php endif; ?>
  <ul class="plain-list small mt">
    <?php foreach (array_reverse($log) as $l): ?>
      <li><span class="muted nowrap"><?= e(substr((string) $l['at'], 0, 16)) ?></span> <span class="chip"><?= e((string) $l['kind']) ?></span> <?= nl2br(e((string) $l['text'])) ?><?= $l['user_name'] ? ' <span class="muted">· ' . e((string) $l['user_name']) . '</span>' : '' ?></li>
    <?php endforeach; ?>
  </ul>
</section>

<section class="card" id="report">
  <?= $step(9, 'Tell the customer, in writing', 'report-h') ?>
  <p class="small muted">Within 24 hours: phone and email the customer's named contact. If personal data may have been read, they may have to tell the ICO within 72 hours. The written report within 5 working days: this draft has the timeline filled in from the log; complete the rest.</p>
  <textarea class="plain textarea-code" rows="18" readonly spellcheck="false"><?= e($report) ?></textarea>
  <button type="button" class="btn btn-sm mt" data-copy="<?= e($report) ?>" data-copy-label>Copy the report</button>
</section>
<?php endif; ?>
