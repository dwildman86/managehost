<?php /** @var array $site @var bool $applies @var ?string $cloudUser @var string $config @var array $jobs @var array $databases @var ?array $accounts @var string $prefix @var array $errors @var array $old */
$id = (int) $site['id'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'desk-cloud: its code, its settings and its own account']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'desk-cloud']) ?>

<?php if (!$applies): ?>
<section class="card"><p class="muted">This is for GhostParse Desk cloud sites (Deployments → application preset).</p></section>
<?php else: ?>
<section class="card">
  <header class="card-head"><h3><?= icon('lock') ?> Two accounts</h3></header>
  <dl class="kv kv-wide">
    <dt>Desk</dt><dd><code><?= e((string) $site['system_user']) ?></code>: Desk's PHP, its releases (read-only with the code lock), every organisation's scheduled work</dd>
    <dt>desk-cloud</dt><dd><code><?= e((string) $cloudUser) ?></code>: the billing site, the platform's own scheduler (billing, backups, alerts), console commands starting <code>desk-cloud</code></dd>
    <dt>Only desk-cloud reads</dt><dd><code>admin.php</code>: Stripe's key, GhostParse's reseller key, the MySQL account that creates databases</dd>
    <dt>Folder</dt><dd><code>~/<?= e(\ManageHost\Provisioning\AppPresets::CLOUD_DIR) ?>/</code> (root's: neither account can change its code or settings)</dd>
  </dl>
  <?php if (empty($site['code_lock'])): ?>
  <p class="alert alert-warning">The code lock is off. desk-cloud's account runs Desk's code when it sets organisations up, so switch the code lock on (Firewall tab): otherwise anything that gets into Desk could change that code and reach desk-cloud's keys.</p>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('git') ?> Code</h3></header>
  <form method="post" action="/sites/<?= $id ?>/desk-cloud/code" class="grid-2">
    <?= csrf_field() ?>
    <label class="field"><span>Repository</span><input name="repo" value="<?= e((string) ($old['repo'] ?? $site['desk_cloud_repo'] ?? '')) ?>" placeholder="git@github.com:you/desk-cloud.git" spellcheck="false" autocomplete="off" required><?= field_error($errors, 'repo') ?></label>
    <label class="field"><span>Branch</span><input name="branch" value="<?= e((string) ($old['branch'] ?? $site['desk_cloud_branch'] ?? 'main')) ?>" spellcheck="false" autocomplete="off"><?= field_error($errors, 'branch') ?></label>
    <div class="actions"><button class="btn">Save</button></div>
  </form>
  <?php if (!empty($site['desk_cloud_key_public'])): ?>
  <p class="muted small">Deploy key (add it at the repository, read-only):</p>
  <code class="copyable small block" data-copy="<?= e((string) $site['desk_cloud_key_public']) ?>"><?= e((string) $site['desk_cloud_key_public']) ?></code>
  <form method="post" action="/sites/<?= $id ?>/desk-cloud/update" class="actions">
    <?= csrf_field() ?>
    <button class="btn btn-primary">Update code</button>
    <span class="muted small">Fetches the branch onto every server, swaps it in whole, then runs <code>desk-cloud migrate</code>.</span>
  </form>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('database') ?> Database accounts</h3></header>
  <?php if ($accounts !== null): ?>
  <div class="alert alert-warning">
    <p><strong>Shown once.</strong> Paste these into <code>admin.php</code> below (replacing its <code>'db'</code> and <code>'mysql_admin'</code> lines), then <strong>Save and send to the servers</strong>. <code>config.php</code>'s reader line is already filled in.</p>
    <?php $snippet = "    'db' => ['host' => " . var_export($accounts['host'], true) . ", 'port' => 3306, 'name' => " . var_export($accounts['database'], true) . ", 'user' => " . var_export($accounts['rw_user'], true) . ", 'pass' => " . var_export($accounts['rw_pass'], true) . "],\n"
        . "    'mysql_admin' => ['host' => " . var_export($accounts['host'], true) . ", 'port' => 3306, 'user' => " . var_export($accounts['admin'], true) . ", 'pass' => " . var_export($accounts['admin_pass'], true) . "],"; ?>
    <pre class="copyable small secret" data-copy="<?= e($snippet) ?>"><?= e($snippet) ?></pre>
  </div>
  <?php endif; ?>
  <p class="muted small">Desk cloud's registry needs three MySQL accounts. ManageHost makes them on the registry's database server: the database's own user (read-write, for desk-cloud) gets a new password; <code><?= e($prefix) ?>_ro</code> can only read the registry (Desk finds organisations with it); <code><?= e($prefix) ?>_admin</code> creates each organisation's database and user (<code>desk_o1</code>, <code>desk_o2</code> …) and can reach no other database.</p>
  <?php $linked = array_values(array_filter($databases, static fn ($d) => $d['status'] === 'active')); ?>
  <?php if ($linked === []): ?>
  <p class="muted">First create the registry: <a href="/databases">Databases</a> → new database, linked to this site.</p>
  <?php else: ?>
  <form method="post" action="/sites/<?= $id ?>/desk-cloud/accounts" class="actions" data-confirm="Create the accounts? Run again, all three get new passwords: paste the new admin.php lines and save, or desk-cloud stops reaching its database.">
    <?= csrf_field() ?>
    <label class="field"><span>Registry database</span><select name="database_id"><?php foreach ($linked as $d): ?><option value="<?= (int) $d['id'] ?>"><?= e((string) $d['name']) ?></option><?php endforeach; ?></select><?= field_error($errors, 'database_id') ?></label>
    <button class="btn btn-primary">Create accounts</button>
  </form>
  <?php endif; ?>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('key') ?> Settings</h3></header>
  <form method="post" action="/sites/<?= $id ?>/desk-cloud/settings">
    <?= csrf_field() ?>
    <label class="field"><span><code>config.php</code> <span class="muted">(Desk reads it too: no secrets beyond the registry's read-only user)</span></span>
      <textarea name="config" rows="18" spellcheck="false" class="textarea-code w-full"><?= e((string) ($old['config'] ?? $config)) ?></textarea><?= field_error($errors, 'config') ?></label>
    <label class="field"><span><code>admin.php</code> <span class="muted"><?= !empty($site['desk_cloud_admin_sealed']) ? '(saved ' . e((string) $site['desk_cloud_settings_at']) . ' UTC: never shown again; leave empty to keep it, or paste a whole new one)' : '(from desk-cloud\'s config/admin.example.php)' ?></span></span>
      <textarea name="admin" rows="10" spellcheck="false" autocomplete="off" class="textarea-code w-full" placeholder="<?= !empty($site['desk_cloud_admin_sealed']) ? '•••••• unchanged' : "<?php\nreturn [ … ];" ?>"></textarea><?= field_error($errors, 'admin') ?></label>
    <p class="muted small">Platform key: <?= !empty($site['desk_cloud_platform_key_sealed']) ? 'made, kept sealed here and on each server as <code>platform.key</code>.' : 'made when you first save.' ?> Every organisation's secrets and backups are sealed with it; ManageHost keeps it in its vault as well as on the servers, and never changes it.</p>
    <div class="actions"><button class="btn btn-primary">Save and send to the servers</button></div>
  </form>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('terminal') ?> Commands</h3></header>
  <p class="muted small">On the Console tab, as desk-cloud's account: <code>desk-cloud health</code>, <code>desk-cloud org:list</code>, <code>desk-cloud billing:sync</code>, <code>desk-cloud console:link --as=you</code>, <code>desk-cloud backup:restore &lt;slug&gt; &lt;id&gt; --yes</code>.</p>
  <?php if ($jobs !== []): ?>
  <table class="table">
    <thead><tr><th>Job</th><th>What</th><th>Status</th><th>When</th><th>Result</th></tr></thead>
    <tbody>
    <?php foreach ($jobs as $j): ?>
      <tr><td>#<?= (int) $j['id'] ?></td><td><?= e(job_label((string) $j['type'])) ?></td><td><?= status_badge((string) $j['status']) ?></td><td><?= e((string) $j['created_at']) ?></td>
        <td class="small"><?= e(mb_substr(trim((string) $j['log']), -300)) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</section>
<?php endif; ?>
