<?php /** @var ?string $build @var array $stopped @var array $cloud @var string|null $cloudUnavailable @var array $nodes @var array|null $shown @var string|null $key @var string $controlUrl @var array $config @var array $sites @var array $errors @var array $old */
use ManageHost\Edge\EdgeNodes;
use ManageHost\Edge\EdgeSwitch;
$inService = array_values(array_filter($nodes, static fn ($n) => $n['status'] === 'active'));
?>
<div class="page-head">
  <div>
    <h1>Edge servers</h1>
    <p class="muted">The WILDYE firewall: our own edge in front of the sites set to use it, in place of Cloudflare's proxy.</p>
  </div>
  <div class="site-actions"><a class="btn" href="/edge/learned"><?= icon('activity') ?> Learned rules</a> <a class="btn" href="/edge/rollout"><?= icon('layers') ?> Roll-out</a></div>
</div>

<?php if ($shown !== null && $key !== null): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('key') ?> Set up <?= e($shown['name']) ?></h3></header>
    <p>This key is shown <strong>once</strong>. On the edge server (Ubuntu, as root), with the <code>wildye-firewall</code> repository:</p>
<pre class="copyable small secret log-pre">sh deploy/build.sh &amp;&amp; sh deploy/install.sh dist/wfw-linux-amd64
printf '%s\n' '<?= e($key) ?>' &gt; /etc/wildye-firewall/control.key
cat &gt; /etc/wildye-firewall/config.json &lt;&lt;'JSON'
{"node": "<?= e($shown['name']) ?>", "control": {"url": "<?= e($controlUrl) ?>"}}
JSON
chown wfw:wfw /etc/wildye-firewall/*; chmod 600 /etc/wildye-firewall/*
systemctl restart wildye-firewall</pre>
    <p class="hint">It fetches the rest of its config from the panel within <?= (int) $config['interval_seconds'] ?> seconds and shows as connected below. It takes no visitors until you put it in service.<?= $controlUrl === '' ? ' <strong>Set app.panel_domain (or edge_firewall.control_url) first: the panel\'s address isn\'t known.</strong>' : '' ?></p>
  </section>
<?php endif; ?>

<?php if ($inService === [] && $sites !== []): ?>
  <div class="alert alert-warning">No edge server is in service, but sites use the WILDYE firewall.</div>
<?php elseif (count($inService) === 1): ?>
  <div class="alert alert-info">One edge server in service. With only one, it is a single point of failure for every site behind it: add a second, in another zone.</div>
<?php endif; ?>
<?php if ((string) $config['acme_email'] === ''): ?>
  <div class="alert alert-info">Set <code>edge_firewall.acme_email</code> in the panel's config so Let's Encrypt can warn about certificate problems.</div>
<?php endif; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('server') ?> Servers</h3><span class="muted small"><?= count($inService) ?> in service</span>
    <?php $behind = array_filter($nodes, static fn ($n) => \ManageHost\Edge\EdgeUpdates::cannot($n) === null && (\ManageHost\Edge\EdgeUpdates::outdated($n, $build) || \ManageHost\Edge\EdgeUpdates::needsRestart($n))); ?>
    <?php if ($behind !== []): ?>
      <form method="post" action="/edge/servers/update-all" class="inline" data-confirm="Update <?= count($behind) ?> edge server(s) in place, one at a time? Each leaves DNS, takes the newest build (and restarts if it needs to), and comes back once sites answer through it before the next one starts. Addresses don't change."><?= csrf_field() ?>
        <button class="btn btn-sm"><?= icon('download') ?> Update all in place (<?= count($behind) ?>)</button>
      </form>
    <?php endif; ?></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Name</th><th>Address</th><th>State</th><th>Last heard</th><th>Version</th><th>Sites loaded</th><th>Requests</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($nodes as $n):
        $report = json_decode((string) $n['report'], true) ?: [];
        $online = EdgeNodes::online($n);
        $counts = (array) ($report['counts'] ?? []);
        $blocked = 0;
        foreach ($counts as $k => $v) {
            if (preg_match('/\|(block|rate_limited|banned)$/', (string) $k)) {
                $blocked += (int) $v;
            }
        } ?>
      <tr>
        <td><a class="link" href="/edge/servers/<?= (int) $n['id'] ?>"><strong><?= e($n['name']) ?></strong></a><?php if ($n['provider'] === 'katapult'): ?><div class="small muted">Katapult<?= $n['data_center'] ? ' · ' . e((string) $n['data_center']) : '' ?></div><?php endif; ?></td>
        <td class="small"><?= $n['ipv4'] !== '' ? '<code>' . e($n['ipv4']) . '</code>' : '<span class="muted">not built yet</span>' ?><?= $n['ipv6'] ? '<br><code>' . e($n['ipv6']) . '</code>' : '' ?></td>
        <td><?php if ($n['provider'] === 'katapult' && in_array($n['provider_state'], ['creating', 'building', 'installing', 'failed', 'destroying'], true)): ?>
              <?= status_badge($n['provider_state'] === 'failed' ? 'failed' : 'provisioning', match ($n['provider_state']) { 'creating' => 'Creating', 'building' => 'Building', 'installing' => 'Installing', 'failed' => 'Failed', default => 'Removing' }) ?>
              <div class="small muted" <?= $n['provider_state'] !== 'failed' ? 'data-autorefresh="15000"' : '' ?>><?= e((string) $n['provider_message']) ?></div>
            <?php elseif ($n['status'] === 'active' && in_array($n['update_state'] ?? null, \ManageHost\Edge\EdgeUpdates::OUT_OF_DNS, true)): ?><?= status_badge('provisioning', 'Updating in place') ?><div class="small muted" data-autorefresh="30000"><?= e((string) $n['update_message']) ?></div>
            <?php elseif ($n['status'] === 'active' && !empty($n['down_since'])): ?><?= status_badge('error', 'Not answering visitors') ?><br><span class="small text-danger">Out of DNS since <?= e(substr((string) $n['down_since'], 0, 16)) ?> UTC</span>
            <?php elseif ($n['status'] === 'active'): ?><?= status_badge($online ? 'active' : 'error', $online ? 'In service' : 'In service, not heard from') ?>
            <?php elseif ($n['status'] === 'paused'): ?><?= status_badge('off', 'Out of service') ?>
            <?php else: ?><?= status_badge($online ? 'pending' : 'off', $online ? 'Connected, not in service' : 'Waiting to connect') ?><?php endif; ?></td>
        <td class="small muted nowrap"><?= $n['last_seen_at'] ? e(time_ago($n['last_seen_at'])) : 'never' ?></td>
        <td class="small"><?= e($n['version'] ?? '—') ?><?php if ($build !== null && !empty($n['version']) && !str_starts_with($build, (string) $n['version']) && !str_starts_with((string) $n['version'], $build)): ?> <span class="badge badge-warning">update</span><?php endif; ?><?php $sysr = $report['system'] ?? null; if (is_array($sysr) && ((int) ($sysr['security_updates'] ?? 0) > 0 || !empty($sysr['reboot_required']))): ?><br><span class="text-warning"><?= (int) ($sysr['security_updates'] ?? 0) > 0 ? (int) $sysr['security_updates'] . ' security update(s)' : 'restart needed' ?></span><?php endif; ?><?php if (isset($n['geo'])): $missing = array_diff(\ManageHost\Edge\EdgeData::NAMES, array_filter(explode(',', (string) $n['geo']))); ?><br><span class="<?= $missing ? 'text-warning' : 'muted' ?>"><?= $missing ? 'no ' . e(implode(', ', $missing)) . ' data' : 'geo data loaded' ?></span><?php endif; ?></td>
        <td><?= count((array) ($report['sites'] ?? [])) ?></td>
        <td class="small"><?= isset($counts['requests']) ? e(number_format((int) $counts['requests'])) . ' · ' . e(number_format($blocked)) . ' stopped' : '—' ?><div class="muted">since it started</div></td>
        <td class="right nowrap">
          <?php $building = $n['provider'] === 'katapult' && in_array($n['provider_state'], ['creating', 'building', 'installing', 'destroying'], true); ?>
          <?php if ($building): ?>
          <?php elseif ($n['status'] !== 'active'): ?>
            <form method="post" action="/edge/servers/<?= (int) $n['id'] ?>/status" class="inline" data-confirm="Put <?= e($n['name']) ?> in service? Sites on the WILDYE firewall will point at it too."><?= csrf_field() ?><input type="hidden" name="status" value="active"><button class="btn btn-sm" <?= $online ? '' : 'disabled title="Not connected yet"' ?>>Put in service</button></form>
          <?php else: ?>
            <form method="post" action="/edge/servers/<?= (int) $n['id'] ?>/status" class="inline" data-confirm="Take <?= e($n['name']) ?> out of service? DNS stops pointing at it."><?= csrf_field() ?><input type="hidden" name="status" value="paused"><button class="btn btn-sm btn-ghost">Take out of service</button></form>
          <?php endif; ?>
          <?php if (!$building): ?>
          <form method="post" action="/edge/servers/<?= (int) $n['id'] ?>/key" class="inline" data-confirm="Make a new key for <?= e($n['name']) ?>? The old one stops working at once, so the server can't fetch its config until you put the new one on it."><?= csrf_field() ?><button class="btn btn-sm btn-ghost">New key</button></form>
          <?php endif; ?>
          <?php if ($n['provider'] === 'katapult' && $n['provider_state'] !== 'destroying'): ?>
          <form method="post" action="/edge/servers/<?= (int) $n['id'] ?>/destroy" class="inline" data-confirm="Remove <?= e($n['name']) ?>? It is taken out of DNS, and its Katapult server is deleted."><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Remove</button></form>
          <?php elseif ($n['provider'] !== 'katapult'): ?>
          <form method="post" action="/edge/servers/<?= (int) $n['id'] ?>/status" class="inline" data-confirm="Retire <?= e($n['name']) ?>? It is removed from DNS and can no longer connect."><?= csrf_field() ?><input type="hidden" name="status" value="retired"><button class="btn btn-sm btn-ghost">Retire</button></form>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if ($nodes === []): ?><tr><td colspan="8" class="muted center">No edge servers yet.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('shield') ?> What the WILDYE edge stopped</h3><a class="link small" href="/security/edge">With Cloudflare's, by zone</a></header>
  <p class="muted small">Blocks, challenges, rate limits and bans on the edge servers, in 15-minute buckets (the current one appears when it closes). Click a server above for its performance and updates.</p>
</section>
<?= \ManageHost\Core\View::capture('partials/edge-overview', ['o' => $stopped, 'showZone' => true]) ?>

<section class="card">
  <header class="card-head"><h3><?= icon('cloud') ?> Build edge servers on Katapult</h3></header>
  <?php if ($cloudUnavailable !== null): ?>
    <p class="muted"><?= e($cloudUnavailable) ?> See <em>docs/EDGE.md</em>.</p>
  <?php else:
      $live = count(array_filter($nodes, static fn ($n) => $n['status'] !== 'retired' && !in_array($n['provider_state'] ?? null, ['failed', 'destroying', 'destroyed'], true)));
      $missing = max(0, (int) $cloud['count'] - $live); ?>
    <?php if ($missing > 0): ?>
      <form method="post" action="/edge/servers/katapult/build" class="stack" data-confirm="Build <?= $missing ?> edge server<?= $missing === 1 ? '' : 's' ?> on Katapult? Each is billed by Katapult like any other server, goes on the allowlist and into service by itself.">
        <?= csrf_field() ?>
        <p><strong><?= $live ?> of <?= (int) $cloud['count'] ?> edge servers.</strong> One click builds the <?= $missing === 1 ? 'missing one' : $missing . ' missing' ?>: Katapult builds <?= $missing === 1 ? 'it' : 'them' ?>, <?= $missing === 1 ? 'its' : 'their' ?> IPv4 and IPv6 go on address list <?= e(implode(', ', $cloud['address_lists']) ?: 'none') ?> so the servers' security group lets <?= $missing === 1 ? 'it' : 'them' ?> in, <?= $missing === 1 ? 'it installs' : 'they install' ?> the WILDYE firewall and <?= $missing === 1 ? 'goes' : 'go' ?> into service.</p>
        <?= field_error($errors, 'edge') ?>
        <div><button class="btn btn-primary"><?= icon('plus') ?> Build edge firewalls</button></div>
      </form>
    <?php else: ?>
      <p><strong><?= $live ?> of <?= (int) $cloud['count'] ?> edge servers</strong> are built or being built. Their addresses are on address list <?= e(implode(', ', $cloud['address_lists']) ?: 'none') ?>.</p>
    <?php endif; ?>
    <details class="stack"><summary class="small">Build one more by hand</summary>
    <form method="post" action="/edge/servers/katapult" class="stack" data-confirm="Create a new edge server on Katapult? It is billed by Katapult like any other server.">
      <?= csrf_field() ?>
      <div class="grid-2 tight">
        <label class="field"><span>Data centre</span>
          <select name="data_center"><option value="">The one with fewest edges</option>
            <?php foreach ($cloud['data_centers'] as $dc): ?><option value="<?= e($dc) ?>"><?= e($dc) ?></option><?php endforeach; ?>
          </select><?= field_error($errors, 'data_center') ?></label>
        <label class="check"><input type="checkbox" name="put_in_service" value="1"> <span>Put it in service once it is ready</span></label>
      </div>
      <?= field_error($errors, 'edge') ?>
      <div><button class="btn btn-sm"><?= icon('plus') ?> Create</button></div>
    </form>
    </details>
    <p class="hint">Katapult builds the server (<?= e($cloud['package'] !== '' ? $cloud['package'] : 'the smallest package with at least ' . rtrim(rtrim(number_format($cloud['memory_gb'], 1), '0'), '.') . ' GB and ' . (int) $cloud['cpu_cores'] . ' cores') ?>), which then installs the WILDYE firewall from this panel's build, using a single-use key that only works from its own address, and starts fetching its config. About 5 minutes. Keep at least two, so one can fail or be updated while the other serves. Removing an edge here takes its addresses off the address list too.<?= count($cloud['data_centers']) === 1 ? ' With one data centre they share its network, so an outage of the whole data centre takes both (and the sites behind them) down.' : '' ?></p>
  <?php endif; ?>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('plus') ?> Add an edge server you set up yourself</h3></header>
    <form method="post" action="/edge/servers" class="stack">
      <?= csrf_field() ?>
      <label class="field"><span>Name</span><input name="name" value="<?= e($old['name'] ?? '') ?>" placeholder="edge-lon-1" required><?= field_error($errors, 'name') ?></label>
      <div class="grid-2 tight">
        <label class="field"><span>Public IPv4</span><input name="ipv4" value="<?= e($old['ipv4'] ?? '') ?>" required><?= field_error($errors, 'ipv4') ?></label>
        <label class="field"><span>Public IPv6 <span class="muted">(optional)</span></span><input name="ipv6" value="<?= e($old['ipv6'] ?? '') ?>"><?= field_error($errors, 'ipv6') ?></label>
      </div>
      <div><button class="btn btn-sm">Add</button></div>
    </form>
    <p class="hint">A small Katapult server is enough to start (2 cores, 2 GB). Run at least two, in different zones: visitors' browsers try the next address if one doesn't answer.</p>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('globe') ?> Sites not on Cloudflare</h3></header>
    <?php if ($sites): ?>
      <ul class="plain-list">
        <?php foreach ($sites as $s): ?>
          <li><a class="link" href="/sites/<?= (int) $s['id'] ?>/edge"><?= e($s['domain']) ?></a> – <?= e(EdgeSwitch::label((string) $s['edge'])) ?><?= $s['edge'] === 'wildye' && $s['edge_mode'] !== 'normal' ? ' <span class="badge">' . e(str_replace('_', ' ', (string) $s['edge_mode'])) . '</span>' : '' ?><?= !empty($s['edge_fallback_at']) ? ' <span class="badge badge-warning">on Cloudflare while the edge is down</span>' : '' ?><?= $s['edge_target'] ? ' <span class="badge">moving to ' . e(EdgeSwitch::label((string) $s['edge_target'])) . '</span>' : '' ?></li>
        <?php endforeach; ?>
      </ul>
    <?php else: ?>
      <p class="muted">Every site uses Cloudflare. Choose per site on its <em>Edge</em> page.</p>
    <?php endif; ?>
    <p class="hint">The edge servers fetch their config from <code><?= e($controlUrl ?: '(panel address not set)') ?></code> every <?= (int) $config['interval_seconds'] ?> seconds and report what they stopped, which shows in Edge security, the threat map and the HUD with Cloudflare's. Addresses an edge bans are banned platform-wide.</p>
  </section>
</div>
