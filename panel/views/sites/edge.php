<?php /** @var bool $ownDns @var array $ownDnsRecords @var array $site @var array $nodes @var bool $anyNodes @var array $rules @var array $recent @var array $older @var string|null $unsupported @var bool $katapultDns @var array|null $rollout @var array $monitored @var bool $pending @var array $user @var array $errors @var array $old */
use ManageHost\Edge\EdgeRules;
use ManageHost\Edge\EdgeSwitch;
$id = (int) $site['id'];
$edge = (string) $site['edge'];
$target = $site['edge_target'];
$choices = [
    'cloudflare' => ['Cloudflare', 'cloud', "Cloudflare's proxy and firewall in front, as before. Hides the servers' addresses and absorbs very large floods. Cloudflare's rules and Under Attack mode apply."],
    'wildye' => ['WILDYE firewall', 'shield', 'Our own edge servers in front: our rule set, this site\'s rules below, rate limits, bans shared across the platform, and our Under Attack check. No Cloudflare in the path.'],
];
// Direct is retired; shown only to a site still on it, so it can be moved off.
if ($edge === 'direct') {
    $choices['direct'] = ['Direct (retired)', 'server', 'No proxy: the servers\' addresses are public. Move this site behind Cloudflare or the WILDYE firewall.'];
}
$ruleNames = [];
foreach ($rules as $r) {
    $ruleNames['r' . $r['id']] = (string) $r['description'];
}
$verdicts = ['block' => 'Blocked', 'rate_limited' => 'Rate limited', 'banned' => 'Banned address', 'challenge' => 'Browser check'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'What stands in front of the site: Cloudflare or the WILDYE firewall']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'edge']) ?>

<?php if ($target !== null): ?>
  <div class="alert alert-info" <?= $pending ? 'data-autorefresh="5000"' : '' ?>>
    <strong>Moving to <?= e(EdgeSwitch::label((string) $target)) ?>.</strong> <?= e((string) ($site['edge_message'] ?? '')) ?>
    <?php if (!$pending): ?>
      <form method="post" action="/sites/<?= $id ?>/edge/cancel" class="inline" data-confirm="Cancel the switch? The site stays on <?= e(EdgeSwitch::label($edge)) ?>."><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Cancel the switch</button></form>
    <?php endif; ?>
  </div>
<?php elseif ($site['edge_message']): ?>
  <div class="alert alert-info"><?= e((string) $site['edge_message']) ?></div>
<?php elseif ($pending): ?>
  <div class="alert alert-info" data-autorefresh="5000">Closing the old way in on the site's servers…</div>
<?php endif; ?>
<?php if (!empty($rollout)): ?>
  <div class="alert alert-info">In the <a class="link" href="/edge/rollout">edge roll-out</a>: <?= e(match ($rollout['status']) {
      'queued' => 'waiting its turn to move, in monitor mode first.',
      'switching' => 'moving to the WILDYE firewall in monitor mode.',
      'monitoring' => 'on the WILDYE firewall in monitor mode until ' . $rollout['monitor_until'] . ' UTC: nothing is blocked; failing checks put it back on Cloudflare.',
      default => 'monitor period over, waiting to be promoted.',
  }) ?></div>
<?php endif; ?>
<?php if (!empty($ownDns)): ?>
  <?= \ManageHost\Core\View::capture('partials/own-dns', ['site' => $site, 'records' => $ownDnsRecords]) ?>
<?php endif; ?>
<?php if ($site['cert_renew_error']): ?>
  <div class="alert alert-warning">Certificate renewal failed: <?= e((string) $site['cert_renew_error']) ?></div>
<?php endif; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('globe') ?> In front of the site</h3><span class="muted small">certificate: <?= match ($site['cert_issuer']) { 'letsencrypt' => "Let's Encrypt", 'platform' => 'platform CA (edge to servers)', default => 'Cloudflare Origin CA' } ?><?= $site['cert_expires_at'] ? ', until ' . e(substr((string) $site['cert_expires_at'], 0, 10)) : '' ?></span></header>
  <div class="<?= count($choices) === 3 ? 'grid-3' : 'grid-2' ?>">
    <?php foreach ($choices as $key => [$label, $ic, $text]):
        $current = $key === $edge && $target === null;
        $blocked = $key !== 'cloudflare' && $unsupported !== null;
        $noProxy = $key === 'cloudflare' && (!empty($katapultDns) || !empty($ownDns));
        $noEdges = $key === 'wildye' && !$anyNodes; ?>
      <div class="card <?= $current ? 'card-selected' : '' ?>">
        <h4><?= icon($ic) ?> <?= e($label) ?> <?= $current ? status_badge('active', 'In use') : '' ?></h4>
        <p class="small"><?= e($text) ?></p>
        <?php if (!$current && $target === null): ?>
          <?php if ($blocked): ?>
            <p class="small muted"><?= e($unsupported) ?></p>
          <?php elseif ($noProxy): ?>
            <p class="small muted"><?php if (!empty($ownDns)): ?>The customer keeps this domain's DNS and points it at the WILDYE edge: Cloudflare can only proxy DNS it answers.<?php else: ?>Katapult answers this domain's DNS, and only Cloudflare's DNS can proxy. <?php if (($user['role'] ?? '') === 'admin'): ?><a class="link" href="/dns/<?= (int) $site['zone_id'] ?>#dns-provider">Move the DNS back to Cloudflare</a> first.<?php endif; ?><?php endif; ?></p>
          <?php elseif ($noEdges): ?>
            <p class="small muted">No edge server is in service yet. <a class="link" href="/edge">Add one</a>.</p>
          <?php else: ?>
            <form method="post" action="/sites/<?= $id ?>/edge/switch" data-confirm="Move <?= e($site['domain']) ?> to <?= e(EdgeSwitch::label($key)) ?>? <?= $key !== 'cloudflare' && $site['cert_issuer'] !== 'letsencrypt' ? "Its servers get a Let's Encrypt certificate first. " : '' ?>DNS changes once everything is ready; visitors keep getting through.">
              <?= csrf_field() ?><input type="hidden" name="edge" value="<?= e($key) ?>">
              <button class="btn btn-sm">Use <?= e($label) ?></button>
            </form>
          <?php endif; ?>
        <?php endif; ?>
      </div>
    <?php endforeach; ?>
  </div>
  <p class="hint"><?php if (!empty($ownDns)): ?>The customer's DNS points at the edge servers' addresses, so the site stays on the WILDYE firewall. <?php else: ?>DNS stays in the site's Cloudflare zone whichever you choose; only its records change. Records that don't go through Cloudflare last <?= (int) \ManageHost\Edge\EdgeNodes::config()['ttl'] ?> seconds, so switching back is quick. <?= ($site['dns_state'] ?? 'live') !== 'live' ? 'This site isn\'t live yet: the choice takes effect when it goes live.' : '' ?><?php endif; ?></p>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('shield') ?> WILDYE firewall settings</h3><?= $edge === 'wildye' ? status_badge($site['edge_mode'] === 'normal' ? 'active' : 'pending', ucfirst(str_replace('_', ' ', (string) $site['edge_mode']))) : '<span class="muted small">used when the site is on the WILDYE firewall</span>' ?></header>
    <form method="post" action="/sites/<?= $id ?>/edge/settings" class="stack">
      <?= csrf_field() ?>
      <fieldset class="stack tight bare-fieldset">
        <legend class="small muted">Mode</legend>
        <?php foreach (['normal' => ['Normal', 'rules, rate limits and our rule set block attacks'], 'monitor' => ['Monitor', 'log what would be blocked, block nothing (try this first)'], 'under_attack' => ['Under Attack', 'every visitor passes a browser check first (about a second)'], 'off' => ['Off', 'pass everything on, no firewall']] as $m => [$ml, $mt]): ?>
          <label class="check"><input type="radio" name="edge_mode" value="<?= $m ?>" <?= ($old['edge_mode'] ?? $site['edge_mode']) === $m ? 'checked' : '' ?>> <span><strong><?= e($ml) ?></strong> – <?= e($mt) ?></span></label>
        <?php endforeach; ?>
        <?= field_error($errors, 'edge_mode') ?>
      </fieldset>
      <div class="grid-2 tight">
        <label class="field"><span>Rule set strictness</span>
          <select name="edge_paranoia">
            <?php foreach ([1 => '1 – few false positives', 2 => '2 – stricter', 3 => '3 – strict'] as $pl => $pt): ?>
              <option value="<?= $pl ?>" <?= (int) $site['edge_paranoia'] === $pl ? 'selected' : '' ?>><?= e($pt) ?></option>
            <?php endforeach; ?>
          </select><?= field_error($errors, 'edge_paranoia') ?></label>
        <label class="field"><span>Requests a second per address</span><input name="edge_rps" type="number" min="0" max="10000" value="<?= (int) ($old['edge_rps'] ?? $site['edge_rps'] ?? 0) ?>"><?= field_error($errors, 'edge_rps') ?><span class="hint">0: the edge's default (100, bursts of 400)</span></label>
      </div>
      <div><button class="btn btn-sm">Save</button></div>
    </form>
    <p class="hint">Under Attack mode also switches itself on when the site is flooded, and off again 15 minutes after.<?= ($site['app_type'] ?? '') === 'api' ? ' This is an API: programs can\'t pass a browser check, so it is never asked for; rules and limits still apply.' : '' ?></p>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('server') ?> Edge servers</h3></header>
    <?php if ($nodes): ?>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Edge</th><th>This site</th><th>Its servers</th></tr></thead>
        <tbody>
        <?php foreach ($nodes as $n): ?>
          <tr>
            <td><?= e($n['node']['name']) ?> <?= $n['online'] ? '' : status_badge('error', 'not heard from') ?></td>
            <td><?= $n['site'] === null ? '<span class="muted">not loaded</span>' : e(ucfirst(str_replace('_', ' ', (string) ($n['site']['mode'] ?? '')))) . (!empty($n['site']['under_attack']) ? ' · <span class="badge">under attack (' . e((string) $n['site']['under_attack']) . ')</span>' : '') ?></td>
            <td class="small"><?php foreach ((array) ($n['site']['origins'] ?? []) as $addr => $up): ?><span class="nowrap"><?= status_badge($up ? 'active' : 'error', (string) $addr) ?></span> <?php endforeach; ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php else: ?>
      <p class="muted">No edge server in service. <a class="link" href="/edge">Edge servers</a></p>
    <?php endif; ?>
  </section>
</div>

<section class="card" id="rules">
  <header class="card-head"><h3><?= icon('list') ?> This site's rules</h3><span class="muted small">checked in order, before the rule set; the first that matches decides</span></header>
  <?php if ($rules): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>#</th><th>Rule</th><th>Does</th><th>When</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($rules as $i => $r):
          $when = [];
          if ($r['paths'] !== '') { $when[] = 'path starts ' . implode(' or ', array_map(static fn ($p) => "<code>" . e($p) . "</code>", explode("\n", (string) $r['paths']))); }
          if ($r['ips'] !== '') { $n = count(explode("\n", (string) $r['ips'])); $when[] = 'from ' . ($n === 1 ? '<code>' . e((string) $r['ips']) . '</code>' : $n . ' addresses'); }
          if ($r['methods'] !== '') { $when[] = e((string) $r['methods']); }
          if ($r['user_agent'] !== '') { $when[] = 'browser matches <code>' . e((string) $r['user_agent']) . '</code>'; } ?>
        <tr>
          <td class="muted"><?= $i + 1 ?></td>
          <td><?= e((string) $r['description']) ?></td>
          <td><?= e(EdgeRules::ACTIONS[$r['action']] ?? (string) $r['action']) ?><?= $r['action'] === 'rate' ? ' <span class="small muted">' . e(rtrim(rtrim((string) $r['rate_rps'], '0'), '.')) . '/s</span>' : '' ?></td>
          <td class="small"><?= $when ? implode(' · ', $when) : '<span class="muted">every request</span>' ?></td>
          <td class="right nowrap">
            <?php if ($i > 0): ?><form method="post" action="/sites/<?= $id ?>/edge/rules/<?= (int) $r['id'] ?>/move" class="inline"><?= csrf_field() ?><input type="hidden" name="dir" value="up"><button class="btn btn-sm btn-ghost" aria-label="Move up">↑</button></form><?php endif; ?>
            <?php if ($i < count($rules) - 1): ?><form method="post" action="/sites/<?= $id ?>/edge/rules/<?= (int) $r['id'] ?>/move" class="inline"><?= csrf_field() ?><input type="hidden" name="dir" value="down"><button class="btn btn-sm btn-ghost" aria-label="Move down">↓</button></form><?php endif; ?>
            <form method="post" action="/sites/<?= $id ?>/edge/rules/<?= (int) $r['id'] ?>/delete" class="inline" data-confirm="Remove the rule “<?= e((string) $r['description']) ?>”?"><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Remove</button></form>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php endif; ?>
  <form method="post" action="/sites/<?= $id ?>/edge/rules" class="stack mt">
    <?= csrf_field() ?>
    <div class="grid-2 tight">
      <label class="field"><span>Description</span><input name="description" value="<?= e($old['description'] ?? '') ?>" placeholder="Only the office may use /admin"><?= field_error($errors, 'description') ?></label>
      <label class="field"><span>Does</span>
        <select name="action">
          <?php foreach (EdgeRules::ACTIONS as $a => $al): ?><option value="<?= $a ?>" <?= ($old['action'] ?? '') === $a ? 'selected' : '' ?>><?= e($al) ?></option><?php endforeach; ?>
        </select><?= field_error($errors, 'action') ?></label>
    </div>
    <div class="grid-2 tight">
      <label class="field"><span>Paths starting with <span class="muted">(one a line)</span></span><textarea name="paths" rows="3" placeholder="/wp-login.php"><?= e($old['paths'] ?? '') ?></textarea><?= field_error($errors, 'paths') ?></label>
      <label class="field"><span>From addresses or ranges <span class="muted">(one a line)</span></span><textarea name="ips" rows="3" placeholder="203.0.113.0/24"><?= e($old['ips'] ?? '') ?></textarea><?= field_error($errors, 'ips') ?></label>
    </div>
    <div class="grid-2 tight">
      <label class="field"><span>Methods</span><input name="methods" value="<?= e($old['methods'] ?? '') ?>" placeholder="POST"><?= field_error($errors, 'methods') ?></label>
      <label class="field"><span>Browser (User-Agent) matches</span><input name="user_agent" value="<?= e($old['user_agent'] ?? '') ?>" placeholder="(?i)python-requests"><?= field_error($errors, 'user_agent') ?></label>
    </div>
    <div class="grid-2 tight">
      <label class="field"><span>Rate limit: requests a second per address</span><input name="rate_rps" type="number" step="0.01" min="0" value="<?= e($old['rate_rps'] ?? '') ?>" placeholder="0.2"><?= field_error($errors, 'rate_rps') ?></label>
      <label class="field"><span>Burst</span><input name="rate_burst" type="number" min="0" value="<?= e($old['rate_burst'] ?? '') ?>" placeholder="5"><?= field_error($errors, 'rate_burst') ?></label>
    </div>
    <div><button class="btn btn-sm">Add rule</button></div>
  </form>
  <p class="hint">Everything filled in must match. To let only some addresses in, add an <em>Allow</em> rule for them above a <em>Block</em> rule for the same path. The rate limit applies to <em>Rate limit</em> rules only; 0.2 a second is one request every 5 seconds.</p>
</section>

<?php if ($monitored !== []): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('search') ?> Would have stopped</h3><span class="muted small">monitor mode and log rules: let through</span></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>When</th><th>Rule</th><th>Address</th><th>Request</th></tr></thead>
    <tbody>
    <?php foreach ($monitored as $e): ?>
      <tr><td class="small nowrap"><?= e(time_ago((string) $e['occurred_at'])) ?></td><td class="small"><?= isset($ruleNames[$e['rule']]) ? e($ruleNames[$e['rule']]) : '<code>' . e((string) $e['rule']) . '</code>' ?><div class="muted"><?= e(\ManageHost\Edge\EdgeRollout::reason((string) $e['reason'])) ?></div></td><td><code><?= e((string) $e['client_ip']) ?></code></td><td class="small"><code><?= e($e['method'] . ' ' . mb_strimwidth((string) $e['uri'], 0, 80, '…')) ?></code></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <p class="hint">Real visitors or services here need an <em>Allow</em> rule above before the site leaves monitor mode.</p>
</section>
<?php endif; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Stopped at the edge</h3><span class="muted small">latest first</span></header>
  <?php if ($recent || $older): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>When</th><th>What</th><th>Address</th><th>Request</th></tr></thead>
      <tbody>
      <?php foreach ($recent as $e): ?>
        <tr><td class="small nowrap"><?= e(time_ago((string) $e['occurred_at'])) ?></td><td class="small"><?= e($verdicts[$e['verdict']] ?? (string) $e['verdict']) ?><?= isset($ruleNames[$e['rule']]) ? ' · ' . e($ruleNames[$e['rule']]) : ($e['rule'] !== '' ? ' · <code>' . e((string) $e['rule']) . '</code>' : '') ?></td><td><code><?= e((string) $e['client_ip']) ?></code></td><td class="small"><code><?= e($e['method'] . ' ' . mb_strimwidth((string) $e['uri'], 0, 80, '…')) ?></code></td></tr>
      <?php endforeach; ?>
      <?php foreach ($older as $e): ?>
        <tr><td class="small nowrap"><?= e(time_ago((string) $e['occurred_at'])) ?></td><td class="small"><?= e((string) $e['rule']) ?></td><td><code><?= e((string) $e['client_ip']) ?></code></td><td class="small"><code><?= e($e['method'] . ' ' . mb_strimwidth((string) $e['path'], 0, 80, '…')) ?></code></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
    <p class="hint">The full history, with Cloudflare's, is in <a class="link" href="/security/edge">Edge security</a>.</p>
  <?php else: ?>
    <p class="muted">Nothing stopped at the WILDYE edge yet.</p>
  <?php endif; ?>
</section>
