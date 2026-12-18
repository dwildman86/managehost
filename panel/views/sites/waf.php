<?php /** @var array $probe @var array $site @var array $servers @var array $overview @var array $events @var array $exclusions @var string $filterIp @var string $filterRule @var array $prefill @var array|null $test @var bool $pending @var array $user @var array $errors @var array $old */
use ManageHost\Core\Chart;
$isAdmin = $user['role'] === 'admin';
$id = (int) $site['id'];
$mode = (string) $site['waf_mode'];
$t = $overview['totals'];
$missing = array_values(array_filter($servers, static fn ($s) => $s['waf_available'] !== null && (int) $s['waf_available'] === 0));
$modeLabel = ['off' => 'Off', 'detect' => 'Detecting', 'block' => 'Blocking'][$mode] ?? $mode;
$wouldBlock = $mode === 'block' ? (int) $t['blocked'] : (int) $t['detected'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Web application firewall: ModSecurity with the OWASP Core Rule Set, on every server']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'waf']) ?>
<?php if ($pending): ?><div class="alert alert-info" data-autorefresh="4000">Applying firewall changes on the server<?= count($servers) > 1 ? 's' : '' ?>…</div><?php endif; ?>
<?php if ($missing && $mode !== 'off'): ?>
  <div class="alert alert-warning">The firewall isn’t available on <?= e(implode(', ', array_column($missing, 'name'))) ?> (ModSecurity didn’t load in its nginx), so requests served there aren’t inspected. Run the updater on <?= count($missing) > 1 ? 'those servers' : 'that server' ?> and check its output.</div>
<?php endif; ?>
<?php if ($mode === 'detect'): ?>
  <div class="alert alert-info">Detect only: requests the rules would block are logged below but still reach the site. Watch it for a week or two, add exclusions for anything legitimate, then switch to blocking.</div>
<?php endif; ?>

<div class="stat-tiles">
  <div class="stat-tile"><div class="stat-label">Mode</div><div class="stat-value"><?= e($modeLabel) ?></div><div class="stat-sub"><?= $mode === 'off' ? 'not inspected' : 'paranoia level ' . (int) $site['waf_paranoia'] . ', threshold ' . (int) $site['waf_threshold'] ?></div></div>
  <div class="stat-tile"><div class="stat-label"><?= $mode === 'block' ? 'Blocked' : 'Would have blocked' ?></div><div class="stat-value"><?= e(Chart::compact((float) $wouldBlock)) ?></div><div class="stat-sub">last 7 days</div></div>
  <div class="stat-tile"><div class="stat-label">Share of traffic</div><div class="stat-value"><?= (int) $t['requests'] > 0 ? e(rtrim(rtrim(number_format(($t['blocked'] + $t['detected']) / $t['requests'] * 100, 3), '0'), '.')) . '%' : '—' ?></div><div class="stat-sub">of <?= e(Chart::compact((float) $t['requests'])) ?> requests</div></div>
  <div class="stat-tile"><div class="stat-label">Exclusions</div><div class="stat-value"><?= count($exclusions) ?></div><div class="stat-sub">rules tuned for this site</div></div>
</div>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('shield') ?> Settings</h3><?= status_badge($mode === 'block' ? 'active' : ($mode === 'detect' ? 'pending' : 'off'), $modeLabel) ?></header>
    <?php if ($isAdmin): ?>
      <form method="post" action="/sites/<?= $id ?>/waf" class="stack">
        <?= csrf_field() ?>
        <fieldset class="stack tight bare-fieldset">
          <legend class="small muted">Mode</legend>
          <label class="check"><input type="radio" name="waf_mode" value="block" <?= $mode === 'block' ? 'checked' : '' ?>> <span><strong>Block</strong> – refuse attacks with a 403</span></label>
          <label class="check"><input type="radio" name="waf_mode" value="detect" <?= $mode === 'detect' ? 'checked' : '' ?>> <span><strong>Detect only</strong> – log what would be blocked</span></label>
          <label class="check"><input type="radio" name="waf_mode" value="off" <?= $mode === 'off' ? 'checked' : '' ?>> <span><strong>Off</strong></span></label>
        </fieldset>
        <div class="grid-2 tight">
          <label class="field"><span>Paranoia level</span>
            <select name="waf_paranoia">
              <?php foreach ([1 => '1 – few false positives (recommended)', 2 => '2 – stricter', 3 => '3 – strict, expect tuning', 4 => '4 – very strict'] as $pl => $label): ?>
                <option value="<?= $pl ?>" <?= (int) $site['waf_paranoia'] === $pl ? 'selected' : '' ?>><?= e($label) ?></option>
              <?php endforeach; ?>
            </select><?= field_error($errors, 'waf_paranoia') ?></label>
          <label class="field"><span>Blocking threshold</span><input name="waf_threshold" type="number" min="2" max="100" value="<?= (int) ($old['waf_threshold'] ?? $site['waf_threshold']) ?>"><?= field_error($errors, 'waf_threshold') ?></label>
        </div>
        <label class="check"><input type="checkbox" name="waf_autoban" value="1" <?= (int) $site['waf_autoban'] ? 'checked' : '' ?>> <span>Ban repeat offenders at Cloudflare for an hour</span></label>
        <div><button class="btn btn-sm">Save</button></div>
      </form>
    <?php endif; ?>
    <p class="hint">Each matching rule adds to a request’s score (5 for a critical match); at the threshold the request is blocked. Lower is stricter. Higher paranoia levels add rules that catch more, and also flag more legitimate traffic. Repeat offenders are addresses with <?= (int) config('waf.autoban_threshold', 20) ?> or more blocked requests within <?= (int) config('waf.autoban_window_minutes', 10) ?> minutes, across every site; they’re banned on every site, at the edge.</p>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('activity') ?> Most frequent rules</h3><span class="muted small">last 7 days</span></header>
    <?php if ($overview['rules']): ?>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Rule</th><th>Requests</th><th>Mostly on</th><?php if ($isAdmin): ?><th></th><?php endif; ?></tr></thead>
        <tbody>
        <?php foreach ($overview['rules'] as $r): ?>
          <tr>
            <td><a class="link" href="?rule=<?= e($r['id']) ?>#events"><code><?= e($r['id']) ?></code></a> <span class="small muted"><?= e($r['msg']) ?></span></td>
            <td><?= (int) $r['count'] ?></td>
            <td><code class="small"><?= e($r['top_path']) ?></code></td>
            <?php if ($isAdmin): ?><td class="right"><a class="link small" href="?ex_rule=<?= e($r['id']) ?>&ex_path=<?= e(rawurlencode($r['top_path'])) ?>#exclusions">Allow…</a></td><?php endif; ?>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php else: ?>
      <p class="muted">Nothing yet.</p>
    <?php endif; ?>
    <?php if ($overview['ips']): ?>
      <h4 class="mt">Top addresses</h4>
      <ul class="plain-list small">
        <?php foreach ($overview['ips'] as $ip): ?>
          <li><a class="link" href="?ip=<?= e(rawurlencode($ip['client_ip'])) ?>#events"><code><?= e($ip['client_ip']) ?></code></a> – <?= (int) $ip['events'] ?> request<?= (int) $ip['events'] === 1 ? '' : 's' ?><?= $ip['banned'] ? ' · <span class="badge">banned (' . e($ip['banned']) . ')</span>' : '' ?></li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>
  </section>
</div>

<?php if ($isAdmin): ?>
<section class="card" id="test">
  <?php
    $tv = $test ?? [];
    $tRunning = $test !== null && in_array($test['status'], ['queued', 'running'], true);
    $tf = static fn (string $k, string $fallback = '') => (string) ($old[$k] ?? $fallback);
  ?>
  <header class="card-head"><h3><?= icon('activity') ?> Test a request</h3><span class="muted small">through this site’s real firewall</span></header>
  <p class="small muted">Send a request through this site’s own nginx and firewall rules, on one of its servers, and see exactly what the firewall does with it: whether it would be blocked, its score against the threshold, and every rule that matched. Use it to check that a form or API call your app really sends gets through, or that an attack is stopped. The request never reaches the site’s code, and tests are never counted as attacks or get anyone banned.</p>
  <?php if ($mode === 'off'): ?>
    <p class="small muted">Set the firewall to detect or block to test it.</p>
  <?php else: ?>
  <form method="post" action="/sites/<?= $id ?>/waf/test" class="stack mt" data-waf-test>
    <?= csrf_field() ?>
    <div class="inline-form small">
      <span class="muted">Examples:</span>
      <button type="button" class="chip" data-waf-example='{"method":"GET","path":"/search?q=1%27%20OR%20%271%27=%271","type":"","body":""}'>SQL injection in a query</button>
      <button type="button" class="chip" data-waf-example='{"method":"POST","path":"/contact","type":"form","body":"name=Sam&message=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E"}'>XSS in a form field</button>
      <button type="button" class="chip" data-waf-example='{"method":"POST","path":"/api/items","type":"json","body":"{\"name\":\"Widget\",\"price\":9.99}"}'>Ordinary JSON</button>
      <button type="button" class="chip" data-waf-example='{"method":"GET","path":"/download?file=..%2F..%2F..%2Fetc%2Fpasswd","type":"","body":""}'>Path traversal</button>
    </div>
    <div class="grid-2 tight">
      <label class="field"><span>Method</span>
        <select name="test_method">
          <?php foreach (\ManageHost\Services\WafService::TEST_METHODS as $m): ?>
            <option <?= $tf('test_method', (string) ($tv['method'] ?? 'GET')) === $m ? 'selected' : '' ?>><?= $m ?></option>
          <?php endforeach; ?>
        </select></label>
      <label class="field"><span>Path and query</span><input name="test_path" value="<?= e($tf('test_path', (string) ($tv['path'] ?? '/'))) ?>" placeholder="/search?q=hello" spellcheck="false" required><?= field_error($errors, 'test_path') ?></label>
    </div>
    <div class="grid-2 tight">
      <label class="field"><span>Body type</span>
        <select name="test_type">
          <option value="">No body</option>
          <?php foreach (['form' => 'Form (urlencoded)', 'json' => 'JSON', 'xml' => 'XML', 'text' => 'Plain text'] as $k => $label): ?>
            <option value="<?= $k ?>" <?= $tf('test_type', (string) ($tv['type'] ?? '')) === $k ? 'selected' : '' ?>><?= e($label) ?></option>
          <?php endforeach; ?>
        </select><?= field_error($errors, 'test_type') ?></label>
      <label class="field"><span>Extra headers <small class="muted">(optional, one per line)</small></span><textarea name="test_headers" rows="2" class="plain textarea-code" spellcheck="false" placeholder="Cookie: session=abc"><?= e($tf('test_headers', (string) ($tv['headers_text'] ?? ''))) ?></textarea><?= field_error($errors, 'test_headers') ?></label>
    </div>
    <label class="field"><span>Body <small class="muted">(up to 64 KB)</small></span><textarea name="test_body" rows="4" class="plain textarea-code" spellcheck="false" placeholder="name=Sam&amp;message=Hello"><?= e($tf('test_body', (string) ($tv['body'] ?? ''))) ?></textarea><?= field_error($errors, 'test_body') ?></label>
    <div><button class="btn btn-sm btn-primary"><?= icon('play', 15) ?> Send test</button></div>
  </form>
  <?php endif; ?>

  <?php if ($test !== null): ?>
    <div class="mt" <?= $tRunning ? 'data-autorefresh="2000"' : '' ?>>
      <h4><?= e($test['method']) ?> <code><?= e(mb_strimwidth((string) $test['path'], 0, 120, '…')) ?></code></h4>
      <?php if ($tRunning): ?>
        <div class="alert alert-info">Sending the request through the firewall on <?= e((string) $test['server_name']) ?>…</div>
      <?php elseif ($test['status'] === 'failed'): ?>
        <div class="alert alert-error">The test didn’t run: <?= e((string) $test['error']) ?></div>
      <?php else: ?>
        <?php
          $v = (string) $test['verdict'];
          [$badge, $label, $line] = match ($v) {
              'blocked' => ['failed', 'Blocked', 'The firewall refused this request (HTTP ' . (int) $test['http_status'] . '). Visitors sending it get a 403.'],
              'would_block' => ['pending', 'Would be blocked', 'This request scored over the threshold. In detect mode it still reaches the site; switched to blocking, it would be refused.'],
              default => ['active', 'Allowed', $test['rules'] ? 'Some rules matched, but the score stayed under the threshold, so it gets through.' : 'No rule matched. It gets through.'],
          };
        ?>
        <p><?= status_badge($badge, $label) ?> <strong>score <?= (int) $test['score'] ?></strong> <span class="muted">· blocks at <?= (int) $test['threshold'] ?></span> <span class="small muted">· tested <?= e(time_ago((string) $test['finished_at'])) ?> on <?= e((string) $test['server_name']) ?></span></p>
        <p class="small muted"><?= e($line) ?></p>
        <?php if ($test['rules']): ?>
          <div class="table-wrap"><table class="table">
            <thead><tr><th>Rule</th><th>Points</th><th>Matched</th><th></th></tr></thead>
            <tbody>
            <?php foreach ($test['rules'] as $r): $field = $r['fields'][0] ?? ''; ?>
              <tr>
                <td><code><?= (int) $r['id'] ?></code> <span class="small"><?= e((string) $r['msg']) ?></span><?php if (!empty($r['pl'])): ?><br><span class="small muted">paranoia level <?= (int) $r['pl'] ?><?= !empty($r['family']) ? ' · ' . e((string) $r['family']) : '' ?></span><?php endif; ?></td>
                <td><?= !empty($r['engine']) ? '<span class="small">refused outright</span>' : (int) $r['points'] ?></td>
                <td class="small"><?php if ($r['fields']): ?><code><?= e(implode(' ', $r['fields'])) ?></code><br><?php endif; ?><span class="muted"><?= e(mb_strimwidth((string) $r['data'], 0, 140, '…')) ?></span></td>
                <td class="right small nowrap"><?php if (empty($r['engine'])): ?><a class="link" href="?test=<?= (int) $test['id'] ?>&ex_rule=<?= (int) $r['id'] ?>&ex_path=<?= e(rawurlencode((string) $test['path_only'])) ?><?= $field !== '' ? '&ex_field=' . e(rawurlencode($field)) : '' ?>#exclusions">Exclude…</a><?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table></div>
          <p class="hint">“Exclude…” fills in an exclusion for that rule, limited to this path<?= array_filter(array_column($test['rules'], 'fields')) ? ' and the field it matched' : '' ?>. Check it before adding: only exclude what your app really sends. Then test again: the form above still holds this request.</p>
        <?php endif; ?>
      <?php endif; ?>
    </div>
  <?php endif; ?>
</section>
<?php endif; ?>

<section class="card flush" id="probe">
  <?php $pm = (string) ($site['probe_mode'] ?? 'observe'); $pt = $probe['totals']; ?>
  <header class="card-head pad"><h3><?= icon('activity') ?> AI probe monitor</h3><?= status_badge($pm === 'enforce' ? 'active' : ($pm === 'observe' ? 'pending' : 'off'), ['enforce' => 'Enforcing', 'observe' => 'Observing', 'off' => 'Off'][$pm] ?? $pm) ?></header>
  <p class="pad-x small muted">Watches this site's live traffic, address by address, for the patterns of automated and AI-driven probing: many different endpoints in a short time, the same endpoint tried with mutating parameters, error-heavy sweeps that turn into hits, rotating user agents, machine-regular pacing, and firewall matches. <strong>Observe</strong> only records alerts, so you can see what it would act on for your traffic. <strong>Enforce</strong> throttles a flagged address on this site to 30 requests a minute for <?= (int) config('probe.throttle_minutes', 15) ?> minutes, and bans the highest-scoring ones at Cloudflare's edge, on every site, for <?= (int) config('probe.ban_minutes', 60) ?> minutes. Allowlisted, private and Cloudflare addresses are never touched.</p>
  <?php if (!config('probe.enabled', true)): ?><div class="alert alert-warning">The probe monitor is switched off on this server (<code>probe.enabled</code>).</div><?php endif; ?>
  <div class="pad-x small">Last 7 days: <strong><?= (int) $pt['alerts'] ?></strong> alert<?= (int) $pt['alerts'] === 1 ? '' : 's' ?> from <strong><?= (int) $pt['addresses'] ?></strong> address<?= (int) $pt['addresses'] === 1 ? '' : 'es' ?><?= $pt['throttled'] || $pt['banned'] ? ', ' . (int) $pt['throttled'] . ' throttled, ' . (int) $pt['banned'] . ' banned' : '' ?>.</div>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/waf/probe" class="inline-form pad-x mt">
      <?= csrf_field() ?>
      <label class="field"><span class="sr-only">Mode</span>
        <select name="probe_mode">
          <option value="observe" <?= $pm === 'observe' ? 'selected' : '' ?>>Observe – record alerts only</option>
          <option value="enforce" <?= $pm === 'enforce' ? 'selected' : '' ?>>Enforce – throttle and ban</option>
          <option value="off" <?= $pm === 'off' ? 'selected' : '' ?>>Off</option>
        </select>
      </label>
      <button class="btn btn-sm">Save</button>
    </form>
  <?php endif; ?>
  <?php if ($probe['alerts']): ?>
    <div class="table-wrap mt"><table class="table">
      <thead><tr><th>When</th><th>Address</th><th>Score</th><th>Why</th><th>Action</th></tr></thead>
      <tbody>
      <?php foreach ($probe['alerts'] as $a): ?>
        <tr>
          <td class="small"><?= e(time_ago($a['occurred_at'])) ?><small class="muted block"><?= e((string) ($a['server_name'] ?? '')) ?></small></td>
          <td class="mono small"><a class="link" href="/sites/<?= $id ?>/waf?ip=<?= e(urlencode((string) $a['client_ip'])) ?>#events"><?= e($a['client_ip']) ?></a></td>
          <td><strong><?= e((string) (float) $a['score']) ?></strong><small class="muted block"><?= $a['tier'] === 'ban' ? 'ban tier' : 'throttle tier' ?> · <?= (int) $a['events'] ?> requests</small></td>
          <td class="small reasons"><?php foreach ($a['reasons'] as $r): ?><span class="block" title="<?= e((string) $r) ?>"><?= e(\ManageHost\Provisioning\ProbeMonitor::describeReason((string) $r)) ?></span><?php endforeach; ?><?= $a['waf_rule_ids'] !== '' ? '<small class="muted block">WAF rules ' . e($a['waf_rule_ids']) . '</small>' : '' ?></td>
          <td><span class="chip<?= in_array($a['action'], ['throttled', 'banned'], true) ? ' chip-cf' : ($a['action'] === 'protected' ? ' chip-ok' : '') ?>"><?= e($a['action'] === 'observed' ? 'observed only' : $a['action']) ?></span></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php else: ?>
    <div class="empty small"><p>No probing seen yet.</p></div>
  <?php endif; ?>
</section>

<section class="card" id="php-lock">
  <?php $locked = !empty($site['php_lock']); ?>
  <header class="card-head"><h3><?= icon('lock') ?> PHP lock</h3><?= status_badge($locked ? 'active' : 'off', $locked ? 'Only its own PHP runs' : 'Off') ?></header>
  <p class="small muted">With the lock on, only the PHP files this site shipped with can run. A file added later, such as a web shell planted through an upload flaw, gets a 404 instead of running. With git deploys, each release's list is taken when it's built, before it goes live, so new pages arrive with the next deploy. Without them, the list is taken when you switch the lock on; refresh it after uploading new PHP files. PHP inside an <code>uploads/</code> folder never runs, lock or not.</p>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/waf/php-lock" class="inline-form mt">
      <?= csrf_field() ?>
      <?php if ($locked): ?>
        <button class="btn btn-sm" name="php_lock" value="refresh"><?= icon('refresh') ?> Refresh the list</button>
        <button class="btn btn-sm" name="php_lock" value="off">Turn off</button>
      <?php else: ?>
        <button class="btn btn-sm btn-primary" name="php_lock" value="on"><?= icon('lock') ?> Turn on</button>
      <?php endif; ?>
    </form>
  <?php endif; ?>
</section>

<section class="card" id="code-lock">
  <?php $sealed = !empty($site['code_lock']); ?>
  <header class="card-head"><h3><?= icon('lock') ?> Code lock</h3><?= status_badge($sealed ? 'active' : 'off', $sealed ? 'Read-only' : 'Off') ?></header>
  <p class="small muted">With the code lock on, each release is read-only once it's built: the site's PHP can read its code but can't change, add or delete a file in it, so an exploit can't edit the app or hide a backdoor in it. Only the shared paths (<?= e(implode(', ', array_filter(preg_split('/[\s,]+/', trim((string) $site['shared_paths'])) ?: [])) ?: 'none') ?>) stay writable. Anything the app writes at run time must be in one of them; caches built by your build or release commands are fine. Console commands that write to the code (installing packages, say) fail while it's on.</p>
  <?php if (empty($site['deploy_repo'])): ?>
    <p class="small muted">For sites deployed from git.</p>
  <?php elseif ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/waf/code-lock" class="inline-form mt">
      <?= csrf_field() ?>
      <?php if ($sealed): ?>
        <button class="btn btn-sm" name="code_lock" value="0" data-confirm="Let this site change its own code again?">Turn off</button>
      <?php else: ?>
        <button class="btn btn-sm btn-primary" name="code_lock" value="1"><?= icon('lock') ?> Turn on</button>
      <?php endif; ?>
    </form>
  <?php endif; ?>
</section>

<section class="card" id="source-maps">
  <?php $maps = !empty($site['source_maps']); ?>
  <header class="card-head"><h3><?= icon('file') ?> Source maps</h3><?= status_badge($maps ? 'pending' : 'active', $maps ? 'Served' : 'Not served') ?></header>
  <p class="small muted">Source maps (<code>.map</code> files) turn a site's minified JavaScript back into its original source, so anyone can read the app's code and every API route it calls. Attack tools download them first. They aren't served unless you choose to, for example while debugging a staging site.</p>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/waf/source-maps" class="inline-form mt">
      <?= csrf_field() ?>
      <?php if ($maps): ?>
        <button class="btn btn-sm btn-primary" name="source_maps" value="0">Stop serving them</button>
      <?php else: ?>
        <button class="btn btn-sm" name="source_maps" value="1" data-confirm="Serve this site's source maps to everyone?">Serve them</button>
      <?php endif; ?>
    </form>
  <?php endif; ?>
</section>

<section class="card flush" id="egress">
  <?php $em = (string) ($site['egress_mode'] ?? 'off'); $ticked = \ManageHost\Provisioning\Egress::services($site); ?>
  <header class="card-head pad"><h3><?= icon('globe') ?> Outbound connections</h3><?= status_badge($em === 'enforce' ? 'active' : ($em === 'observe' ? 'pending' : 'off'), ['enforce' => 'Allowlist enforced', 'observe' => 'Observing', 'off' => 'Off'][$em] ?? $em) ?></header>
  <p class="pad-x small muted">Which outside services this site's code may connect to. An attacker who gets code running on a site usually sends what they find to a server of their own (attack tools often use services such as webhook.site). With the allowlist <strong>enforced</strong>, the site's PHP, queue workers and scheduler can reach only the services below (and their subdomains), this platform's own servers and private networks; any other connection is refused straight away. <strong>Observe</strong> records what the site connects to without refusing anything: run it for a few days first and check the list below. Deploys and the console can still download packages.</p>
  <?php if (!config('egress.enabled', true)): ?><div class="alert alert-warning">Outbound allowlists are switched off on this server (<code>egress.enabled</code>).</div><?php endif; ?>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/waf/egress" class="stack pad-x mt">
      <?= csrf_field() ?>
      <label class="field"><span>Mode</span>
        <select name="egress_mode">
          <option value="off" <?= $em === 'off' ? 'selected' : '' ?>>Off – connect anywhere</option>
          <option value="observe" <?= $em === 'observe' ? 'selected' : '' ?>>Observe – record what isn't on the list</option>
          <option value="enforce" <?= $em === 'enforce' ? 'selected' : '' ?>>Enforce – refuse what isn't on the list</option>
        </select>
      </label>
      <fieldset class="field"><span>Services this site uses</span>
        <?php foreach (\ManageHost\Provisioning\Egress::SERVICES as $key => [$label, $domains, $what]): ?>
          <label class="check"><input type="checkbox" name="egress_services[]" value="<?= e($key) ?>" <?= in_array($key, $ticked, true) ? 'checked' : '' ?>> <span><strong><?= e($label) ?></strong> <span class="muted small">– <?= e($what) ?> (<?= e(implode(', ', $domains)) ?>)</span></span></label>
        <?php endforeach; ?>
      </fieldset>
      <label class="field"><span>Other hosts <small class="muted">(one per line; subdomains are included)</small></span><textarea name="egress_hosts" rows="3" class="plain textarea-code" spellcheck="false" placeholder="api.example.com"><?= e((string) ($site['egress_hosts'] ?? '')) ?></textarea></label>
      <div><button class="btn btn-sm btn-primary">Save</button></div>
    </form>
  <?php endif; ?>
  <?php if ($egress): ?>
    <h4 class="pad-x mt">Outside the list, last 7 days</h4>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Destination</th><th>Port</th><th>What happened</th><th>Minutes seen</th><th>Last</th><?php if ($isAdmin): ?><th></th><?php endif; ?></tr></thead>
      <tbody>
      <?php foreach ($egress as $ev): ?>
        <tr>
          <td><?= $ev['host'] !== '' ? '<strong>' . e($ev['host']) . '</strong><br>' : '' ?><code class="small"><?= e($ev['ip']) ?></code></td>
          <td><?= (int) $ev['port'] ?></td>
          <td><?= $ev['action'] === 'blocked' ? status_badge('failed', 'Refused') : status_badge('pending', 'Allowed, recorded') ?></td>
          <td><?= (int) $ev['hits'] ?><?= (int) $ev['servers'] > 1 ? ' <span class="muted small">on ' . (int) $ev['servers'] . ' servers</span>' : '' ?></td>
          <td class="small"><?= e(time_ago($ev['last_seen'])) ?></td>
          <?php if ($isAdmin): ?><td><?php if ($ev['host'] !== ''): ?><form method="post" action="/sites/<?= $id ?>/waf/egress/allow" data-confirm="Let this site connect to <?= e($ev['host']) ?> and its subdomains?"><?= csrf_field() ?><input type="hidden" name="host" value="<?= e($ev['host']) ?>"><button class="btn btn-sm">Allow</button></form><?php endif; ?></td><?php endif; ?>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php elseif ($em !== 'off'): ?>
    <p class="pad-x small muted">Nothing outside the list in the last 7 days.</p>
  <?php endif; ?>
</section>

<section class="card" id="exclusions">
  <header class="card-head"><h3><?= icon('settings') ?> Exclusions</h3><span class="muted small">rules switched off for this site</span></header>
  <?php if ($exclusions): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Rule</th><th>Where</th><th>Field</th><th>Note</th><th>Added</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($exclusions as $x): ?>
        <tr>
          <td><code><?= e(str_replace(',', ', ', (string) $x['rule_ids'])) ?></code></td>
          <td><?php if (!$x['path_prefix']): ?><span class="muted">everywhere</span><?php else: [$xBase, $xParam, $xValues] = \ManageHost\Provisioning\Waf::pathParts((string) $x['path_prefix']) ?? [(string) $x['path_prefix'], null, []]; ?>
            under <code><?= e($xBase) ?></code><?php if ($xParam !== null): ?> when <code><?= e($xParam) ?></code> is <code><?= e(implode(', ', $xValues)) ?></code><?php endif; ?>
          <?php endif; ?></td>
          <td><?= $x['target'] ? '<code>' . e($x['target']) . '</code>' : '<span class="muted">all</span>' ?></td>
          <td class="small"><?= e($x['note']) ?></td>
          <td class="small muted"><?= e(substr((string) $x['created_at'], 0, 10)) ?><?= $x['user_name'] ? ' · ' . e($x['user_name']) : '' ?></td>
          <td class="right"><?php if ($isAdmin): ?>
            <form method="post" action="/sites/<?= $id ?>/waf/exclusions/<?= (int) $x['id'] ?>/delete" data-confirm="Switch <?= e(str_replace(',', ', ', (string) $x['rule_ids'])) ?> back on?"><?= csrf_field() ?><button class="icon-btn danger" aria-label="Remove exclusion"><?= icon('trash', 16) ?></button></form>
          <?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php else: ?>
    <p class="muted">None. When a legitimate request is flagged, find it below and allow that rule – ideally only on the path, or only for the field, where it happens.</p>
  <?php endif; ?>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/waf/exclusions" class="stack mt">
      <?= csrf_field() ?>
      <div class="grid-2 tight">
        <label class="field"><span>Rule ids, range or families <small class="muted">(942100, 941000-941999, attack-sqli; several separated by commas)</small></span><input name="rule_ids" value="<?= e($old['rule_ids'] ?? $prefill['rule_ids']) ?>" placeholder="942100" spellcheck="false"><?= field_error($errors, 'rule_ids') ?></label>
        <label class="field"><span>Only under path <small class="muted">(optional; /api.php?a=send,draft for some values of one parameter)</small></span><input name="path_prefix" value="<?= e($old['path_prefix'] ?? $prefill['path_prefix']) ?>" placeholder="/api/import" spellcheck="false"><?= field_error($errors, 'path_prefix') ?></label>
        <label class="field"><span>Only for fields <small class="muted">(optional, up to 8, space-separated)</small></span><input name="target" value="<?= e($old['target'] ?? $prefill['target']) ?>" placeholder="ARGS:content ARGS:summary" spellcheck="false"><?= field_error($errors, 'target') ?></label>
        <label class="field"><span>Note</span><input name="note" value="<?= e($old['note'] ?? '') ?>" maxlength="255" placeholder="Rich-text editor posts HTML"></label>
      </div>
      <div><button class="btn btn-sm"><?= icon('plus', 15) ?> Add exclusion</button></div>
    </form>
  <?php endif; ?>
</section>

<section class="card" id="events">
  <header class="card-head"><h3><?= icon('file') ?> Recent events</h3>
    <span class="muted small"><?php if ($filterIp !== '' || $filterRule !== ''): ?>Showing <?= $filterIp !== '' ? 'address <code>' . e($filterIp) . '</code>' : 'rule <code>' . e($filterRule) . '</code>' ?> · <a class="link" href="/sites/<?= $id ?>/waf#events">show all</a><?php else: ?>newest first, times in UTC<?php endif; ?></span></header>
  <?php if ($events): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>When</th><th>Result</th><th>Address</th><th>Request</th><th>Matched</th><?php if ($isAdmin): ?><th></th><?php endif; ?></tr></thead>
      <tbody>
      <?php foreach ($events as $ev): ?>
        <tr>
          <td class="small nowrap"><?= e(substr((string) $ev['occurred_at'], 5, 11)) ?><?= count($servers) > 1 && $ev['server_name'] ? '<br><span class="muted">' . e($ev['server_name']) . '</span>' : '' ?></td>
          <td><?= $ev['action'] === 'blocked' ? status_badge('failed', 'Blocked ' . (int) $ev['status']) : status_badge('pending', 'Logged') ?><?= $ev['score'] !== null ? '<br><span class="small muted">score ' . (int) $ev['score'] . '</span>' : '' ?></td>
          <td><a class="link small" href="?ip=<?= e(rawurlencode($ev['client_ip'])) ?>#events"><code><?= e($ev['client_ip']) ?></code></a></td>
          <td class="small"><code><?= e($ev['method']) ?> <?= e(mb_strimwidth((string) $ev['uri'], 0, 90, '…')) ?></code><?= $ev['user_agent'] !== '' ? '<br><span class="muted">' . e(mb_strimwidth((string) $ev['user_agent'], 0, 70, '…')) . '</span>' : '' ?></td>
          <td class="small">
            <?php foreach ($ev['messages'] as $m): ?>
              <div><code><?= (int) $m['id'] ?></code> <?= e((string) $m['msg']) ?><?php if (!empty($m['data'])): ?><br><span class="muted"><?= e(mb_strimwidth((string) $m['data'], 0, 120, '…')) ?></span><?php endif; ?></div>
            <?php endforeach; ?>
          </td>
          <?php if ($isAdmin): ?><td class="right small"><?php $first = $ev['messages'][0]['id'] ?? null; if ($first): ?><a class="link" href="?ex_rule=<?= (int) $first ?>&ex_path=<?= e(rawurlencode($ev['path'])) ?>#exclusions">Allow…</a><?php endif; ?></td><?php endif; ?>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php else: ?>
    <p class="muted"><?= $mode === 'off' ? 'The firewall is off for this site.' : 'No blocked or flagged requests recorded.' ?></p>
  <?php endif; ?>
  <p class="hint">Only requests that scored over the threshold are recorded: method, address, path and query, user agent, and the rules that matched. Headers, cookies and request bodies are never stored. Events are kept for <?= (int) config('waf.retention_days', 30) ?> days.</p>
</section>
