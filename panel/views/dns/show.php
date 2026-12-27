<?php /** @var array $security @var array $zone @var array $records @var ?string $error @var array $nameServers @var array $types @var array $managedIds @var array $errors @var array $old @var string $dnsProvider @var bool $canProxy @var string $moveTo @var ?string $moveBlocked */
$short = static function (string $name) use ($zone): string {
    return $name === $zone['name'] ? '@' : (string) preg_replace('/\.' . preg_quote($zone['name'], '/') . '$/', '', $name);
};
?>
<section class="card zone-head">
  <div>
    <h2><?= e($zone['name']) ?> <?= status_badge($zone['status']) ?></h2>
    <?php if ($dnsProvider === 'external'): ?><p class="muted">DNS with the customer's own provider, pointed at the WILDYE edge</p><?php else: ?>
    <p class="muted"><?= $dnsProvider === 'katapult' ? 'Katapult' : 'Cloudflare' ?> nameservers: <?php foreach ($nameServers as $ns): ?><code class="copyable" data-copy="<?= e($ns) ?>"><?= e($ns) ?></code> <?php endforeach; ?></p><?php endif; ?>
  </div>
  <div class="site-actions">
    <?php if ($dnsProvider === 'cloudflare'): ?><form method="post" action="/dns/<?= (int) $zone['id'] ?>/refresh"><?= csrf_field() ?><button class="btn"><?= icon('refresh') ?> Check status</button></form><?php endif; ?>
    <?php if ($dnsProvider === 'cloudflare'): ?><form method="post" action="/dns/<?= (int) $zone['id'] ?>/purge" data-confirm="Purge everything from Cloudflare's cache for <?= e($zone['name']) ?>?"><?= csrf_field() ?><button class="btn"><?= icon('zap') ?> Purge cache</button></form><?php endif; ?>
    <?php if (($user['role'] ?? '') === 'admin' && !empty($canRelease)): ?>
      <form method="post" action="/dns/<?= (int) $zone['id'] ?>/release" data-confirm="Remove <?= e($zone['name']) ?> from the panel? ManageHost's Cloudflare rules are taken out of it. The zone and its other DNS records stay in your Cloudflare account."><?= csrf_field() ?><button class="btn"><?= icon('logout') ?> Remove from panel</button></form>
    <?php endif; ?>
  </div>
</section>

<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<?php $isAdmin = ($user['role'] ?? '') === 'admin'; $target = $zone['dns_target'] ?? null; $label = static fn (string $p): string => $p === 'katapult' ? 'Katapult' : 'Cloudflare'; ?>
<?php if ($dnsProvider !== 'external' && ($target !== null || $isAdmin)): ?>
<section class="card" id="dns-provider">
  <h3><?= icon('globe') ?> DNS provider</h3>
  <?php if ($target !== null): $ns = json_decode((string) ($zone['dns_target_ns'] ?? ''), true) ?: []; ?>
    <p>Moving from <strong><?= $label($dnsProvider) ?></strong> to <strong><?= $label((string) $target) ?></strong>. Until the registrar points at <?= $label((string) $target) ?>, every change is written to both.</p>
    <?php if ($zone['dns_message']): ?><p class="<?= str_starts_with((string) $zone['dns_message'], 'Stopped') ? 'alert alert-error' : 'muted' ?>"><?= e((string) $zone['dns_message']) ?></p><?php endif; ?>
    <?php if ($ns): ?>
      <p>Set these nameservers at the domain's registrar:</p>
      <p><?php foreach ($ns as $n): ?><code class="copyable" data-copy="<?= e((string) $n) ?>"><?= e((string) $n) ?></code> <?php endforeach; ?></p>
      <p class="small muted">The panel checks public DNS every few minutes and finishes the move once it shows them<?= $zone['dns_checked_at'] ? ' (last checked ' . e((string) $zone['dns_checked_at']) . ' UTC)' : '' ?>. Nothing goes offline in between: both providers answer the same.</p>
    <?php endif; ?>
    <?php if ($isAdmin): ?>
      <form method="post" action="/dns/<?= (int) $zone['id'] ?>/provider/cancel" data-confirm="Cancel the move? <?= $label($dnsProvider) ?> keeps answering. If you've already changed the nameservers at the registrar, change them back first."><?= csrf_field() ?><button class="btn">Cancel the move</button></form>
    <?php endif; ?>
  <?php else: ?>
    <p><strong><?= $label($dnsProvider) ?></strong> answers this zone's DNS.<?= $zone['dns_message'] ? ' <span class="muted">' . e((string) $zone['dns_message']) . '</span>' : '' ?></p>
    <?php if ($moveBlocked !== null): ?>
      <p class="muted small">Can't move to <?= $label($moveTo) ?>: <?= e($moveBlocked) ?></p>
    <?php else: ?>
      <p class="small muted"><?= $moveTo === 'katapult'
          ? 'Katapult DNS takes Cloudflare out of the path for this domain altogether: every site in it is on the WILDYE firewall. Records are copied and checked first; then you change the nameservers at the registrar.'
          : 'Back to Cloudflare\'s DNS, so sites in this zone can use Cloudflare\'s proxy again. Records are copied first; then you change the nameservers at the registrar.' ?></p>
      <form method="post" action="/dns/<?= (int) $zone['id'] ?>/provider" data-confirm="Copy <?= e($zone['name']) ?>'s DNS records to <?= $label($moveTo) ?>? Nothing changes for visitors until you change the nameservers at the registrar.">
        <?= csrf_field() ?><input type="hidden" name="dns_provider" value="<?= e($moveTo) ?>">
        <button class="btn"><?= icon('globe') ?> Move DNS to <?= $label($moveTo) ?></button>
      </form>
    <?php endif; ?>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php
$edgeSites ??= []; $edgeNodes ??= [];
$edgeIps = [];
foreach ($edgeNodes as $n) { foreach (['ipv4', 'ipv6'] as $k) { if (!empty($n[$k])) { $edgeIps[strtolower((string) $n[$k])] = (string) $n['name']; } } }
$onWildye = count(array_filter($edgeSites, static fn ($s) => $s['edge'] === 'wildye'));
$edgeName = static fn (?string $e): string => match ($e) { 'wildye' => 'WILDYE firewall', 'direct' => 'Direct (no proxy)', default => 'Cloudflare' };
?>
<?php if ($edgeSites): ?>
<section class="card flush" id="wildye-edge">
  <header class="card-head pad"><h3><?= icon('shield') ?> WILDYE edge</h3>
    <span class="badge <?= $onWildye === count($edgeSites) ? 'badge-success' : ($onWildye ? 'badge-warning' : 'badge-neutral') ?>"><?= $onWildye ?> of <?= count($edgeSites) ?> site<?= count($edgeSites) === 1 ? '' : 's' ?> on the WILDYE firewall</span></header>
  <p class="small muted pad"><?= $dnsProvider === 'external'
      ? 'The customer keeps this domain\'s DNS with their own provider and points it at our edge servers\' addresses. The panel writes nothing there: each site\'s page lists the records to set and checks public DNS every 10 minutes. The security settings below apply on the WILDYE firewall.'
      : ($dnsProvider === 'katapult'
      ? 'Katapult answers this domain, so Cloudflare isn\'t in the path: visitors reach its sites through our own edge servers, the WILDYE firewall.'
      : 'Sites on the WILDYE firewall have their records pointed at our edge servers with Cloudflare\'s proxy off (DNS only). Cloudflare stays as the backup, with this zone\'s settings kept in place: moving a site back onto Cloudflare is one DNS change, made from the site\'s Edge page. Records the panel manages for a site are changed for you; don\'t edit them here.') ?></p>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Site</th><th>Visitors arrive through</th><th></th></tr></thead>
    <tbody><?php foreach ($edgeSites as $s): ?>
      <tr><td class="mono"><?= e((string) $s['domain']) ?></td>
        <td><?= $s['edge'] === 'wildye' ? '<span class="chip chip-ok">WILDYE firewall</span>' : '<span class="chip">' . e($edgeName((string) $s['edge'])) . '</span>' ?>
          <?php if (!empty($s['edge_target'])): ?> <small class="muted">moving to <?= e($edgeName((string) $s['edge_target'])) ?><?= $s['edge_message'] ? ': ' . e((string) $s['edge_message']) : '' ?></small><?php elseif (!empty($s['edge_message'])): ?> <small class="muted"><?= e((string) $s['edge_message']) ?></small><?php endif; ?></td>
        <td class="right"><?php if ($isAdmin): ?><a class="btn btn-sm" href="/sites/<?= (int) $s['id'] ?>/edge">Edge settings</a><?php endif; ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php $live = array_values(array_filter($edgeNodes, static fn ($n) => $n['status'] === 'active')); if ($live && $onWildye): ?>
  <p class="small muted pad">Our edge servers, which those records point at: <?php foreach ($live as $n): ?><span class="nowrap"><strong><?= e((string) $n['name']) ?></strong> <code><?= e((string) $n['ipv4']) ?></code><?= $n['ipv6'] ? ' <code>' . e((string) $n['ipv6']) . '</code>' : '' ?></span> <?php endforeach; ?>. When one is replaced, the records are updated in the same change.</p>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php foreach ($drift ?? [] as $d): ?>
  <div class="alert <?= $d['severity'] === 'critical' ? 'alert-error' : 'alert-warning' ?>"><strong><?= e((string) $d['subject']) ?>.</strong> <?= e((string) $d['detail']) ?>
    <?php if (str_starts_with((string) $d['alert_key'], 'cloudflare.drift:') && ($user['role'] ?? '') === 'admin' && (int) ($zone['managed_settings'] ?? 1)): ?>
      <form method="post" action="/dns/<?= (int) $zone['id'] ?>/manage" class="inline-form" data-confirm="Put ManageHost's settings back on <?= e($zone['name']) ?>?"><?= csrf_field() ?><button class="btn btn-sm"><?= icon('shield') ?> Apply recommended settings</button></form>
    <?php endif; ?>
  </div>
<?php endforeach; ?>

<?php $onKatapult = in_array($dnsProvider, ['katapult', 'external'], true); ?>
<?php if (!$onKatapult): ?>
<?php if (!(int) ($zone['managed_settings'] ?? 1)):
    $others = [];
    foreach ($records as $r) {
        if (!empty($r['proxied']) && in_array($r['type'], ['A', 'AAAA', 'CNAME'], true) && !in_array((string) $r['id'], $managedIds, true)) {
            $others[(string) $r['name']] = true;
        }
    }
    $others = array_keys($others); ?>
<section class="card" id="zone-settings">
  <header class="card-head"><h3><?= icon('cloud') ?> Zone settings</h3><span class="badge badge-neutral">left as they were</span></header>
  <p class="muted">When this zone was linked, its settings were left as they were, because it also serves other names. ManageHost's sites here work with its current SSL mode. When you're ready, apply ManageHost's settings to the whole zone: SSL <strong>Full (strict)</strong>, Always Use HTTPS, TLS 1.2+, HTTP/3, and the security rules below.</p>
  <?php if ($others): ?>
    <p class="small">These other proxied names would get the same settings. Check each one's server has a valid certificate (a Cloudflare Origin CA certificate is fine) first, or it shows error 526: <?= implode(', ', array_map(static fn ($n) => '<code>' . e($n) . '</code>', $others)) ?></p>
  <?php endif; ?>
  <?php if (($user['role'] ?? '') === 'admin'): ?>
    <form method="post" action="/dns/<?= (int) $zone['id'] ?>/manage" data-confirm="Apply ManageHost's settings to all of <?= e($zone['name']) ?><?= $others ? ', including ' . e(implode(', ', array_slice($others, 0, 5))) . (count($others) > 5 ? '…' : '') : '' ?>?"><?= csrf_field() ?><button class="btn btn-primary btn-sm"><?= icon('shield') ?> Apply ManageHost's zone settings</button></form>
  <?php endif; ?>
</section>
<?php endif; ?>

<section class="card" id="tls">
  <header class="card-head"><h3><?= icon('lock') ?> Encryption</h3>
    <?= !empty($zone['tls13_at']) ? ($zone['tls13_message'] ? '<span class="badge badge-warning">TLS 1.3 on, with warnings</span>' : '<span class="badge badge-success">TLS 1.3 on</span>') : '<span class="badge badge-neutral">not checked yet</span>' ?>
  </header>
  <p class="small muted">TLS 1.3 is required on every zone that serves a site. On the WILDYE firewall, visitors get a Let's Encrypt certificate and TLS 1.3 with the hybrid post-quantum X25519MLKEM768 offered first. Cloudflare, the backup, is set the same way here, so it agrees the same keys if a site moves back.<?= !empty($zone['tls13_at']) ? ' Checked ' . e(time_ago($zone['tls13_at'])) . '.' : ' It is turned on when a site in this zone is provisioned, or by <code>mh tls sync --all</code>.' ?></p>
  <?php if (!empty($zone['tls13_message'])): ?><p class="small"><?= e($zone['tls13_message']) ?></p><?php endif; ?>
</section>

<?php endif; ?>

<section class="card" id="security">
  <header class="card-head"><h3><?= icon('shield') ?> Security at the edge</h3>
    <?= $zone['security_message'] ? '<span class="badge badge-warning">applied with warnings</span>' : ($zone['security_synced_at'] ? '<span class="badge badge-success">applied ' . e(time_ago($zone['security_synced_at'])) . '</span>' : '<span class="badge badge-neutral">not applied</span>') ?>
  </header>
  <?php if ($zone['security_message']): ?><div class="alert alert-warning small"><?= e($zone['security_message']) ?></div><?php endif; ?>
  <p class="small muted"><?= $onKatapult
      ? 'Cloudflare isn\'t in the path for this domain: Katapult answers its DNS. These settings become rules on the WILDYE firewall for every site here that is behind it, with each site\'s own rules (on its Edge page) checked first.'
      : 'These become rules on the WILDYE firewall for every site here that is behind it (each site\'s own rules, on its Edge page, are checked first), and the same settings are kept at Cloudflare, so the backup protects a site the same way if it moves back.' ?></p>
  <?php if (!empty($zone['attack_mode_since'])): ?>
    <div class="alert alert-error small">
      <strong>I'm Under Attack mode is on</strong> (automatically, <?= e(time_ago($zone['attack_mode_since'])) ?>): <?= e((string) $zone['attack_mode_reason']) ?>.
      Every visitor passes a browser check at the edge first. It switches back to the level below after at least <?= (int) $zone['attack_mode_hold_minutes'] ?> minutes, once the sites have been calm for a while.
      <?php if (\ManageHost\Core\Auth::isAdmin()): ?><form method="post" action="/dns/<?= (int) $zone['id'] ?>/attack-mode/end" class="inline" data-confirm="End Under Attack mode now? It won't switch on again automatically for an hour."><?= csrf_field() ?><button class="btn btn-sm">End now</button></form><?php endif; ?>
    </div>
  <?php endif; ?>
  <form method="post" action="/dns/<?= (int) $zone['id'] ?>/security" class="security-grid" data-security-form>
    <?= csrf_field() ?>
    <div class="span-all profile-switch">
      <div class="segmented">
        <label><input type="radio" name="profile" value="website" <?= $security['profile'] === 'website' ? 'checked' : '' ?>><span>Website</span></label>
        <label><input type="radio" name="profile" value="api" <?= $security['profile'] === 'api' ? 'checked' : '' ?>><span>API / app backend</span></label>
      </div>
      <small class="hint" data-profile="website">Browser-oriented protection: challenges, Bot Fight Mode and login rate limiting.</small>
      <small class="hint" data-profile="api">For APIs, mobile-app backends and webhooks: nothing here ever shows a challenge page, because API clients can't solve one. Abuse is handled by blocking and rate limiting.</small>
    </div>
    <label class="check"><input type="checkbox" checked disabled><span><strong>Platform blocklist</strong><small class="muted block">IPs banned by fail2ban, the WAF or administrators are blocked on every site.</small></span></label>
    <label class="check"><input type="checkbox" name="block_probes" value="1" <?= $security['block_probes'] ? 'checked' : '' ?>><span><strong>Block exploit probes</strong><small class="muted block">Requests for .env, .git, phpinfo.php, phpunit, SQL dumps…</small></span></label>
    <label class="check"><input type="checkbox" name="block_cms_probes" value="1" <?= ($security['block_cms_probes'] ?? true) ? 'checked' : '' ?>><span><strong>Not WordPress or Joomla: block their probes</strong><small class="muted block">/wp-admin, /wp-includes/, /wp-content/, xmlrpc.php, wlwmanifest.xml and Joomla's option=com_… are blocked at the edge. Untick for a zone that runs WordPress or Joomla.</small></span></label>
    <label class="check"><input type="checkbox" name="block_attacks" value="1" <?= ($security['block_attacks'] ?? true) ? 'checked' : '' ?>><span><strong>Block attack payloads in URLs</strong><small class="muted block">SQL injection (union select, sleep(), information_schema…), XSS (&lt;script, javascript:, onerror=), /etc/passwd, Log4Shell (${jndi:), eval() and base64_decode(), anywhere in the decoded URL</small></span></label>
    <label class="check" data-profile="api"><input type="checkbox" name="api_rate_limit" value="1" <?= $security['api_rate_limit'] ? 'checked' : '' ?>><span><strong>Rate-limit API requests</strong><small class="muted block">Max <input type="number" name="api_requests" min="10" max="100000" value="<?= (int) $security['api_requests'] ?>" class="inline-num wide"> requests / 10 s per IP on <input name="api_path" value="<?= e($security['api_path']) ?>" class="inline-num wide mono" aria-label="Path prefix"> <?= field_error($errors, 'api_requests') . field_error($errors, 'api_path') ?></small></span></label>
    <label class="check" data-profile="website"><input type="checkbox" name="login_rate_limit" value="1" <?= $security['login_rate_limit'] ? 'checked' : '' ?>><span><strong>Rate-limit logins</strong><small class="muted block">wp-login.php, xmlrpc.php, /login… max <input type="number" name="login_requests" min="2" max="1000" value="<?= (int) $security['login_requests'] ?>" class="inline-num"> requests / 10 s per IP</small></span></label>
    <?php if (!empty($security['webhooks'])): ?>
    <p class="notice" data-profile="website">This zone runs GhostParse Desk, so <?= e(implode(' and ', (array) $security['webhooks'])) ?> are let past the bot and visitor checks (banned addresses stay banned). At Cloudflare, Bot Fight Mode and AI Labyrinth also stay off: it can't switch either off for one path, and both refuse GhostParse's requests.</p>
    <?php endif; ?>
    <label class="check" data-profile="website"><input type="checkbox" name="bot_fight_mode" value="1" <?= $security['bot_fight_mode'] ? 'checked' : '' ?>><span><strong>Bot Fight Mode</strong><small class="muted block">Challenge known bad bots.</small></span></label>
    <label class="check"><input type="checkbox" name="block_ai_bots" value="1" <?= ($security['block_ai_bots'] ?? true) ? 'checked' : '' ?>><span><strong>Block AI crawlers</strong><small class="muted block">Training crawlers, AI search and AI assistants (GPTBot, ChatGPT, ClaudeBot, Perplexity, CCBot, Bytespider…), by their user agents (and, at Cloudflare, its AI-bot detection). Sites won't appear in AI answers.</small></span></label>
    <label class="check" data-profile="website"><input type="checkbox" name="ai_labyrinth" value="1" <?= ($security['ai_labyrinth'] ?? true) ? 'checked' : '' ?>><span><strong>AI Labyrinth</strong><small class="muted block">AI crawlers that ignore the rules get a maze of decoy pages instead of real content.</small></span></label>
    <label class="check"><input type="checkbox" name="ai_robots_txt" value="1" <?= ($security['ai_robots_txt'] ?? true) ? 'checked' : '' ?>><span><strong>robots.txt: no AI use</strong><small class="muted block">The edge adds "no AI training" rules and Content Signals to every site's robots.txt (the site's own rules are kept).</small></span></label>
    <label class="check"><input type="checkbox" name="block_scanners" value="1" <?= ($security['block_scanners'] ?? true) ? 'checked' : '' ?>><span><strong>Block scanners</strong><small class="muted block">Internet scanners and attack tools that name themselves: Palo Alto Xpanse, Censys, Nuclei, sqlmap, Nikto, WPScan, zgrab, masscan and others. Untick if your own security team scans this site with one of them.</small></span></label>
    <label class="check"><input type="checkbox" name="block_fake_bots" value="1" <?= ($security['block_fake_bots'] ?? true) ? 'checked' : '' ?>><span><strong>Block fake search-engine bots</strong><small class="muted block">Requests claiming to be Googlebot, Bingbot and the like whose address doesn't check out: a common disguise for scrapers and scanners.</small></span></label>
    <label class="check" data-profile="website"><input type="checkbox" name="browser_check" value="1" <?= $security['browser_check'] ? 'checked' : '' ?>><span><strong>Browser Integrity Check</strong><small class="muted block">Block requests with spoofed or abusive headers.</small></span></label>
    <label class="check" data-profile="website"><input type="checkbox" name="auto_under_attack" value="1" <?= ($security['auto_under_attack'] ?? true) ? 'checked' : '' ?>><span><strong>Switch to "I'm Under Attack" automatically</strong><small class="muted block">When the sites in this zone see a traffic surge, struggle under raised traffic, or many addresses attack at once, every visitor gets a browser check at the edge until it's over. Administrators are emailed when it switches on and off.</small></span></label>
    <label class="check" data-profile="website"><input type="checkbox" name="challenge_fake_browsers" value="1" <?= ($security['challenge_fake_browsers'] ?? true) ? 'checked' : '' ?>><span><strong>Challenge fake browsers</strong><small class="muted block">Requests that claim to be Chrome, Edge or Brave without the headers those browsers always send: scripts and attack tools copying a browser's name. Real visitors never see it. Untick if a service you rely on fetches pages pretending to be Chrome.</small></span></label>
    <label class="check" data-profile="website"><input type="checkbox" name="challenge_empty_ua" value="1" <?= $security['challenge_empty_ua'] ? 'checked' : '' ?>><span><strong>Challenge empty user agents</strong><small class="muted block">Verified bots are exempt.</small></span></label>
    <p class="field small muted" data-profile="api"><strong class="block text-strong">Security level: essentially off</strong>Every other level challenges visitors with a poor IP reputation, and API clients can't pass a challenge. Abuse is stopped by the blocklist, probe rules and rate limit instead.</p>
    <label class="field" data-profile="website"><span>Security level</span>
      <select name="security_level">
        <?php foreach (['essentially_off' => 'Essentially off', 'low' => 'Low', 'medium' => 'Medium', 'high' => 'High', 'under_attack' => "I'm Under Attack!"] as $v => $label): ?>
          <option value="<?= $v ?>" <?= $security['security_level'] === $v ? 'selected' : '' ?> <?= in_array($v, ['high', 'under_attack'], true) ? 'data-challenges' : '' ?>><?= e($label) ?></option>
        <?php endforeach; ?>
      </select><?= field_error($errors, 'security_level') ?>
    </label>
    <?php foreach (['tor' => ['Tor', 'Visitors using the Tor network (its published exit nodes).'], 'vpn_networks' => ['VPNs and hosting networks', 'The networks most VPNs and rented servers use: ' . implode(', ', array_values(array_unique(array_map(static fn ($n) => preg_replace('/ \\(.*\\)$/', '', $n), \ManageHost\Security\SecurityManager::VPN_ASNS)))) . '. A challenge is a one-second check a person passes; scripts don\'t. Big clouds (AWS, Google, Azure) are left out so payment webhooks and monitors still reach the sites. Residential VPNs can\'t be told apart.']] as $k => [$label, $hint]): ?>
    <label class="field"><span><?= e($label) ?></span>
      <select name="<?= $k ?>">
        <?php foreach (['challenge' => 'Challenge', 'block' => 'Block', 'off' => 'Allow'] as $v => $l): ?>
          <option value="<?= $v ?>" <?= ($security[$k] ?? 'off') === $v ? 'selected' : '' ?> <?= $v === 'challenge' ? 'data-challenges' : '' ?>><?= $l ?></option>
        <?php endforeach; ?>
      </select>
      <small class="hint"><?= e($hint) ?><span data-profile="api"> On the API profile, Challenge counts as Allow.</span></small><?= field_error($errors, $k) ?>
    </label>
    <?php endforeach; ?>
    <label class="field"><span>Block countries</span><input name="block_countries" value="<?= e(implode(', ', $security['block_countries'])) ?>" placeholder="e.g. KP, IR"><?= field_error($errors, 'block_countries') ?></label>
    <label class="field"><span>Only allow countries</span><input name="allow_countries" value="<?= e(implode(', ', $security['allow_countries'] ?? [])) ?>" placeholder="empty: every country, e.g. GB, IE"><small class="hint">Every other country is blocked. Search engines that check out still get in, wherever they crawl from.</small><?= field_error($errors, 'allow_countries') ?></label>
    <label class="field" data-profile="website"><span>Challenge countries</span><input name="challenge_countries" value="<?= e(implode(', ', $security['challenge_countries'])) ?>" placeholder="two-letter codes"><?= field_error($errors, 'challenge_countries') ?></label>
    <label class="field"><span>Block networks</span><input name="block_asns" value="<?= e(implode(', ', array_map(static fn ($a) => 'AS' . $a, $security['block_asns'] ?? []))) ?>" placeholder="AS numbers, e.g. AS132203"><?= field_error($errors, 'block_asns') ?><?php $pbn = \ManageHost\Security\SecurityManager::platformBlockedNetworks(); if ($pbn): ?><small class="hint">Always blocked, on every zone: <?= e(implode(', ', array_map(static fn ($a) => 'AS' . $a . (isset(\ManageHost\Security\SecurityManager::VPN_ASNS[$a]) ? ' (' . \ManageHost\Security\SecurityManager::VPN_ASNS[$a] . ')' : ''), $pbn))) ?>.</small><?php endif; ?></label>
    <label class="field" data-profile="website"><span>Challenge networks</span><input name="challenge_asns" value="<?= e(implode(', ', array_map(static fn ($a) => 'AS' . $a, $security['challenge_asns'] ?? []))) ?>" placeholder="e.g. AS132203 (Tencent Cloud), AS45102 (Alibaba Cloud)"><?= field_error($errors, 'challenge_asns') ?></label>
    <div class="actions span-all"><button class="btn btn-primary"><?= icon('shield') ?> <?= $onKatapult ? 'Save' : 'Apply' ?></button></div>
  </form>
  <?php if (!$onKatapult): ?><p class="hint">At Cloudflare (the backup), rules you create yourself in its dashboard are kept. The Free plan allows 5 custom rules and 1 rate-limiting rule per zone.</p><?php endif; ?>
</section>

<section class="card" id="edge">
  <header class="card-head"><h3><?= icon('activity') ?> Stopped at the edge</h3><a class="btn" href="/dns/<?= (int) $zone['id'] ?>/edge">Rules, addresses and events</a></header>
  <dl class="kv">
    <dt>WILDYE firewall</dt><dd><strong><?= number_format((int) ($wildyeStopped['blocked'] ?? 0)) ?></strong> blocked, <strong><?= number_format((int) ($wildyeStopped['challenged'] ?? 0)) ?></strong> challenged <a class="link small" href="/dns/<?= (int) $zone['id'] ?>/edge?source=wildye">details</a></dd>
    <?php if (!$onKatapult): ?>
    <dt>Cloudflare (backup)</dt><dd><?php if (!empty($zone['edge_message'])): ?><span class="muted small"><?= e($zone['edge_message']) ?>.</span><?php else: ?><strong><?= number_format((int) ($edge['blocked'] ?? 0)) ?></strong> blocked, <strong><?= number_format((int) ($edge['challenged'] ?? 0)) ?></strong> challenged<?= empty($zone['edge_synced_until']) ? ' <span class="muted small">(nothing read from Cloudflare yet)</span>' : '' ?> <a class="link small" href="/dns/<?= (int) $zone['id'] ?>/edge?source=cloudflare">details</a><?php endif; ?></dd>
    <?php endif; ?>
  </dl>
  <p class="small muted">Last 24 hours. Cloudflare only sees traffic for sites still on it.</p>
</section>

<?php if ($dnsProvider !== 'external'): ?>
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
    <?php if ($canProxy): ?><label class="check proxied" data-only="A AAAA CNAME"><input type="checkbox" name="proxied" value="1" checked><span class="cf-toggle">Proxied</span></label><?php endif; ?>
    <button class="btn btn-primary"><?= icon('plus') ?> Add</button>
  </form>
</section>

<section class="card flush">
  <div class="toolbar pad"><input type="search" class="search" placeholder="Filter records…" data-filter="#records-table"></div>
  <div class="table-wrap">
  <table class="table" id="records-table">
    <thead><tr><th>Type</th><th>Name</th><th>Content</th><th>Edge</th><th>TTL</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($records as $r): $managed = in_array($r['id'], $managedIds, true); ?>
      <tr>
        <td><span class="chip mono"><?= e($r['type']) ?></span></td>
        <td class="mono"><?= e($short($r['name'])) ?><?= $managed ? ' <span class="chip chip-ok" title="Points a hosted site at this server">site</span>' : '' ?></td>
        <td class="mono small truncate" title="<?= e($r['content'] ?? '') ?>"><?= isset($r['priority']) && $r['type'] === 'MX' ? '<span class="muted">' . (int) $r['priority'] . '</span> ' : '' ?><?= e($r['content'] ?? '') ?></td>
        <td>
          <?php if (in_array($r['type'], ['A', 'AAAA'], true) && isset($edgeIps[strtolower((string) ($r['content'] ?? ''))])): ?>
            <span class="chip chip-ok" title="Points at our edge server <?= e($edgeIps[strtolower((string) $r['content'])]) ?>; Cloudflare's proxy stays off"><?= icon('shield', 14) ?> WILDYE edge</span>
          <?php elseif (!empty($r['proxiable']) && $canProxy): ?>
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
<?php endif; ?>
