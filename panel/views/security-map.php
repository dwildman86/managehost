<?php /** @var array{month: ?string, source: string} $geo @var array $edgeProblem */
use ManageHost\Security\GeoIp;
use ManageHost\Security\ThreatMap;
?>
<section class="hero">
  <div>
    <h2>Live threat map</h2>
    <p class="muted">Attacks on the platform as they're stopped, drawn from where they came from to our servers. <a class="link" href="/security/edge">Edge security</a> · <a class="link" href="/firewall">Firewall</a></p>
  </div>
</section>
<?php if ($edgeProblem['message'] ?? null): ?>
  <div class="alert alert-error">Cloudflare's figures aren't being collected (<?= e($edgeProblem['message']) ?>), so the map shows only what our servers blocked.</div>
<?php endif; ?>

<div class="tm" data-threat-map data-mode="admin" data-feed="/security/map/feed" data-assets="/assets/map/">
  <section class="card flush tm-card">
    <div class="tm-stage" data-tm-stage>
      <p class="tm-status tm-status-failed">The map couldn't be loaded. Reload the page to try again.</p>
      <p class="tm-status tm-status-offline">Reconnecting…</p>
    </div>
    <footer class="tm-foot">
      <ul class="tm-legend" aria-label="Colours">
        <?php foreach (ThreatMap::TYPES as $type => $label): ?>
          <li><span class="tm-swatch tm-<?= e($type) ?>"></span><?= e($label) ?></li>
        <?php endforeach; ?>
      </ul>
      <button type="button" class="btn btn-sm" data-tm-pause aria-pressed="false">Pause</button>
    </footer>
  </section>

  <section class="stats mt">
    <div class="stat"><span class="stat-icon"><?= icon('shield') ?></span><span class="stat-label">Last hour</span><strong data-tm-n="hour.all">–</strong><small>stopped, all sources</small></div>
    <div class="stat"><span class="stat-icon"><?= icon('cloud') ?></span><span class="stat-label">At the edge, 24h</span><strong data-tm-n="day.edge">–</strong><small>blocked or challenged</small></div>
    <div class="stat"><span class="stat-icon"><?= icon('lock') ?></span><span class="stat-label">On our servers, 24h</span><strong data-tm-n="day.waf">–</strong><small>firewall blocks</small></div>
    <div class="stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-label">Bans, 24h</span><strong data-tm-n="day.bans">–</strong><small><span data-tm-n="day.ssh">–</span> of them SSH or sign-in</small></div>
  </section>

  <div class="tm-grid mt">
    <section class="card flush">
      <header class="card-head pad"><h3>As it happens</h3></header>
      <ol class="tm-feed" data-tm-feed aria-live="off">
        <li class="tm-empty muted small pad">Waiting for the first attack…</li>
      </ol>
    </section>
    <div class="stack">
      <section class="card tm-country" data-tm-country hidden>
        <header class="card-head"><h3 data-tm-country-name>Country</h3><button type="button" class="btn btn-sm" data-tm-country-close>Close</button></header>
        <div data-tm-country-body></div>
      </section>
      <section class="card">
        <header class="card-head"><h3>Busiest countries, 24h</h3></header>
        <ol class="tm-top" data-tm-top><li class="muted small">Loading…</li></ol>
        <p class="hint">Choose a country, here or on the map, for its busiest addresses.</p>
      </section>
      <section class="card">
        <header class="card-head"><h3>How live is it?</h3></header>
        <p class="small">Our servers' blocks appear within seconds. Cloudflare sends its figures every 15 minutes, so each batch is replayed over the 15 minutes after it arrives.</p>
        <p class="small muted" data-tm-edge-note>No Cloudflare batch yet.</p>
        <p class="hint">Countries of addresses our servers blocked: <a class="link" href="<?= e(GeoIp::ATTRIBUTION_URL) ?>" rel="noopener"><?= e(GeoIp::ATTRIBUTION) ?></a> (<?= e($geo['month'] ?? 'bundled') ?><?= $geo['source'] === 'bundled' ? ', bundled copy' : '' ?>). Map: Natural Earth.</p>
      </section>
    </div>
  </div>
</div>
