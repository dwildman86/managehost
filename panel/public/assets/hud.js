/*
 * ManageHost heads-up display: the whole platform on one screen.
 * Reads /hud/data every 15 seconds and redraws. Everything is built with
 * textContent (never HTML from data); sizes are set through the CSSOM, which
 * the panel's Content-Security-Policy allows.
 */
(function () {
  'use strict';
  var root = document.querySelector('[data-hud]');
  if (!root) return;
  var EVERY = 15000;
  var NS = 'http://www.w3.org/2000/svg';
  var nf = window.Intl ? new Intl.NumberFormat() : { format: String };
  var last = null, lastOk = Date.now(), failures = 0, seenCritical = {};

  function q(name) { return root.querySelector('[data-hud="' + name + '"]'); }
  function h(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function s(tag, attrs, parent) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function clear(e) { while (e && e.firstChild) e.removeChild(e.firstChild); return e; }
  function dur(sec) {
    if (sec == null) return '–';
    if (sec < 60) return sec + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm';
    if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + (Math.floor(sec / 60) % 60) + 'm';
    return Math.floor(sec / 86400) + 'd';
  }
  function plural(n, one, many) { return nf.format(n) + ' ' + (n === 1 ? one : many); }
  function kpi(box, label, value, note, tone) {
    var k = h('div', 'hud-kpi' + (tone ? ' hud-' + tone : ''));
    k.appendChild(h('span', 'hud-kpi-label', label));
    k.appendChild(h('strong', 'hud-kpi-value', value));
    if (note) k.appendChild(h('small', 'hud-kpi-note', note));
    box.appendChild(k);
  }
  function link(text, href) {
    var a = h('a', 'hud-link', text);
    a.href = href && href.charAt(0) === '/' ? href : '/alerts';
    return a;
  }
  function empty(list, text) { list.appendChild(h('li', 'hud-empty', text)); }

  // ------------------------------------------------------------------ panels

  function alerts(a) {
    var counts = clear(q('alert-counts')), list = clear(q('alerts'));
    if (!a) { empty(list, 'Unavailable'); return; }
    if (a.critical) counts.appendChild(h('span', 'hud-chip hud-critical', a.critical + ' critical'));
    if (a.warning) counts.appendChild(h('span', 'hud-chip hud-warning', plural(a.warning, 'warning', 'warnings')));
    if (!a.list.length) { empty(list, 'Nothing open. All quiet.'); return; }
    var fresh = false;
    a.list.forEach(function (x) {
      var li = h('li', 'hud-item hud-sev-' + x.severity);
      li.appendChild(h('span', 'hud-dot'));
      li.appendChild(link(x.subject, x.url));
      li.appendChild(h('span', 'hud-age', dur(x.age)));
      list.appendChild(li);
      if (x.severity === 'critical' && !seenCritical[x.subject]) { seenCritical[x.subject] = 1; fresh = last !== null; }
    });
    if (fresh) flash(list.closest('.hud-panel'));
  }

  function attack(z) {
    var list = clear(q('attack'));
    var panel = root.querySelector('[data-hud-attack-panel]');
    panel.classList.toggle('hud-hot', !!(z && z.length));
    if (!z || !z.length) { empty(list, 'No site is in Under Attack mode'); return; }
    z.forEach(function (x) {
      var li = h('li', 'hud-item hud-sev-critical');
      li.appendChild(h('span', 'hud-dot'));
      var t = h('span', 'hud-grow');
      t.appendChild(link(x.zone, '/dns/' + x.id + '#security'));
      if (x.reason) t.appendChild(h('small', 'hud-why', x.reason));
      li.appendChild(t);
      li.appendChild(h('span', 'hud-age', 'for ' + dur(x.for)));
      list.appendChild(li);
    });
  }

  function work(w) {
    var box = clear(q('work')), list = clear(q('deploys'));
    if (!w) return;
    kpi(box, 'Running', nf.format(w.running), w.queued ? w.queued + ' queued' : 'none waiting');
    kpi(box, 'Failed, 24h', nf.format(w.failed), null, w.failed ? 'warning' : null);
    kpi(box, 'Deploys, 24h', nf.format(w.deploys));
    w.recent.forEach(function (d) {
      var bad = d.status === 'failed' || d.guard === 'rolled_back';
      var li = h('li', 'hud-item hud-sev-' + (bad ? 'warning' : d.status === 'running' ? 'info' : 'ok'));
      li.appendChild(h('span', 'hud-dot'));
      var t = h('span', 'hud-grow', d.site);
      t.appendChild(h('small', 'hud-why', d.guard === 'rolled_back' ? 'rolled back by the deploy guard' : d.status + (d.commit ? ' · ' + d.commit : '')));
      li.appendChild(t);
      li.appendChild(h('span', 'hud-age', dur(d.ago)));
      list.appendChild(li);
    });
  }

  function traffic(t) {
    var box = clear(q('traffic')), chart = clear(q('chart')), list = clear(q('struggling'));
    if (!t) return;
    q('sites').textContent = plural(t.sites, 'site', 'sites') + ' live';
    kpi(box, 'Requests / min', nf.format(t.per_minute), nf.format(t.total) + ' this hour');
    kpi(box, 'Server errors', t.error_rate + '%', '5xx share', t.error_rate >= 5 ? 'critical' : t.error_rate >= 1 ? 'warning' : null);
    kpi(box, 'Slowest p95', t.p95 ? nf.format(t.p95) + ' ms' : '–', 'worst site-minute', t.p95 >= 3000 ? 'warning' : null);
    var blocked = t.blocked.reduce(function (a, b) { return a + b; }, 0);
    kpi(box, 'Firewall blocks', nf.format(blocked), 'this hour');
    var n = t.requests.length;
    if (n > 1) {
      var max = Math.max.apply(null, t.requests.concat([1]));
      var emax = Math.max.apply(null, t.errors.concat([1]));
      var x = function (i) { return (i / (n - 1)) * 600; };
      var pts = t.requests.map(function (v, i) { return x(i).toFixed(1) + ',' + (116 - (v / max) * 106).toFixed(1); });
      s('path', { d: 'M0,120 L' + pts.join(' L') + ' L600,120 Z', class: 'hud-area' }, chart);
      s('path', { d: 'M' + pts.join(' L'), class: 'hud-line' }, chart);
      if (t.errors.some(function (v) { return v > 0; })) {
        var epts = t.errors.map(function (v, i) { return x(i).toFixed(1) + ',' + (118 - (v / emax) * 40).toFixed(1); });
        s('path', { d: 'M' + epts.join(' L'), class: 'hud-errline' }, chart);
      }
    }
    t.struggling.forEach(function (x) {
      var li = h('li', 'hud-item hud-sev-warning');
      li.appendChild(h('span', 'hud-dot'));
      li.appendChild(link(x.site, '/sites/' + x.id));
      li.appendChild(h('span', 'hud-age', x.rate + '% errors'));
      list.appendChild(li);
    });
  }

  function bar(label, pct) {
    var row = h('div', 'hud-bar');
    row.appendChild(h('span', 'hud-bar-label', label));
    var track = h('span', 'hud-bar-track');
    var fill = h('span', 'hud-bar-fill' + (pct >= 90 ? ' hud-critical' : pct >= 75 ? ' hud-warning' : ''));
    fill.style.width = Math.max(0, Math.min(100, pct || 0)) + '%';
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(h('span', 'hud-bar-value', pct == null ? '–' : pct + '%'));
    return row;
  }

  function servers(list) {
    var box = clear(q('servers'));
    if (!list) return;
    box.classList.toggle('hud-tiles-compact', list.length > 4);
    box.classList.toggle('hud-tiles-mini', list.length > 8);
    if (!list.length) { box.appendChild(h('p', 'hud-empty', 'No servers yet')); return; }
    list.forEach(function (v) {
      var tile = h('a', 'hud-tile hud-state-' + v.state);
      tile.href = '/servers/' + v.id;
      var head = h('div', 'hud-tile-head');
      head.appendChild(h('span', 'hud-dot'));
      head.appendChild(h('strong', null, v.name));
      head.appendChild(h('span', 'hud-role', v.db ? v.role + ' · db ' + v.db.role : v.role));
      tile.appendChild(head);
      if (v.state !== 'ok') tile.appendChild(h('div', 'hud-tile-state', v.state === 'offline' ? 'Offline · last seen ' + dur(v.seen) + ' ago' : v.state));
      tile.appendChild(h('div', 'hud-tile-mini', ['CPU', 'Mem', 'Disk'].map(function (l, i) { var n = [v.load, v.mem, v.disk][i]; return l + ' ' + (n == null ? '–' : n + '%'); }).join(' · ')));
      tile.appendChild(bar('CPU', v.load));
      tile.appendChild(bar('Mem', v.mem));
      tile.appendChild(bar('Disk', v.disk));
      if (v.cpu && v.cpu.length > 1) {
        var sv = s('svg', { class: 'hud-spark', viewBox: '0 0 100 20', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
        var pts = v.cpu.map(function (c, i) { return (i / (v.cpu.length - 1) * 100).toFixed(1) + ',' + (19 - Math.min(100, c) / 100 * 18).toFixed(1); });
        s('path', { d: 'M' + pts.join(' L') }, sv);
        tile.appendChild(sv);
      }
      var foot = [];
      if (v.db && v.db.lag) foot.push('lag ' + dur(v.db.lag));
      if (v.updates) foot.push(plural(v.updates, 'security update', 'security updates'));
      if (v.reboot) foot.push('reboot needed');
      if (foot.length) tile.appendChild(h('div', 'hud-tile-foot', foot.join(' · ')));
      box.appendChild(tile);
    });
  }

  function clusters(c) {
    var panel = root.querySelector('[data-hud-clusters-panel]');
    var list = clear(q('clusters'));
    panel.hidden = !c || !c.length;
    (c || []).forEach(function (x) {
      var bad = x.status !== 'healthy' && x.status !== 'active';
      var li = h('li', 'hud-item hud-sev-' + (bad ? 'warning' : 'ok'));
      li.appendChild(h('span', 'hud-dot'));
      var t = h('span', 'hud-grow', x.name);
      t.appendChild(h('small', 'hud-why', x.members.map(function (m) { return (m.ok ? '' : '✕ ') + m.name + ' (' + m.role + ')'; }).join(', ')));
      li.appendChild(t);
      li.appendChild(h('span', 'hud-age', x.lag ? 'lag ' + dur(x.lag) : x.status));
      list.appendChild(li);
    });
  }

  function security(sec) {
    var box = clear(q('security'));
    if (!sec) return;
    kpi(box, 'Firewall blocks', nf.format(sec.waf));
    kpi(box, 'Addresses banned', nf.format(sec.bans));
    kpi(box, 'Security events', nf.format(sec.events), sec.events_critical ? sec.events_critical + ' critical' : null, sec.events_critical ? 'critical' : null);
  }

  function checks(d) {
    var list = clear(q('checks'));
    function row(tone, label, value) {
      var li = h('li', 'hud-check hud-' + tone);
      li.appendChild(h('span', 'hud-check-mark', tone === 'ok' ? '✓' : tone === 'neutral' ? '–' : '!'));
      li.appendChild(h('span', 'hud-grow', label));
      li.appendChild(h('span', 'hud-check-value', value));
      list.appendChild(li);
    }
    var b = d.backups, p = d.platform, sec = d.security, biz = d.business;
    if (b) {
      row(b.failed ? 'critical' : b.last != null && b.last > 26 * 3600 ? 'warning' : 'ok', 'Backups, 24h',
        nf.format(b.ok) + ' done' + (b.failed ? ' · ' + b.failed + ' failed' : '') + (b.running ? ' · ' + b.running + ' running' : ''));
      if (b.offsite) row(b.offsite_late ? 'critical' : 'ok', 'Locked offsite copy', b.offsite_late ? b.offsite_late + ' late' : 'up to date');
    }
    if (p) {
      row(p.worker == null ? 'neutral' : p.worker > 300 ? 'critical' : 'ok', 'Control worker', p.worker == null ? 'unknown' : p.worker > 300 ? 'stopped ' + dur(p.worker) + ' ago' : 'running');
      row(p.deadman == null ? 'neutral' : p.deadman ? 'ok' : 'critical', "Dead-man's switch", p.deadman == null ? 'not set up' : p.deadman ? 'healthy' : 'reporting a problem');
      row(p.email == null ? 'neutral' : p.email === 'sent' ? 'ok' : 'critical', 'Alert email', p.email == null ? 'nothing sent yet' : p.email === 'sent' ? 'working' : 'failing');
      row(p.devices ? 'ok' : 'neutral', 'Devices with notifications', nf.format(p.devices));
    }
    if (sec) {
      row(sec.updates ? 'warning' : 'ok', 'Security updates waiting', nf.format(sec.updates));
      if (sec.cis != null) row(sec.cis >= 80 ? 'ok' : 'warning', 'CIS benchmark, average', sec.cis + '%');
      if (sec.vulns) row(sec.vulns.critical ? 'critical' : sec.vulns.high ? 'warning' : 'ok', 'Last vulnerability scan', sec.vulns.critical + ' critical · ' + sec.vulns.high + ' high');
    }
    if (biz) row(biz.past_due ? 'warning' : 'neutral', 'Customers', nf.format(biz.customers) + (biz.past_due ? ' · ' + biz.past_due + ' past due' : ''));
  }

  function flash(el) {
    if (!el) return;
    el.classList.remove('hud-flash');
    void el.offsetWidth;
    el.classList.add('hud-flash');
  }

  function render(d) {
    root.setAttribute('data-level', d.status.level);
    root.querySelector('[data-hud-headline]').textContent = d.status.headline;
    document.title = (d.status.level === 'ok' ? '● ' : d.status.level === 'critical' ? '▲ ' : '◆ ') + d.status.headline + ' · HUD';
    alerts(d.alerts);
    attack(d.attack);
    work(d.work);
    traffic(d.traffic);
    servers(d.servers);
    clusters(d.clusters);
    security(d.security);
    checks(d);
    q('version').textContent = 'v' + d.version;
    if (d.platform && d.platform.zone) zone = d.platform.zone;
    last = d;
  }

  // ------------------------------------------------------------------ live

  function poll() {
    if (document.hidden) return;
    fetch(root.getAttribute('data-feed'), { credentials: 'same-origin', headers: { Accept: 'application/json' }, cache: 'no-store' })
      .then(function (r) {
        var json = (r.headers.get('Content-Type') || '').indexOf('application/json') === 0;
        if (!r.ok || !json) throw new Error(r.status === 401 || r.status === 403 || (r.ok && !json) ? 'signed-out' : 'http');
        return r.json();
      })
      .then(function (d) { failures = 0; lastOk = Date.now(); root.classList.remove('hud-stale', 'hud-signed-out'); render(d); })
      .catch(function (e) {
        failures++;
        if (e && e.message === 'signed-out') root.classList.add('hud-signed-out');
        else if (failures >= 2) root.classList.add('hud-stale');
      });
  }

  var zone = 'UTC';
  function clocks() {
    var now = new Date();
    var fmt = function (tz) {
      try { return now.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: tz }); } catch (e) { return now.toISOString().slice(11, 16); }
    };
    root.querySelector('[data-hud-clock="local"]').textContent = fmt(zone);
    root.querySelector('[data-hud-clock="utc"]').textContent = fmt('UTC');
    root.querySelector('[data-hud-zone]').textContent = zone.replace(/^.*\//, '').replace(/_/g, ' ');
    root.querySelector('[data-hud-clock="utc"]').parentNode.hidden = zone === 'UTC';
    var ago = Math.round((Date.now() - lastOk) / 1000);
    q('updated').textContent = root.classList.contains('hud-signed-out') ? 'Signed out: open the panel and sign in again'
      : root.classList.contains('hud-stale') ? 'Connection lost · last update ' + dur(ago) + ' ago · retrying'
      : 'Live · updated ' + (ago < 5 ? 'just now' : dur(ago) + ' ago');
  }

  // Keep a wall screen awake while this is showing.
  var lock = null;
  function wake() {
    if (!('wakeLock' in navigator) || document.hidden || lock) return;
    navigator.wakeLock.request('screen').then(function (l) { lock = l; l.addEventListener('release', function () { lock = null; }); }).catch(function () {});
  }

  var full = root.querySelector('[data-hud-fullscreen]');
  if (full) {
    if (!document.documentElement.requestFullscreen) full.hidden = true;
    full.addEventListener('click', function () {
      if (document.fullscreenElement) document.exitFullscreen(); else document.documentElement.requestFullscreen().catch(function () {});
    });
    document.addEventListener('fullscreenchange', function () { full.textContent = document.fullscreenElement ? 'Exit full screen' : 'Full screen'; });
  }

  try { render(JSON.parse(document.getElementById('hud-initial').textContent)); } catch (e) { /* the first poll fills it */ }
  clocks();
  wake();
  setInterval(poll, EVERY);
  setInterval(clocks, 1000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) { poll(); wake(); } });
})();
