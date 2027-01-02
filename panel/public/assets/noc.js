/*
 * ManageHost NOC screen: incidents to take, the service matrix, the edge
 * network, email and a timeline. Reads /hud/noc/data every 15 seconds.
 * Everything is built with textContent (never HTML from data).
 */
(function () {
  'use strict';
  var root = document.querySelector('[data-noc]');
  if (!root) return;
  var EVERY = 15000;
  var nf = window.Intl ? new Intl.NumberFormat() : { format: String };
  var columns = {};
  try { columns = JSON.parse(document.getElementById('noc-columns').textContent); } catch (e) { /* no header row */ }
  var token = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';
  var lastOk = Date.now(), failures = 0, busy = {};

  function q(name) { return root.querySelector('[data-noc="' + name + '"]'); }
  function h(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function clear(e) { while (e && e.firstChild) e.removeChild(e.firstChild); return e; }
  function dur(sec) {
    if (sec == null) return '–';
    if (sec < 0) sec = 0;
    if (sec < 60) return sec + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm';
    if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + (Math.floor(sec / 60) % 60) + 'm';
    return Math.floor(sec / 86400) + 'd';
  }
  function link(text, href, cls) {
    var a = h('a', cls || 'hud-link', text);
    a.href = href && href.charAt(0) === '/' ? href : '/alerts';
    return a;
  }
  function empty(list, text) { list.appendChild(h('li', 'hud-empty', text)); }

  // ------------------------------------------------------------------ incidents

  function act(id, what, note) {
    if (busy[id]) return;
    busy[id] = 1;
    var body = new URLSearchParams();
    body.set('_csrf', token);
    if (note) body.set('note', note);
    fetch('/hud/noc/alerts/' + encodeURIComponent(id) + '/' + what, {
      method: 'POST', credentials: 'same-origin', body: body,
      headers: { Accept: 'application/json', 'X-CSRF-Token': token }
    }).then(function () { delete busy[id]; poll(); }, function () { delete busy[id]; });
  }

  function incidents(d) {
    var list = clear(q('incidents')), counts = clear(q('incident-counts'));
    if (!d) { empty(list, 'Unavailable'); return; }
    var waiting = d.list.filter(function (i) { return !i.acked_by; }).length;
    if (waiting) counts.appendChild(h('span', 'hud-chip hud-warning', waiting + ' to take'));
    if (d.list.length - waiting) counts.appendChild(h('span', 'hud-chip', (d.list.length - waiting) + ' in hand'));
    if (d.resolved_1h) counts.appendChild(h('span', 'hud-chip hud-ok', d.resolved_1h + ' resolved, 1h'));
    if (!d.list.length) { empty(list, 'Nothing open. All quiet.'); return; }
    d.list.forEach(function (i) {
      var li = h('li', 'noc-incident hud-sev-' + i.severity + ' noc-clock-' + i.clock);
      var main = h('div', 'noc-incident-main');
      var top = h('div', 'noc-incident-top');
      top.appendChild(h('span', 'noc-sev', i.severity));
      top.appendChild(h('span', 'noc-kind', i.kind));
      top.appendChild(h('span', 'noc-age', 'open ' + dur(i.age)));
      main.appendChild(top);
      main.appendChild(link(i.subject, i.url, 'noc-subject'));
      var foot = h('div', 'noc-incident-foot');
      if (i.acked_by) {
        foot.appendChild(h('span', 'noc-owner', i.acked_by + ' has it · ' + dur(i.acked_ago) + ' ago' + (i.note ? ' · ' + i.note : '')));
      } else {
        foot.appendChild(h('span', 'noc-due', i.clock === 'late' ? 'Past the response time by ' + dur(-i.left) : 'Take within ' + dur(i.left)));
      }
      main.appendChild(foot);
      li.appendChild(main);
      var btn = h('button', 'hud-btn noc-take', i.acked_by ? 'Hand back' : 'Take it');
      btn.type = 'button';
      btn.addEventListener('click', function () {
        if (i.acked_by) { act(i.id, 'release'); return; }
        var note = window.prompt('Taking "' + i.subject + '". A short note for the others (optional):', '');
        if (note === null) return;
        act(i.id, 'take', note);
      });
      li.appendChild(btn);
      list.appendChild(li);
    });
  }

  // ------------------------------------------------------------------ matrix

  var MARK = { ok: '✓', warn: '!', fail: '✕', na: '–' };
  function matrix(rows) {
    var t = clear(q('matrix'));
    if (!rows) return;
    var head = h('thead'), tr = h('tr');
    tr.appendChild(h('th', 'noc-server-col', 'Server'));
    Object.keys(columns).forEach(function (k) { tr.appendChild(h('th', null, columns[k])); });
    head.appendChild(tr);
    t.appendChild(head);
    var body = h('tbody');
    if (!rows.length) { var r0 = h('tr'); var td0 = h('td', 'hud-empty', 'No servers yet'); td0.colSpan = 7; r0.appendChild(td0); body.appendChild(r0); }
    rows.forEach(function (r) {
      var row = h('tr');
      var name = h('th', 'noc-server');
      name.scope = 'row';
      name.appendChild(link(r.name, '/servers/' + r.id));
      name.appendChild(h('small', 'noc-role', r.kind));
      row.appendChild(name);
      Object.keys(columns).forEach(function (k) {
        var c = r.cells[k] || { state: 'na', note: '' };
        var td = h('td', 'noc-cell noc-' + c.state);
        td.title = columns[k] + ': ' + (c.note || (c.state === 'na' ? 'not reported here' : c.state));
        td.appendChild(h('span', 'noc-mark', MARK[c.state] || '–'));
        if (c.note && c.state !== 'ok' && c.state !== 'na') td.appendChild(h('small', 'noc-note', c.note));
        row.appendChild(td);
      });
      body.appendChild(row);
    });
    t.appendChild(body);
  }

  // ------------------------------------------------------------------ edges, email

  function edges(list) {
    var box = clear(q('edges'));
    if (!list) { empty(box, 'Unavailable'); return; }
    if (!list.length) { empty(box, 'No edge servers'); return; }
    list.forEach(function (e) {
      var tone = e.state === 'down' ? 'critical' : e.state === 'late' || e.error_pct >= 2 ? 'warning' : e.state === 'paused' ? 'info' : 'ok';
      var li = h('li', 'hud-item hud-sev-' + tone);
      li.appendChild(h('span', 'hud-dot'));
      var t = h('span', 'hud-grow', e.name + (e.geo ? ' · ' + e.geo : ''));
      var bits = e.state === 'down' ? ['not reporting for ' + dur(e.seen)] : e.state === 'paused' ? ['paused'] : [
        (e.rps == null ? '–' : nf.format(e.rps)) + ' req/s',
        e.stopped_pct + '% stopped',
        e.error_pct + '% errors',
        'p95 ' + (e.p95 == null ? '–' : nf.format(e.p95) + ' ms'),
        e.mbps == null ? null : e.mbps + ' Mb/s',
        e.cpu == null ? null : 'CPU ' + e.cpu + '%'
      ].filter(Boolean);
      t.appendChild(h('small', 'hud-why', bits.join(' · ')));
      li.appendChild(t);
      li.appendChild(h('span', 'hud-age', e.version || ''));
      box.appendChild(li);
    });
  }

  function email(list) {
    var box = clear(q('email'));
    if (!list) { empty(box, 'Unavailable'); return; }
    if (!list.length) { empty(box, 'No email server joined'); return; }
    list.forEach(function (m) {
      var stale = m.checked == null || m.checked > 300;
      var tone = m.health === false || m.down.length ? 'critical' : stale || (m.deferred || 0) >= 50 ? 'warning' : 'ok';
      var li = h('li', 'hud-item hud-sev-' + tone);
      li.appendChild(h('span', 'hud-dot'));
      var t = h('span', 'hud-grow');
      t.appendChild(link(m.name, '/servers/' + m.id));
      var bits = [
        m.health == null ? 'health not reported' : m.health ? 'GhostParse healthy' + (m.health_ms != null ? ' (' + m.health_ms + ' ms)' : '') : 'GhostParse health check failing',
        m.queue == null ? null : nf.format(m.queue) + ' in the mail queue' + (m.deferred ? ', ' + nf.format(m.deferred) + ' deferred' : ''),
        m.down.length ? 'stopped: ' + m.down.join(', ') : null,
        stale ? 'last check ' + dur(m.checked) + ' ago' : null
      ].filter(Boolean);
      t.appendChild(h('small', 'hud-why', bits.join(' · ')));
      li.appendChild(t);
      li.appendChild(h('span', 'hud-age', m.release || ''));
      box.appendChild(li);
    });
  }

  // ------------------------------------------------------------------ network

  var NS = 'http://www.w3.org/2000/svg';
  function svg(tag, attrs, parent) {
    var e = document.createElementNS(NS, tag);
    Object.keys(attrs).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (parent) parent.appendChild(e);
    return e;
  }
  function bps(v) {
    if (v == null) return '–';
    if (v >= 1e9) return (v / 1e9).toFixed(2) + ' Gb/s';
    if (v >= 1e6) return (v / 1e6).toFixed(v >= 1e8 ? 0 : 1) + ' Mb/s';
    if (v >= 1e3) return Math.round(v / 1e3) + ' kb/s';
    return v + ' b/s';
  }
  // One path per run of minutes with data, so a gap shows as a gap.
  function line(series, max, w, top, bottom, cls, parent) {
    var n = series.length, d = '';
    series.forEach(function (v, i) {
      if (v == null) return;
      var x = (i / (n - 1)) * w, y = bottom - (v / max) * (bottom - top);
      d += (i > 0 && series[i - 1] != null ? ' L' : ' M') + x.toFixed(1) + ',' + y.toFixed(1);
    });
    if (d) svg('path', { d: d.trim(), class: cls }, parent);
  }
  function kpiNet(box, label, value, note, tone) {
    var k = h('div', 'hud-kpi' + (tone ? ' hud-kpi-' + tone : ''));
    k.appendChild(h('span', 'hud-kpi-label', label));
    k.appendChild(h('strong', 'hud-kpi-value', value));
    if (note) k.appendChild(h('small', 'hud-kpi-note', note));
    box.appendChild(k);
  }
  function network(n) {
    var kpis = clear(q('net-kpis')), chart = clear(q('net-chart')), table = clear(q('net-servers'));
    if (!n) { kpis.appendChild(h('p', 'hud-empty', 'Unavailable')); return; }
    kpiNet(kpis, 'In now', bps(n.now_in), 'peak ' + bps(n.peak_in));
    kpiNet(kpis, 'Out now', bps(n.now_out), 'peak ' + bps(n.peak_out));
    var max = Math.max(1, n.peak_in || 0, n.peak_out || 0);
    line(n['in'], max, 600, 8, 116, 'noc-line-in', chart);
    line(n.out, max, 600, 8, 116, 'noc-line-out', chart);
    var head = h('thead'), tr = h('tr');
    ['Server', 'In', 'Out', 'Packets/s', 'Last hour'].forEach(function (t) { tr.appendChild(h('th', null, t)); });
    head.appendChild(tr);
    table.appendChild(head);
    var body = h('tbody');
    n.servers.forEach(function (v) {
      var row = h('tr', v.unusual ? 'noc-net-odd' : (v['in'] == null ? 'noc-net-quiet' : null));
      var name = h('th', 'noc-server');
      name.scope = 'row';
      name.appendChild(link(v.name, '/servers/' + v.id));
      name.appendChild(h('small', 'noc-role', v.unusual || v.kind));
      row.appendChild(name);
      var cin = h('td', 'noc-num noc-in', bps(v['in'])), cout = h('td', 'noc-num noc-out', bps(v.out));
      cin.title = 'Peak this hour ' + bps(v.peak_in) + (v.usual_in != null ? ' · usual ' + bps(v.usual_in) : '');
      cout.title = 'Peak this hour ' + bps(v.peak_out) + (v.usual_out != null ? ' · usual ' + bps(v.usual_out) : '');
      row.appendChild(cin);
      row.appendChild(cout);
      row.appendChild(h('td', 'noc-num', v.pps == null ? '–' : nf.format(v.pps)));
      var cell = h('td', 'noc-spark-cell');
      if (v['in'] != null || v.peak_in) {
        var sv = svg('svg', { class: 'noc-spark', viewBox: '0 0 100 20', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, cell);
        var m = Math.max(1, v.peak_in || 0, v.peak_out || 0);
        line(v.series_in, m, 100, 1, 19, 'noc-line-in', sv);
        line(v.series_out, m, 100, 1, 19, 'noc-line-out', sv);
      } else {
        cell.textContent = 'not reported yet';
      }
      row.appendChild(cell);
      body.appendChild(row);
    });
    table.appendChild(body);
  }

  function timeline(items) {
    var box = clear(q('timeline'));
    if (!items) { empty(box, 'Unavailable'); return; }
    if (!items.length) { empty(box, 'Nothing in the last six hours'); return; }
    items.forEach(function (i) {
      var li = h('li', 'noc-event hud-sev-' + i.tone);
      li.appendChild(h('time', 'noc-when', new Date(i.at * 1000).toISOString().slice(11, 16)));
      li.appendChild(h('span', 'noc-event-kind', i.kind));
      li.appendChild(link(i.text, i.url, 'noc-event-text'));
      box.appendChild(li);
    });
  }

  function render(d) {
    root.setAttribute('data-level', d.status.level);
    root.querySelector('[data-noc-headline]').textContent = d.status.headline;
    document.title = (d.status.level === 'ok' ? '● ' : d.status.level === 'critical' ? '▲ ' : '◆ ') + d.status.headline + ' · NOC';
    incidents(d.incidents);
    matrix(d.matrix);
    edges(d.edges);
    email(d.email);
    network(d.network);
    timeline(d.timeline);
  }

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

  function tick() {
    root.querySelector('[data-noc-clock]').textContent = new Date().toISOString().slice(11, 16);
    var ago = Math.round((Date.now() - lastOk) / 1000);
    q('updated').textContent = root.classList.contains('hud-signed-out') ? 'Signed out: open the panel and sign in again'
      : root.classList.contains('hud-stale') ? 'Connection lost · last update ' + dur(ago) + ' ago · retrying'
      : 'Live · updated ' + (ago < 5 ? 'just now' : dur(ago) + ' ago');
  }

  var lock = null;
  function wake() {
    if (!('wakeLock' in navigator) || document.hidden || lock) return;
    navigator.wakeLock.request('screen').then(function (l) { lock = l; l.addEventListener('release', function () { lock = null; }); }).catch(function () {});
  }

  try { render(JSON.parse(document.getElementById('noc-initial').textContent)); } catch (e) { /* the first poll fills it */ }
  tick();
  wake();
  setInterval(poll, EVERY);
  setInterval(tick, 1000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) { poll(); wake(); } });
})();
