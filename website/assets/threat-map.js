/*
 * Live threat map, shared by the panel (Security → Live threat map) and the
 * website. The website's copy (website/assets/threat-map.js) must stay
 * identical: a test compares them.
 *
 *   <div data-threat-map data-mode="admin|public" data-feed="…" data-assets="/assets/map/">
 *
 * admin:  asks data-feed every 10 seconds for what our servers blocked since
 *         the last ask (drawn with their real spacing, about 10 s behind) and
 *         for each new Cloudflare batch, which is replayed over 15 minutes.
 * public: data-feed gives countries and rounded counts for an hour; the map
 *         plays them back as a loop, a minute at a time, refreshed every 5 min.
 *
 * Lines are drawn from the attacking country to our servers. With reduce
 * motion on, countries light up and fade instead. No inline styles (the
 * panel's CSP): animation sets SVG attributes, and colours come from CSS.
 */
(function () {
  'use strict';

  var root = document.querySelector('[data-threat-map]');
  if (!root || !window.fetch || !window.DOMParser) return;

  var NS = 'http://www.w3.org/2000/svg';
  var mode = root.getAttribute('data-mode') === 'public' ? 'public' : 'admin';
  var feedUrl = root.getAttribute('data-feed');
  var assets = root.getAttribute('data-assets') || '/assets/map/';
  var stage = root.querySelector('[data-tm-stage]');
  var reduce = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };
  var nf = window.Intl ? new Intl.NumberFormat() : { format: String };
  var MAX_ARCS = 70;

  var meta, svg, layerArcs, layerHits, home = { lon: -0.13, lat: 51.51, label: 'London' }, homeXY = [0, 0];
  var queue = [];          // {at: ms, ev}
  var anims = [];          // {start, dur, step(p), done()}
  var arcsLive = 0;
  var paused = false;
  var selected = null;

  function $(sel) { return root.querySelector(sel); }
  function el(name, attrs, parent) {
    var n = document.createElementNS(NS, name);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }
  function html(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function project(lon, lat) {
    return [(lon + 180) / 360 * meta.w, (meta.top - lat) / (meta.top - meta.bottom) * meta.h];
  }
  function countryName(cc) {
    var c = cc && meta.countries[cc];
    return c ? c[2] : (cc || 'Unknown');
  }
  function clock(t) {
    return new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  // ------------------------------------------------------------------ setup

  Promise.all([
    fetch(assets + 'world.svg').then(function (r) { if (!r.ok) throw r; return r.text(); }),
    fetch(assets + 'countries.json').then(function (r) { if (!r.ok) throw r; return r.json(); })
  ]).then(function (res) {
    meta = res[1];
    var doc = new DOMParser().parseFromString(res[0], 'image/svg+xml');
    svg = document.importNode(doc.documentElement, true);
    svg.setAttribute('class', 'tm-svg');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'World map of attacks on our servers');
    svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    stage.appendChild(svg);
    layerArcs = el('g', { 'class': 'tm-arcs' }, svg);
    layerHits = el('g', { 'class': 'tm-hits' }, svg);
    svg.addEventListener('click', function (e) {
      var cc = e.target && e.target.getAttribute && e.target.getAttribute('data-cc');
      if (cc && mode === 'admin') openCountry(cc);
    });
    var pause = $('[data-tm-pause]');
    if (pause) pause.addEventListener('click', function () {
      paused = !paused;
      pause.setAttribute('aria-pressed', paused ? 'true' : 'false');
      pause.textContent = paused ? 'Play' : 'Pause';
    });
    if (mode === 'admin') startAdmin(); else startPublic();
    setInterval(tickQueue, 200);
  }).catch(function () {
    root.classList.add('tm-failed');
  });

  function placeHome(h) {
    if (h) home = h;
    homeXY = project(home.lon, home.lat);
    var old = svg.querySelector('.tm-home');
    if (old) old.parentNode.removeChild(old);
    var g = el('g', { 'class': 'tm-home', transform: 'translate(' + homeXY[0].toFixed(1) + ' ' + homeXY[1].toFixed(1) + ')' }, svg);
    el('circle', { r: 9, 'class': 'tm-home-halo' }, g);
    el('circle', { r: 3.2, 'class': 'tm-home-dot' }, g);
    var t = el('text', { x: 7, y: -7, 'class': 'tm-home-label' }, g);
    t.textContent = home.label;
  }

  // ------------------------------------------------------------- animation

  function frame(now) {
    for (var i = anims.length - 1; i >= 0; i--) {
      var a = anims[i];
      var p = Math.min(1, (now - a.start) / a.dur);
      a.step(p);
      if (p >= 1) { anims.splice(i, 1); if (a.done) a.done(); }
    }
    if (anims.length) requestAnimationFrame(frame);
  }
  function animate(dur, step, done) {
    anims.push({ start: performance.now(), dur: dur, step: step, done: done });
    if (anims.length === 1) requestAnimationFrame(frame);
  }
  function easeOut(p) { return 1 - Math.pow(1 - p, 3); }

  function fire(ev) {
    if (mode === 'admin') addRow(ev);
    if (paused || document.hidden) return;
    var c = ev.cc && meta.countries[ev.cc];
    if (!c) return;
    var j = 1.6;
    var s = project(c[0] + (Math.random() - 0.5) * j * 2, c[1] + (Math.random() - 0.5) * j);
    var cls = 'tm-' + ev.type;

    if (reduce.matches || arcsLive >= MAX_ARCS) {
      var dot = el('circle', { cx: s[0].toFixed(1), cy: s[1].toFixed(1), r: 3, 'class': 'tm-dot ' + cls }, layerHits);
      setTimeout(function () { dot.classList.add('tm-fade'); }, 900);
      setTimeout(function () { dot.remove(); }, 2200);
      return;
    }

    var dx = homeXY[0] - s[0], dy = homeXY[1] - s[1];
    var dist = Math.sqrt(dx * dx + dy * dy);
    if (dist < 4) { hit(cls); return; }
    var lift = Math.min(160, dist * 0.38);
    var cx = (s[0] + homeXY[0]) / 2 - dy / dist * lift * 0.25;
    var cy = (s[1] + homeXY[1]) / 2 - lift;
    var d = 'M' + s[0].toFixed(1) + ',' + s[1].toFixed(1) + 'Q' + cx.toFixed(1) + ',' + cy.toFixed(1) + ' ' + homeXY[0].toFixed(1) + ',' + homeXY[1].toFixed(1);
    var width = Math.min(2.8, 1 + Math.log(Math.max(1, ev.n || 1)) / Math.LN10 * 0.6);
    var path = el('path', { d: d, 'class': 'tm-arc ' + cls, 'stroke-width': width.toFixed(2) }, layerArcs);
    var head = el('circle', { r: (width + 0.8).toFixed(1), 'class': 'tm-head ' + cls }, layerArcs);
    var ping = el('circle', { cx: s[0].toFixed(1), cy: s[1].toFixed(1), r: 1, 'class': 'tm-ping ' + cls }, layerHits);
    var L = path.getTotalLength();
    path.setAttribute('stroke-dasharray', L.toFixed(1) + ' ' + L.toFixed(1));
    path.setAttribute('stroke-dashoffset', L.toFixed(1));
    arcsLive++;
    var dur = 1100 + Math.min(900, dist * 1.6);

    animate(700, function (p) {
      ping.setAttribute('r', (1 + 9 * easeOut(p)).toFixed(1));
      ping.setAttribute('opacity', (1 - p).toFixed(2));
    }, function () { ping.remove(); });

    animate(dur, function (p) {
      var e = easeOut(p);
      path.setAttribute('stroke-dashoffset', (L * (1 - e)).toFixed(1));
      var pt = path.getPointAtLength(L * e);
      head.setAttribute('cx', pt.x.toFixed(1));
      head.setAttribute('cy', pt.y.toFixed(1));
    }, function () {
      head.remove();
      hit(cls);
      animate(900, function (p) { path.setAttribute('opacity', (1 - p).toFixed(2)); }, function () { path.remove(); arcsLive--; });
    });
  }

  function hit(cls) {
    var ring = el('circle', { cx: homeXY[0].toFixed(1), cy: homeXY[1].toFixed(1), r: 3, 'class': 'tm-ring ' + cls }, layerHits);
    animate(800, function (p) {
      ring.setAttribute('r', (3 + 14 * easeOut(p)).toFixed(1));
      ring.setAttribute('opacity', (0.9 * (1 - p)).toFixed(2));
    }, function () { ring.remove(); });
  }

  function schedule(ev, delayMs) {
    queue.push({ at: Date.now() + Math.max(0, delayMs), ev: ev });
  }
  function tickQueue() {
    if (!queue.length) return;
    var now = Date.now();
    var due = [];
    queue = queue.filter(function (q) { if (q.at <= now) { due.push(q); return false; } return true; });
    due.sort(function (a, b) { return a.at - b.at; });
    // A backlog (a hidden tab coming back) is shown, not replayed.
    if (due.length > 30) due = due.slice(-30);
    due.forEach(function (q) { fire(q.ev); });
  }

  // ------------------------------------------------------------------ admin

  var since = 0, edgeBucket = 0, polling = false, firstPoll = true;
  var TYPES = { edge: 'Edge', waf: 'WAF', probe: 'Scanner', ban: 'Ban', ssh: 'SSH' };

  function startAdmin() {
    placeHome();
    poll();
    setInterval(function () { if (!document.hidden) poll(); }, 10000);
    var close = $('[data-tm-country-close]');
    if (close) close.addEventListener('click', closeCountry);
  }

  function poll() {
    if (polling) return;
    polling = true;
    var url = feedUrl + (feedUrl.indexOf('?') < 0 ? '?' : '&') + 'since=' + since + '&edge=' + edgeBucket;
    fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw r; return r.json(); })
      .then(function (data) {
        root.classList.remove('tm-offline');
        if (firstPoll) placeHome(data.home);
        var window_ = firstPoll ? 0 : Math.max(1, data.now - since);
        (data.events || []).forEach(function (ev, i, all) {
          // First load: the last few minutes, played over the first 12 seconds. After that: real spacing.
          var delay = firstPoll ? (i / Math.max(1, all.length)) * 12000 : (ev.t - since) / window_ * 10000;
          schedule(ev, delay);
        });
        if (data.edge && data.edge.bucket > edgeBucket) {
          edgeBucket = data.edge.bucket;
          var items = data.edge.items || [];
          items.forEach(function (ev, i) {
            schedule(ev, i < 6 && firstPoll ? i * 900 : Math.random() * 900000);
          });
          var note = $('[data-tm-edge-note]');
          if (note) note.textContent = nf.format(data.edge.total) + ' blocked or challenged in the 15 minutes from ' + clock(data.edge.bucket) + ', replayed over the next 15 minutes';
        }
        since = data.now;
        firstPoll = false;
        totals(data.totals);
      })
      .catch(function () { root.classList.add('tm-offline'); })
      .then(function () { polling = false; });
  }

  function totals(t) {
    if (!t) return;
    ['hour', 'day'].forEach(function (k) {
      var all = 0;
      var b = root.querySelector('[data-tm-n="' + k + '.bans"]');
      if (b && t[k]) b.textContent = nf.format((t[k].ban || 0) + (t[k].ssh || 0));
      Object.keys(t[k] || {}).forEach(function (type) {
        all += t[k][type];
        var n = root.querySelector('[data-tm-n="' + k + '.' + type + '"]');
        if (n) n.textContent = nf.format(t[k][type]);
      });
      var n = root.querySelector('[data-tm-n="' + k + '.all"]');
      if (n) n.textContent = nf.format(all);
    });
    var top = $('[data-tm-top]');
    if (top) {
      top.textContent = '';
      var max = t.countries && t.countries.length ? t.countries[0].n : 1;
      (t.countries || []).forEach(function (c) {
        var li = html('li');
        var b = html('button', 'tm-top-btn');
        b.type = 'button';
        b.appendChild(html('span', 'tm-top-name', countryName(c.cc)));
        b.appendChild(html('span', 'tm-top-n', nf.format(c.n)));
        var bar = html('span', 'tm-top-bar');
        var fill = html('span', 'tm-top-fill');
        fill.style.width = Math.max(2, Math.round(c.n / max * 100)) + '%';
        bar.appendChild(fill);
        b.appendChild(bar);
        b.addEventListener('click', function () { openCountry(c.cc); });
        li.appendChild(b);
        top.appendChild(li);
      });
      if (!t.countries || !t.countries.length) top.appendChild(html('li', 'muted small', 'Nothing in the last day.'));
    }
  }

  function addRow(ev) {
    var list = $('[data-tm-feed]');
    if (!list) return;
    var empty = list.querySelector('.tm-empty');
    if (empty) empty.remove();
    var li = html('li', 'tm-row');
    li.appendChild(html('span', 'tm-badge tm-' + ev.type, TYPES[ev.type] || ev.type));
    var main = html('span', 'tm-row-main');
    var line = html('span', 'tm-row-line');
    line.appendChild(html('strong', null, countryName(ev.cc)));
    line.appendChild(document.createTextNode(' ' + ev.ip + (ev.n > 1 ? ' ×' + nf.format(ev.n) : '')));
    main.appendChild(line);
    var sub = (ev.site ? ev.site + ' · ' : '') + (ev.detail || '');
    if (sub) main.appendChild(html('span', 'tm-row-sub', sub));
    li.appendChild(main);
    li.appendChild(html('time', 'tm-row-time', new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })));
    list.insertBefore(li, list.firstChild);
    while (list.children.length > 60) list.removeChild(list.lastChild);
  }

  function openCountry(cc) {
    var box = $('[data-tm-country]');
    if (!box) return;
    if (selected) { var o = svg.querySelectorAll('[data-cc="' + selected + '"]'); for (var i = 0; i < o.length; i++) o[i].classList.remove('tm-selected'); }
    selected = cc;
    var mine = svg.querySelectorAll('[data-cc="' + cc + '"]');
    for (var k = 0; k < mine.length; k++) mine[k].classList.add('tm-selected');
    box.hidden = false;
    $('[data-tm-country-name]').textContent = countryName(cc);
    var body = $('[data-tm-country-body]');
    body.textContent = 'Loading…';
    fetch('/security/map/country/' + encodeURIComponent(cc), { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw r; return r.json(); })
      .then(function (d) {
        if (selected !== cc) return;
        body.textContent = '';
        var types = html('p', 'tm-country-types');
        var parts = [];
        Object.keys(d.types || {}).forEach(function (t) { parts.push((TYPES[t] || t) + ' ' + nf.format(d.types[t])); });
        types.textContent = parts.length ? 'Last 24 hours: ' + parts.join(' · ') : 'Nothing from here in the last 24 hours.';
        body.appendChild(types);
        if (!d.addresses.length) return;
        var table = html('table', 'table tm-country-table');
        var head = html('thead');
        var hr = html('tr');
        ['Address', 'Events', ''].forEach(function (h, i) { hr.appendChild(html('th', i === 1 ? 'right' : null, h)); });
        head.appendChild(hr);
        table.appendChild(head);
        var tb = html('tbody');
        d.addresses.forEach(function (a) {
          var tr = html('tr');
          var td = html('td', 'small');
          td.appendChild(html('code', null, a.ip));
          if (a.network) td.appendChild(html('small', 'block muted', a.network));
          tr.appendChild(td);
          tr.appendChild(html('td', 'right small', nf.format(a.n)));
          var act = html('td', 'right');
          if (a.banned) {
            act.appendChild(html('span', 'badge badge-neutral', 'banned'));
          } else {
            var link = html('a', 'btn btn-sm', 'Block…');
            link.href = '/firewall?ip=' + encodeURIComponent(a.ip);
            act.appendChild(link);
          }
          tr.appendChild(act);
          tb.appendChild(tr);
        });
        table.appendChild(tb);
        var wrap = html('div', 'table-wrap');
        wrap.appendChild(table);
        body.appendChild(wrap);
      })
      .catch(function () { if (selected === cc) body.textContent = 'Couldn\u2019t load this country. Try again in a moment.'; });
  }

  function closeCountry() {
    var box = $('[data-tm-country]');
    if (box) box.hidden = true;
    if (selected) { var o = svg.querySelectorAll('[data-cc="' + selected + '"]'); for (var i = 0; i < o.length; i++) o[i].classList.remove('tm-selected'); }
    selected = null;
  }

  // ----------------------------------------------------------------- public

  var pub = null;

  function startPublic() {
    loadPublic();
    setInterval(loadPublic, 300000);
    setInterval(function () { if (pub && !document.hidden) playMinute(); }, 60000);
  }

  function loadPublic() {
    fetch(feedUrl, { headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw r; return r.json(); })
      .then(function (d) {
        if (!d || !d.countries || !d.countries.length) throw d;
        var first = !pub;
        pub = d;
        placeHome(d.home);
        root.hidden = false;
        var total = $('[data-tm-public-total]');
        if (total) total.textContent = nf.format(d.total);
        var to = $('[data-tm-public-to]');
        if (to) { to.textContent = clock(Date.parse(d.to) / 1000); to.setAttribute('datetime', d.to); }
        var top = $('[data-tm-top]');
        if (top) {
          top.textContent = '';
          d.countries.slice(0, 6).forEach(function (c) {
            var li = html('li');
            li.appendChild(html('span', 'tm-top-name', countryName(c.cc)));
            li.appendChild(html('span', 'tm-top-n', nf.format(c.edge + c.firewall)));
            top.appendChild(li);
          });
        }
        if (first) playMinute();
      })
      .catch(function () { if (!pub) root.hidden = true; });
  }

  // One minute of the hour, in proportion: busier countries send more lines.
  function playMinute() {
    var rows = pub.countries;
    var sum = rows.reduce(function (s, c) { return s + c.edge + c.firewall; }, 0) || 1;
    var budget = Math.min(80, Math.max(24, rows.length * 2));
    rows.forEach(function (c) {
      var k = Math.max(1, Math.round((c.edge + c.firewall) / sum * budget));
      var fwShare = c.firewall / Math.max(1, c.edge + c.firewall);
      for (var i = 0; i < k; i++) {
        schedule({ type: Math.random() < fwShare ? 'waf' : 'edge', cc: c.cc, n: 1 }, Math.random() * 60000);
      }
    });
  }
})();
