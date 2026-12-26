// WILDYE site: menu, reveals, the autoscaling simulator and the contact form.
// Everything still works (and reads properly) without it.
(function () {
  'use strict';
  var root = document.documentElement;
  root.classList.remove('no-js');
  root.classList.add('js');

  var toggle = document.querySelector('.nav-toggle');
  var nav = document.getElementById('nav');
  if (toggle && nav) {
    toggle.addEventListener('click', function () {
      var open = nav.classList.toggle('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggle.textContent = open ? 'Close' : 'Menu';
    });
  }

  document.querySelectorAll('[data-year]').forEach(function (el) { el.textContent = new Date().getFullYear(); });

  // Reveal on scroll; anything already on screen shows straight away.
  var reveals = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } });
    }, { rootMargin: '0px 0px -8% 0px' });
    reveals.forEach(function (el) {
      if (el.getBoundingClientRect().top < window.innerHeight) { el.classList.add('in'); } else { io.observe(el); }
    });
  } else {
    reveals.forEach(function (el) { el.classList.add('in'); });
  }

  var still = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // A soft light that follows the pointer over the hero and the cards.
  if (!still && window.matchMedia('(hover: hover)').matches) {
    document.querySelectorAll('[data-spotlight]').forEach(function (el) {
      el.addEventListener('pointermove', function (e) {
        var r = el.getBoundingClientRect();
        el.style.setProperty('--mx', (e.clientX - r.left) + 'px');
        el.style.setProperty('--my', (e.clientY - r.top) + 'px');
      });
    });
  }

  // ---------------------------------------------------------------- PHP version switcher (illustration)
  var switcher = document.querySelector('[data-switcher]');
  if (switcher) {
    var log = switcher.querySelector('[data-switch-log]');
    var buttons = switcher.querySelectorAll('[data-v]');
    var choose = function (btn, focus) {
      buttons.forEach(function (b) {
        var on = b === btn;
        b.setAttribute('aria-checked', on ? 'true' : 'false');
        b.tabIndex = on ? 0 : -1;
      });
      if (focus) btn.focus();
      log.querySelectorAll('[data-ver]').forEach(function (el) { el.textContent = btn.getAttribute('data-v'); });
      log.classList.remove('flash');
      void log.offsetWidth;
      log.classList.add('flash');
    };
    buttons.forEach(function (b, i) {
      b.tabIndex = b.getAttribute('aria-checked') === 'true' ? 0 : -1;
      b.addEventListener('click', function () { choose(b, false); });
      b.addEventListener('keydown', function (e) {
        var step = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : (e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0);
        if (step) { e.preventDefault(); choose(buttons[(i + step + buttons.length) % buttons.length], true); }
      });
    });
  }

  // ---------------------------------------------------------------- simulator
  // The same rules as the platform's autoscaler, with one tick standing in for
  // a minute: add a server when the 3-minute average per server is over the
  // limit (one change at a time, then a cooldown); new servers spend a couple
  // of minutes deploying before they take traffic; hand back servers that were
  // added once 15 minutes would stay under half the limit.
  var sim = document.querySelector('[data-sim]');
  if (sim) {
    var LIMIT = 600, MIN = 2, MAX = 8, TICK = 550, JOIN = 3, COOLDOWN = 2, QUIET = 15;
    var CAPACITY = 900; // where a server starts to struggle in this illustration
    var names = ['web-1', 'web-2', 'pool-1', 'pool-2', 'pool-3', 'pool-4', 'pool-5', 'pool-6'];
    var nodes = names.map(function (n, i) { return { name: n, state: i < MIN ? 'serving' : 'pool', timer: 0, base: i < MIN }; });
    var range = sim.querySelector('#sim-range');
    var rateEl = sim.querySelector('[data-rate]');
    var grid = sim.querySelector('[data-nodes]');
    var out = {
      serving: sim.querySelector('[data-serving]'),
      per: sim.querySelector('[data-per]'),
      joining: sim.querySelector('[data-joining]'),
      decision: sim.querySelector('[data-decision]')
    };
    var history = [];
    var cooldown = 0;
    var rate = Number(range.value);
    var fmt = function (n) { return Math.round(n).toLocaleString('en-GB'); };

    grid.innerHTML = nodes.map(function (n) {
      return '<div class="node" data-state="' + n.state + '"><header><span class="n">' + n.name + '</span><span class="s"></span></header><div class="load"><i></i></div><div class="r"></div></div>';
    }).join('');
    var cards = grid.querySelectorAll('.node');

    var count = function (state) { return nodes.filter(function (n) { return n.state === state; }).length; };
    var avg = function (list) { return list.reduce(function (a, b) { return a + b; }, 0) / Math.max(1, list.length); };
    var say = function (text, waiting) { out.decision.textContent = text; out.decision.classList.toggle('wait', !!waiting); };

    function render() {
      var serving = count('serving');
      var per = rate / Math.max(1, serving);
      out.serving.textContent = String(serving);
      out.per.textContent = fmt(per) + '/min';
      out.joining.textContent = String(count('joining'));
      nodes.forEach(function (n, i) {
        var card = cards[i];
        card.setAttribute('data-state', n.state);
        var label = { serving: 'Serving', joining: 'Deploying', draining: 'Draining', pool: 'In pool' }[n.state];
        card.querySelector('.s').textContent = label;
        var load = n.state === 'serving' ? Math.min(100, per / CAPACITY * 100) : (n.state === 'joining' ? (JOIN - n.timer + 1) / (JOIN + 1) * 100 : 0);
        card.querySelector('.load i').style.width = load + '%';
        card.classList.toggle('hot', n.state === 'serving' && per > CAPACITY);
        card.querySelector('.r').textContent = n.state === 'serving' ? fmt(per) + ' req/min' : (n.state === 'joining' ? 'not taking traffic yet' : (n.base ? '' : 'available'));
      });
    }

    function tick() {
      // Servers that finished deploying start serving; drained ones go back to the pool.
      nodes.forEach(function (n) {
        if (n.timer > 0 && --n.timer === 0) {
          n.state = n.state === 'joining' ? 'serving' : (n.state === 'draining' ? 'pool' : n.state);
        }
      });
      var serving = count('serving');
      history.push(rate / Math.max(1, serving));
      if (history.length > 30) history.shift();
      if (cooldown > 0) cooldown--;

      var busy = history.length >= 2 && avg(history.slice(-3)) > LIMIT;
      var changing = count('joining') + count('draining') > 0;
      var total = serving + count('joining');

      if (changing) {
        var j = nodes.filter(function (n) { return n.state === 'joining'; })[0];
        if (j) { say(j.name + ' is being installed and given the live release. It takes traffic once that’s done.', true); }
        else { say('Draining a server: it finishes the requests it has, then goes back to the pool.', true); }
      } else if (busy && total < MAX && cooldown === 0) {
        var next = nodes.filter(function (n) { return n.state === 'pool'; })[0];
        next.state = 'joining';
        next.timer = JOIN;
        cooldown = COOLDOWN;
        say('Busy: the 3-minute average is ' + fmt(avg(history.slice(-3))) + ' requests a minute per server, over the limit of ' + LIMIT + '. Adding ' + next.name + '.', true);
      } else if (busy && total >= MAX) {
        say('Still busy, but this site is at its maximum of ' + MAX + ' servers. The limit is yours to raise.', true);
      } else if (busy) {
        say('Busy. Waiting a moment after the last change before adding another server.', true);
      } else {
        var extra = nodes.filter(function (n) { return n.state === 'serving' && !n.base; });
        var quiet = history.length >= QUIET && serving > MIN && extra.length &&
          avg(history.slice(-QUIET)) * serving / (serving - 1) < LIMIT * 0.5;
        if (quiet && cooldown === 0) {
          var last = extra[extra.length - 1];
          last.state = 'draining';
          last.timer = 1;
          cooldown = COOLDOWN;
          history = history.slice(-3);
          say('Quiet for 15 minutes and the rest can cope: handing ' + last.name + ' back to the pool.', true);
        } else if (serving > MIN && extra.length) {
          say('Comfortable at ' + fmt(rate / serving) + ' requests a minute per server. Extra servers are kept until it’s been quiet for 15 minutes.');
        } else {
          say(serving === MIN ? 'Two servers are plenty for this. Nothing to do.' : 'Comfortable. Nothing to do.');
        }
      }
      render();
    }

    function setRate(v) {
      rate = Number(v);
      range.value = String(rate);
      rateEl.textContent = fmt(rate);
      sim.querySelectorAll('[data-preset]').forEach(function (b) { b.setAttribute('aria-pressed', Number(b.getAttribute('data-preset')) === rate ? 'true' : 'false'); });
      render();
    }

    range.addEventListener('input', function () { setRate(range.value); });
    sim.querySelectorAll('[data-preset]').forEach(function (b) {
      b.addEventListener('click', function () { setRate(b.getAttribute('data-preset')); });
    });
    setRate(rate);

    // Only run while the simulator is on screen.
    var timer = null;
    var start = function () { if (!timer) timer = setInterval(tick, TICK); };
    var stop = function () { clearInterval(timer); timer = null; };
    if ('IntersectionObserver' in window) {
      new IntersectionObserver(function (entries) { entries[0].isIntersecting ? start() : stop(); }).observe(sim);
    } else {
      start();
    }
  }

  // ---------------------------------------------------------------- contact form
  var form = document.querySelector('form.enquiry');
  if (form) {
    var params = new URLSearchParams(location.search);
    var type = params.get('type');
    if (type) {
      var radio = form.querySelector('input[name="type"][value="' + type.replace(/[^a-z]/g, '') + '"]');
      if (radio) radio.checked = true;
    }
    var tier = (params.get('tier') || '').replace(/[^a-z]/g, '');
    var tierSelect = form.querySelector('select[name="tier"]');
    if (tier && tierSelect && tierSelect.querySelector('option[value="' + tier + '"]')) tierSelect.value = tier;
    var mail = params.get('mail') || (type === 'email' ? 'desk' : '');
    var mailSelect = form.querySelector('select[name="mail"]');
    if (mail && mailSelect && mailSelect.querySelector('option[value="' + mail.replace(/[^a-z]/g, '') + '"]')) {
      mailSelect.value = mail.replace(/[^a-z]/g, '');
    }
    var status = params.get('sent') ? 'sent' : params.get('error');
    if (status) {
      var notice = document.querySelector('[data-notice="' + status.replace(/[^a-z]/g, '') + '"]');
      if (notice) { notice.hidden = false; notice.scrollIntoView({ block: 'center' }); }
      if (status === 'sent') form.hidden = true;
    }
    // Lets the server ignore forms submitted faster than a person could type.
    var started = form.querySelector('input[name="started"]');
    if (started) started.value = String(Math.floor(Date.now() / 1000));
  }
  // Attacks stopped in the last 7 days (attack-stats.php): stays hidden if the figures can't be had.
  var counters = document.querySelectorAll('[data-attack-stats]');
  if (counters.length && window.fetch) {
    fetch('attack-stats.php', { headers: { Accept: 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (!d || !(d.total > 0)) return;
        var fmt = function (n) { return Number(n).toLocaleString('en-GB'); };
        var still = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
        var updated = new Date(d.updated);
        counters.forEach(function (el) {
          var t = el.querySelector('[data-updated]');
          if (t && !isNaN(updated)) {
            t.dateTime = d.updated;
            t.textContent = updated.toLocaleString('en-GB', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' });
          }
          var nums = el.querySelectorAll('[data-n]');
          var run = function () {
            var start = performance.now();
            var step = function (now) {
              var p = still ? 1 : Math.min(1, (now - start) / 1200);
              var ease = 1 - Math.pow(1 - p, 3);
              nums.forEach(function (n) { n.textContent = fmt(Math.round((d[n.getAttribute('data-n')] || 0) * ease)); });
              if (p < 1) requestAnimationFrame(step);
            };
            requestAnimationFrame(step);
          };
          el.hidden = false;
          if ('IntersectionObserver' in window && !still) {
            var io = new IntersectionObserver(function (es) { if (es[0].isIntersecting) { io.disconnect(); run(); } }, { threshold: 0.3 });
            io.observe(el);
          } else {
            run();
          }
        });
      })
      .catch(function () { /* stays hidden */ });
  }

  // Launch intro: shown once per browser until launch day, then never. ?intro=1 shows it again.
  var LAUNCH = Date.UTC(2027, 1, 1); // Monday 1 February 2027, 00:00 UK time
  var store = { get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
                set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode: shown again next time */ } } };
  var forced = /[?&]intro=1\b/.test(location.search);
  if (Date.now() < LAUNCH && (forced || !store.get('wildye-intro')) && typeof HTMLDialogElement === 'function') {
    var d = document.createElement('dialog');
    d.className = 'intro';
    d.setAttribute('aria-labelledby', 'intro-title');
    d.innerHTML =
      '<div class="intro-glow" aria-hidden="true"></div>' +
      '<img class="intro-mark" src="assets/brand/wildye-icon-colour.svg" alt="" width="48" height="48">' +
      '<p class="label">Launching soon</p>' +
      '<h2 id="intro-title">We open on <em>Monday 1&nbsp;February&nbsp;2027</em>.</h2>' +
      '<div class="intro-count" role="timer" aria-live="off">' +
        '<div><b data-u="d">0</b><span>days</span></div><div><b data-u="h">0</b><span>hours</span></div>' +
        '<div><b data-u="m">0</b><span>minutes</span></div><div><b data-u="s">0</b><span>seconds</span></div></div>' +
      '<p class="intro-text">Managed hosting for PHP applications and APIs, and encrypted business email. ' +
        'Have a look around in the meantime: everything on this site is what you’ll get on day one.</p>' +
      '<div class="intro-actions">' +
        '<button class="btn btn-solid btn-glow" data-close autofocus>Have a look around <span class="arrow" aria-hidden="true">→</span></button>' +
        '<a class="btn btn-ghost" href="platform.html" data-close>See the features</a></div>' +
      '<p class="intro-fine">Want to be first in? <a href="contact.html" data-close>Talk to us</a> and we’ll get you ready for launch day.</p>' +
      '<button class="intro-x" data-close aria-label="Close">×</button>';
    document.body.appendChild(d);
    var units = { d: 86400, h: 3600, m: 60, s: 1 };
    var tick = function () {
      var left = Math.max(0, Math.floor((LAUNCH - Date.now()) / 1000));
      Object.keys(units).forEach(function (u) {
        var v = u === 'd' ? Math.floor(left / 86400) : Math.floor(left % (u === 'h' ? 86400 : u === 'm' ? 3600 : 60) / units[u]);
        d.querySelector('[data-u="' + u + '"]').textContent = u === 'd' ? v : String(v).padStart(2, '0');
      });
    };
    tick();
    var timer = setInterval(tick, 1000);
    d.addEventListener('close', function () { clearInterval(timer); store.set('wildye-intro', '1'); root.classList.remove('intro-open'); });
    d.addEventListener('click', function (e) {
      if (e.target === d) { d.close(); return; } // the backdrop
      var c = e.target.closest('[data-close]');
      if (c) { if (c.tagName !== 'A') e.preventDefault(); d.close(); }
    });
    root.classList.add('intro-open');
    d.showModal();
  }
})();
