// WILDYE site behaviour. Everything degrades gracefully without JavaScript.
(function () {
  'use strict';
  var doc = document.documentElement;
  doc.classList.remove('no-js');
  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // Mobile menu.
  var toggle = document.querySelector('.nav-toggle');
  var nav = document.getElementById('nav');
  if (toggle && nav) {
    toggle.addEventListener('click', function () {
      var open = nav.classList.toggle('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggle.textContent = open ? 'Close' : 'Menu';
    });
  }

  // Home page: the header sits over the dark hero until you scroll.
  var header = document.querySelector('.site-header');
  if (header && document.body.classList.contains('home')) {
    var onScroll = function () { header.classList.toggle('scrolled', window.scrollY > 40 || (nav && nav.classList.contains('open'))); };
    window.addEventListener('scroll', onScroll, { passive: true });
    if (toggle) toggle.addEventListener('click', onScroll);
    onScroll();
  }

  // Reveal on scroll.
  var reveals = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window && !reduceMotion) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
      });
    }, { rootMargin: '0px 0px -40px 0px', threshold: 0.05 });
    reveals.forEach(function (el) {
      var r = el.getBoundingClientRect();
      if (r.top < window.innerHeight && r.bottom > 0) { el.classList.add('in'); } else { io.observe(el); }
    });
  } else {
    reveals.forEach(function (el) { el.classList.add('in'); });
  }

  // Terminal: play the request trace line by line, once, when it's visible.
  var term = document.querySelector('[data-terminal]');
  if (term && !reduceMotion && 'IntersectionObserver' in window) {
    var lines = term.querySelectorAll('.t-line');
    lines.forEach(function (l, i) { if (i > 0) l.classList.add('pending'); });
    var played = false;
    var tio = new IntersectionObserver(function (entries) {
      if (played || !entries[0].isIntersecting) return;
      played = true;
      var i = 1;
      (function next() {
        if (i >= lines.length) return;
        lines[i].classList.remove('pending');
        i++;
        setTimeout(next, i === 2 ? 650 : 330);
      })();
    }, { threshold: 0.4 });
    tio.observe(term);
  }

  document.querySelectorAll('[data-year]').forEach(function (el) { el.textContent = new Date().getFullYear(); });

  // Contact form.
  var form = document.querySelector('form.enquiry');
  if (form) {
    var params = new URLSearchParams(location.search);
    var type = (params.get('type') || '').replace(/[^a-z]/g, '');
    if (type) {
      var radio = form.querySelector('input[name="type"][value="' + type + '"]');
      if (radio) radio.checked = true;
    }
    var tier = (params.get('tier') || '').replace(/[^a-z]/g, '');
    var tierField = form.querySelector('select[name="tier"]');
    if (tier && tierField) tierField.value = tier;
    var status = params.get('sent') ? 'sent' : (params.get('error') || '').replace(/[^a-z]/g, '');
    if (status) {
      var notice = document.querySelector('[data-notice="' + status + '"]');
      if (notice) { notice.hidden = false; notice.scrollIntoView({ block: 'center' }); }
      if (status === 'sent') form.hidden = true;
    }
    // Lets the server ignore forms submitted faster than a person could type.
    var started = form.querySelector('input[name="started"]');
    if (started) started.value = String(Math.floor(Date.now() / 1000));
  }
})();
