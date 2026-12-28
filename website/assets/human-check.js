// The browser check on public forms (no third party). A form marked data-human-check carries a
// puzzle (data-salt, data-bits); a worker solves it in the background and the answer goes in the
// form's hc_nonce field. The form's buttons stay disabled until then, so nothing is sent early.
(() => {
  'use strict';
  // A static page (the website's contact form) fetches its puzzle from data-human-check-src
  // instead: {salt, bits, token}, the token going back in the form's hc_token field.
  const load = (form) => {
    const src = form.dataset.humanCheckSrc;
    if (!src || form.dataset.salt) { start(form); return; }
    form.querySelectorAll('button:not([type="button"]), input[type="submit"]').forEach((b) => { b.disabled = true; });
    fetch(src, { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d && d.salt) {
          form.dataset.salt = d.salt;
          form.dataset.bits = String(d.bits);
          const token = form.querySelector('input[name="hc_token"]');
          if (token) token.value = d.token || '';
        }
        start(form);
      })
      .catch(() => start(form));
  };
  const start = (form) => {
    const salt = form.dataset.salt || '';
    const bits = Number(form.dataset.bits) || 0;
    const nonce = form.querySelector('input[name="hc_nonce"]');
    const status = form.querySelector('[data-human-check-status]');
    const buttons = [...form.querySelectorAll('button:not([type="button"]), input[type="submit"]')];
    const say = (text, state) => { if (status) { status.textContent = text; status.dataset.state = state; } };
    const ready = (value) => {
      nonce.value = value;
      buttons.forEach((b) => { b.disabled = false; });
      form.dataset.humanReady = '1';
      say('Browser checked', 'done');
    };
    buttons.forEach((b) => { b.disabled = true; });
    form.addEventListener('submit', (e) => { if (!nonce.value) e.preventDefault(); });
    if (!nonce || !/^[0-9a-f]{32}$/.test(salt) || bits <= 0) { say("The browser check didn't load. Reload the page.", 'error'); return; }
    say('Checking your browser…', 'working');
    const slow = setTimeout(() => say('Still checking your browser… this can take a few seconds on older devices.', 'working'), 6000);
    let worker;
    try {
      worker = new Worker(form.dataset.worker || '/assets/human-check-worker.js');
    } catch (e) {
      clearTimeout(slow);
      say("This browser can't run the check. Try another browser.", 'error');
      return;
    }
    worker.onmessage = (ev) => {
      if (ev.data && typeof ev.data.nonce === 'string') {
        clearTimeout(slow);
        worker.terminate();
        if (ev.data.nonce) ready(ev.data.nonce); else say("The browser check didn't finish. Reload the page.", 'error');
      }
    };
    worker.onerror = () => { clearTimeout(slow); say("The browser check didn't load. Reload the page.", 'error'); };
    worker.postMessage({ salt, bits });
  };
  const run = () => document.querySelectorAll('form[data-human-check]').forEach(load);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run); else run();
  // A page brought back from the browser's cache holds a used puzzle: load a fresh one.
  window.addEventListener('pageshow', (e) => { if (e.persisted && document.querySelector('form[data-human-check]')) location.reload(); });
})();
