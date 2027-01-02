/*
 * The heads-up display's screens (Overview, NOC): "Rotate" switches between
 * them every minute, for a wall screen. The choice is kept in this browser.
 */
(function () {
  'use strict';
  var button = document.querySelector('[data-hud-rotate]');
  if (!button) return;
  var KEY = 'mh-hud-rotate', EVERY = 60000, timer = null;
  var screens = ['/hud', '/hud/noc'];
  function on() { try { return localStorage.getItem(KEY) === '1'; } catch (e) { return false; } }
  function set(v) { try { localStorage.setItem(KEY, v ? '1' : '0'); } catch (e) { /* private mode: this page only */ } }
  function next() {
    var i = screens.indexOf(location.pathname);
    location.assign(screens[(i + 1) % screens.length]);
  }
  function apply(v) {
    button.setAttribute('aria-pressed', v ? 'true' : 'false');
    button.classList.toggle('is-current', v);
    clearTimeout(timer);
    if (v) timer = setTimeout(next, EVERY);
  }
  button.addEventListener('click', function () { var v = !on(); set(v); apply(v); });
  apply(on());
})();
