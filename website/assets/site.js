// WILDYE site: mobile menu, contact form niceties. Works without it, too.
(function () {
  'use strict';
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

  var form = document.querySelector('form.enquiry');
  if (form) {
    var params = new URLSearchParams(location.search);
    var type = params.get('type');
    if (type) {
      var radio = form.querySelector('input[name="type"][value="' + type.replace(/[^a-z]/g, '') + '"]');
      if (radio) radio.checked = true;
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
})();
