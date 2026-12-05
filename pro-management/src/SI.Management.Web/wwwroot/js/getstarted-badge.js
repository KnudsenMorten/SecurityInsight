// Get Started's red count on the menu (Admins; #1549, framework WIZARD-1 + PENDING-1): shortly after a page has loaded, ask
// the server how many REQUIRED setup steps are still open (/Admin/GetStarted?handler=Badge -- the Get Started page's own
// evaluation of the install's data, cached there for a minute) and show that number while any is open. Nothing is stored
// in the browser: the count is gone by itself once the steps are done; the menu entry itself always stays.
// The number is written in the viewer's number format (BRAND-2.6): the page's <html data-number-locale> through
// Intl.NumberFormat, exactly as wwwroot/js/app/numbers.js does. numbers.js also offers window.SINumber.format, but this
// script keeps its own copy because it may run before main.js (which loads numbers.js) has loaded.
(function () {
  'use strict';
  var DELAY_MS = 1500;
  var IDLE_LABEL = 'Required setup steps open';
  function formatCount(n) {
    var l = document.documentElement.getAttribute('data-number-locale');
    try { return new Intl.NumberFormat(l && l.length ? l : 'en-US', { maximumFractionDigits: 0 }).format(n); }
    catch (e) { return new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(n); }
  }
  function label(open, text) {
    return open === 1 ? '1 required setup step open' : text + ' required setup steps open';
  }
  function apply(badge, open) {
    if (open > 0) {
      var text = formatCount(open);
      badge.textContent = text;
      badge.setAttribute('aria-label', label(open, text));
      badge.title = label(open, text);
      badge.hidden = false;
    } else {
      badge.textContent = '';
      badge.setAttribute('aria-label', IDLE_LABEL);
      badge.title = IDLE_LABEL;
      badge.hidden = true;
    }
  }
  function check() {
    var badge = document.querySelector('[data-getstarted-badge]');
    if (!badge || !window.fetch) return;
    fetch('/Admin/GetStarted?handler=Badge', { credentials: 'same-origin', headers: { 'Accept': 'application/json' }, cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) { if (j && typeof j.openRequired === 'number') apply(badge, j.openRequired); })
      .catch(function () { /* the badge is a hint: a failed check leaves it as it was */ });
  }
  function start() { window.setTimeout(check, DELAY_MS); }
  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start);
})();
