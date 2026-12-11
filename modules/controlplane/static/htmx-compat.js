// Lightweight embedded HTMX-compatible partial HTML swapper (works 100% offline with strict CSP).
(function () {
  function csrfToken() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.getAttribute('content') : '';
  }

  function applySwap(targetSel, swapMode, html) {
    var el = targetSel ? document.querySelector(targetSel) : null;
    if (!el) return;
    if (swapMode === 'outerHTML') {
      el.outerHTML = html;
    } else if (swapMode === 'afterbegin') {
      el.insertAdjacentHTML('afterbegin', html);
    } else {
      el.innerHTML = html;
    }
    bindElementTree(document);
  }

  function execHx(el) {
    var url = el.getAttribute('hx-get') || el.getAttribute('hx-post') || el.getAttribute('hx-put') || el.getAttribute('hx-delete');
    if (!url) return;
    var method = 'GET';
    if (el.hasAttribute('hx-post')) method = 'POST';
    else if (el.hasAttribute('hx-put')) method = 'PUT';
    else if (el.hasAttribute('hx-delete')) method = 'DELETE';

    var headers = { 'HX-Request': 'true' };
    if (method !== 'GET') headers['X-CSRF-Token'] = csrfToken();

    var body = null;
    if (el.tagName === 'FORM') {
      body = new URLSearchParams(new FormData(el));
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
    }

    fetch(url, { method: method, headers: headers, body: body, credentials: 'same-origin' })
      .then(function (r) { return r.text(); })
      .then(function (html) {
        applySwap(el.getAttribute('hx-target'), el.getAttribute('hx-swap') || 'innerHTML', html);
      })
      .catch(function () {});
  }

  function bindElementTree(root) {
    var nodes = root.querySelectorAll('[hx-get],[hx-post],[hx-put],[hx-delete]');
    nodes.forEach(function (el) {
      if (el.dataset.hxBound) return;
      el.dataset.hxBound = '1';
      var trig = el.getAttribute('hx-trigger') || '';
      if (trig.indexOf('every ') === 0) {
        var secs = parseInt(trig.replace('every ', '').replace('s', ''), 10) || 5;
        setInterval(function () { execHx(el); }, secs * 1000);
      }
      var evt = el.tagName === 'FORM' ? 'submit' : 'click';
      el.addEventListener(evt, function (e) {
        if (el.tagName === 'FORM' || el.tagName === 'A' || el.tagName === 'BUTTON') {
          e.preventDefault();
        }
        execHx(el);
      });
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    bindElementTree(document);
  });
})();
