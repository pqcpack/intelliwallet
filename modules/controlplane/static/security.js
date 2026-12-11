// Security Center front-end: timezone presentation, shared filter bar, saved filters, export,
// live SSE tables (bounded), event drawer, alert workflow actions, trend charts and rule editing.
// Strict CSP compatible: no inline script or style; all text is inserted with textContent.
(function () {
  'use strict';

  var MAX_LIVE_ROWS = 500;     // rows kept in a live table
  var MAX_PAUSED_BUFFER = 500; // live rows buffered while paused

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function meta(name) { var m = document.querySelector('meta[name="' + name + '"]'); return m ? m.getAttribute('content') : ''; }
  function csrf() { return meta('csrf-token'); }

  function flash(msg, isErr) {
    var box = document.getElementById('ui-flash');
    if (!box) return;
    box.className = 'flash ' + (isErr ? 'flash-err' : 'flash-ok');
    box.textContent = msg;
    box.classList.remove('hidden');
    window.scrollTo(0, 0);
  }

  function api(url, method, body) {
    var opts = { method: method || 'GET', credentials: 'same-origin', headers: {} };
    if (opts.method !== 'GET') {
      opts.headers['X-CSRF-Token'] = csrf();
      if (body !== undefined) {
        opts.headers['Content-Type'] = 'application/json';
        opts.body = JSON.stringify(body);
      }
    }
    return fetch(url, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (!r.ok) {
          var err = new Error(data.error || ('HTTP ' + r.status));
          err.status = r.status;
          throw err;
        }
        return data;
      });
    });
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  // ---------------------------------------------------------------- timezone presentation

  var TZ_KEY = 'fsw.tz';
  function browserTZ() {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (e) { return 'UTC'; }
  }
  function currentTZ() {
    var tz = '';
    try { tz = localStorage.getItem(TZ_KEY) || ''; } catch (e) {}
    return tz || browserTZ();
  }
  var fmtCache = {};
  function formatter(tz) {
    if (!fmtCache[tz]) {
      fmtCache[tz] = new Intl.DateTimeFormat('en-CA', {
        timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZoneName: 'short'
      });
    }
    return fmtCache[tz];
  }
  function partsOf(date, tz) {
    var out = {};
    formatter(tz).formatToParts(date).forEach(function (p) { out[p.type] = p.value; });
    return out;
  }
  function fmtTime(date, tz) {
    if (!(date instanceof Date) || isNaN(date.getTime())) return '';
    var p = partsOf(date, tz);
    return p.year + '-' + p.month + '-' + p.day + ' ' + p.hour + ':' + p.minute + ':' + p.second + ' ' + (p.timeZoneName || tz);
  }
  // wall-clock "YYYY-MM-DDTHH:MM" in tz -> Date (two-pass offset correction handles DST edges)
  function tzOffsetMs(date, tz) {
    var p = partsOf(date, tz);
    var asUTC = Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second);
    return asUTC - Math.floor(date.getTime() / 1000) * 1000;
  }
  function wallToDate(wall, tz) {
    var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(wall || '');
    if (!m) return null;
    var guess = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]);
    var t = guess - tzOffsetMs(new Date(guess), tz);
    return new Date(guess - tzOffsetMs(new Date(t), tz));
  }
  function dateToWall(date, tz) {
    var p = partsOf(date, tz);
    return p.year + '-' + p.month + '-' + p.day + 'T' + p.hour + ':' + p.minute;
  }
  function renderTimes(root) {
    var tz = currentTZ();
    $all('time[datetime]', root).forEach(function (t) {
      var d = new Date(t.getAttribute('datetime'));
      if (!isNaN(d.getTime())) {
        t.textContent = fmtTime(d, tz);
        t.title = d.toISOString() + ' (stored UTC)';
      }
    });
  }
  function timeCell(iso) {
    var t = el('time');
    if (iso) {
      t.setAttribute('datetime', iso);
      var d = new Date(iso);
      t.textContent = isNaN(d.getTime()) ? iso : fmtTime(d, currentTZ());
    }
    return t;
  }

  function initTimezone() {
    var sel = document.getElementById('sc-tz-select');
    var tz = currentTZ();
    if (sel) {
      var zones = [];
      try { if (Intl.supportedValuesOf) zones = Intl.supportedValuesOf('timeZone'); } catch (e) {}
      if (!zones.length) zones = ['UTC', browserTZ()];
      if (zones.indexOf('UTC') < 0) zones.unshift('UTC');
      if (zones.indexOf(tz) < 0) zones.push(tz);
      sel.textContent = '';
      zones.forEach(function (z) {
        var o = el('option', null, z);
        o.value = z;
        if (z === tz) o.selected = true;
        sel.appendChild(o);
      });
      sel.addEventListener('change', function () {
        var prev = currentTZ();
        try { localStorage.setItem(TZ_KEY, sel.value); } catch (e) {}
        convertCustomRange(prev, sel.value);
        renderTimes(document);
        redrawCharts();
      });
    }
    // A filter form rendered without a timezone shows its custom range in UTC: convert it to the
    // presentation timezone so the next submission (which carries the timezone) means the same instants.
    $all('.sc-tz-input').forEach(function (inp) {
      if (!inp.value) {
        convertCustomRange('UTC', tz);
        inp.value = tz;
      } else if (inp.value !== tz) {
        convertCustomRange(inp.value, tz);
        inp.value = tz;
      }
    });
    renderTimes(document);
  }
  function convertCustomRange(fromTZ, toTZ) {
    $all('#sc-filter-form input[type="datetime-local"]').forEach(function (inp) {
      if (!inp.value) return;
      var d = wallToDate(inp.value, fromTZ);
      if (d) inp.value = dateToWall(d, toTZ);
    });
    $all('.sc-tz-input').forEach(function (inp) { inp.value = toTZ; });
  }

  // ---------------------------------------------------------------- filter bar

  function formQuery(form, opts) {
    var fd = new FormData(form);
    var params = new URLSearchParams();
    var preset = fd.get('time_preset') || '';
    fd.forEach(function (v, k) {
      if (typeof v !== 'string' || v.trim() === '') return;
      if ((k === 'since' || k === 'until') && preset !== 'custom') return;
      if (opts && opts.dropSaved && k === 'saved_filter') return;
      if (k === 'limit' && v === '100') return;
      if (k === 'logic' && v === 'AND') return;
      params.append(k, v.trim());
    });
    return params;
  }

  function initFilterBar() {
    var form = document.getElementById('sc-filter-form');
    if (!form) return;
    var preset = form.querySelector('select[name="time_preset"]');
    function syncCustom() {
      var show = preset && preset.value === 'custom';
      $all('.fb-custom', form).forEach(function (n) { n.classList.toggle('hidden', !show); });
    }
    if (preset) {
      preset.addEventListener('change', syncCustom);
      syncCustom();
    }
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var qs = formQuery(form).toString();
      window.location.assign(form.getAttribute('action') + (qs ? '?' + qs : '?reset=1'));
    });
    initSavedFilters(form);
    initExport(form);
  }

  function initSavedFilters(form) {
    var sel = document.getElementById('sc-saved-select');
    if (!sel) return;
    var scope = form.getAttribute('data-scope') || 'events';
    var me = meta('fsw-user');
    var isAdmin = meta('fsw-role') === 'administrator';
    var current = sel.getAttribute('data-current') || '';
    var byId = {};
    var btnSave = document.getElementById('sc-saved-save');
    var btnUpdate = document.getElementById('sc-saved-update');
    var btnDefault = document.getElementById('sc-saved-default');
    var btnDelete = document.getElementById('sc-saved-delete');

    function ownedEditable(f) { return f && !f.is_predefined && (f.owner_username === me || isAdmin); }
    function syncButtons() {
      var f = byId[sel.value];
      var editable = ownedEditable(f);
      btnUpdate.disabled = !editable;
      btnDelete.disabled = !editable;
      btnDefault.disabled = !(f && !f.is_predefined && f.owner_username === me);
    }

    api('/api/v1/filters', 'GET').then(function (list) {
      var groups = { here: el('optgroup'), other: el('optgroup') };
      groups.here.label = 'This view';
      groups.other.label = 'Other views';
      (list || []).forEach(function (f) {
        byId[f.filter_id] = f;
        var tag = f.is_predefined ? ' (predefined)' : (f.owner_username !== me ? ' (shared by ' + f.owner_username + ')' : (f.shared ? ' (shared)' : ''));
        var o = el('option', null, f.name + tag + (f.is_default ? ' ★ default' : ''));
        o.value = f.filter_id;
        if (f.filter_id === current) o.selected = true;
        (f.scope === scope ? groups.here : groups.other).appendChild(o);
      });
      if (groups.here.children.length) sel.appendChild(groups.here);
      if (groups.other.children.length) sel.appendChild(groups.other);
      syncButtons();
    }).catch(function () {});

    sel.addEventListener('change', function () {
      syncButtons();
      if (!sel.value) return;
      var p = new URLSearchParams();
      p.set('saved_filter', sel.value);
      p.set('timezone', currentTZ());
      window.location.assign(form.getAttribute('action') + '?' + p.toString());
    });

    btnSave.addEventListener('click', function () {
      var name = window.prompt('Name for this filter');
      if (!name) return;
      var shared = false;
      if (isAdmin) shared = window.confirm('Share this filter with all users? (Cancel keeps it private)');
      api('/api/v1/filters', 'POST', {
        name: name, scope: scope, shared: shared, is_default: false,
        query: formQuery(form, { dropSaved: true }).toString()
      }).then(function (sf) {
        var p = new URLSearchParams();
        p.set('saved_filter', sf.filter_id);
        p.set('timezone', currentTZ());
        window.location.assign(form.getAttribute('action') + '?' + p.toString());
      }).catch(function (e) { flash(e.message, true); });
    });

    function putFilter(f, overrides) {
      var body = {
        name: f.name, description: f.description || '', scope: f.scope, shared: f.shared, is_default: f.is_default,
        filter: f.filter
      };
      Object.keys(overrides).forEach(function (k) { body[k] = overrides[k]; });
      if (body.query) delete body.filter;
      return api('/api/v1/filters/' + encodeURIComponent(f.filter_id), 'PUT', body);
    }
    btnUpdate.addEventListener('click', function () {
      var f = byId[sel.value];
      if (!f) return;
      putFilter(f, { query: formQuery(form, { dropSaved: true }).toString() })
        .then(function () { flash('Saved filter "' + f.name + '" updated.'); })
        .catch(function (e) { flash(e.message, true); });
    });
    btnDefault.addEventListener('click', function () {
      var f = byId[sel.value];
      if (!f) return;
      putFilter(f, { is_default: true, scope: scope })
        .then(function () { flash('"' + f.name + '" is now your default filter for this view.'); })
        .catch(function (e) { flash(e.message, true); });
    });
    btnDelete.addEventListener('click', function () {
      var f = byId[sel.value];
      if (!f || !window.confirm('Delete saved filter "' + f.name + '"?')) return;
      api('/api/v1/filters/' + encodeURIComponent(f.filter_id), 'DELETE')
        .then(function () { window.location.assign(form.getAttribute('action') + '?reset=1'); })
        .catch(function (e) { flash(e.message, true); });
    });
  }

  var EXPORT_VIEWS = { events: 'events', alerts: 'alerts', attempts: 'attempts', sessions: 'sessions',
    principals: 'principals', system_changes: 'system_changes', alert_history: 'alert_history' };

  function initExport(form) {
    $all('[data-sc-export]', form).forEach(function (btn) {
      btn.addEventListener('click', function () {
        var view = EXPORT_VIEWS[form.getAttribute('data-scope')];
        if (!view) return;
        // Export the filter that produced the displayed results (not unapplied edits).
        var p = new URLSearchParams(form.getAttribute('data-qs') || '');
        p.set('view', view);
        p.set('timezone', currentTZ());
        var f = el('form');
        f.method = 'post';
        f.action = '/api/v1/export?' + p.toString();
        f.classList.add('hidden');
        [['_csrf', csrf()], ['format', btn.getAttribute('data-sc-export')]].forEach(function (kv) {
          var i = el('input');
          i.type = 'hidden';
          i.name = kv[0];
          i.value = kv[1];
          f.appendChild(i);
        });
        document.body.appendChild(f);
        f.submit();
        setTimeout(function () { f.remove(); }, 1000);
      });
    });
  }

  // ---------------------------------------------------------------- shared row rendering

  var SEV_CLASS = { CRITICAL: 'sev-critical', HIGH: 'sev-high', MEDIUM: 'sev-medium', LOW: 'sev-low' };
  function sevBadge(s) { return el('span', 'sev ' + (SEV_CLASS[s] || 'sev-info'), s || ''); }
  function outBadge(o) {
    var cls = (o === 'DENIED' || o === 'FAILED') ? 'badge-danger' : ((o === 'UNKNOWN' || o === 'PENDING') ? 'badge-warn' : (o ? 'badge-ok' : 'badge-muted'));
    return el('span', 'badge ' + cls, o || '');
  }
  function statusBadge(s) {
    var cls = (s === 'NEW' || s === 'REOPENED') ? 'badge-danger' : ((s === 'ACKNOWLEDGED' || s === 'INVESTIGATING') ? 'badge-warn' : (s === 'RESOLVED' ? 'badge-ok' : 'badge-muted'));
    return el('span', 'badge ' + cls, s || '');
  }
  var REMOTE_PROTOCOLS = { SSH: 1, RDP: 1, SMB: 1, VPN: 1, REMOTE_MGMT: 1, UNKNOWN: 1, '': 1 };
  // Mirrors displayRemoteIP on the server: an IP only with correlated session evidence.
  function remoteIP(ev) {
    var s = ev.session || {}, a = ev.actor || {};
    if (s.correlated && s.remote_ip) return s.remote_ip;
    if (REMOTE_PROTOCOLS[s.protocol || ''] || a.type === 'REMOTE_USER' || a.type === 'UNKNOWN') return 'UNKNOWN';
    return '-';
  }
  function td(content, cls) {
    var c = el('td', cls);
    if (content instanceof Node) c.appendChild(content); else c.textContent = content === undefined || content === null ? '' : String(content);
    return c;
  }

  function eventRow(row) {
    var ev = row.event || {}, a = ev.actor || {}, p = ev.process || {}, s = ev.session || {};
    var tr = el('tr', 'live-new');
    tr.setAttribute('data-seq', row.seq_id);
    var btn = el('button', 'btn btn-sm', 'Details');
    btn.type = 'button';
    btn.setAttribute('data-sc-event', ev.event_id || '');
    [td(timeCell(ev.attempt_timestamp)), td(ev.host_id || 'UNKNOWN'), td(ev.os), td(a.username || 'UNKNOWN'), td(a.type || 'UNKNOWN'),
      td(p.executable, 'mono'), td(p.pid || ''), td(a.service_identity), td(remoteIP(ev), 'mono'), td(s.protocol),
      td(ev.operation, 'mono'), td(ev.current_path, 'mono path-cell'), td(ev.event_phase), td(outBadge(ev.outcome)),
      td(sevBadge(ev.severity)), td(ev.attribution_confidence), td(btn)].forEach(function (c) { tr.appendChild(c); });
    return tr;
  }

  function alertRow(item) {
    var a = item.alert || {};
    var tr = el('tr', 'live-new');
    tr.setAttribute('data-alert-id', a.alert_id);
    var link = el('a', null, a.rule_name);
    link.href = '/alerts/' + encodeURIComponent(a.alert_id);
    var st = statusBadge(a.status);
    st.setAttribute('data-col', 'status');
    var host = el('span', null, a.host_id || 'UNKNOWN');
    var opCell = el('span', null, (a.operation || '') + ' / ');
    opCell.appendChild(outBadge(a.outcome));
    var assigned = td(a.assigned_to || '—');
    assigned.setAttribute('data-col', 'assigned');
    [td(timeCell(a.created_at)), td(sevBadge(a.severity)), td(st), td(link), td(a.actor || 'UNKNOWN'),
      td(host.textContent + (a.os ? ' / ' + a.os : '')), td(a.remote_ip || '—', 'mono'), td(opCell, 'mono'),
      td(a.path, 'mono path-cell'), td(a.grouped_count), assigned, td((a.delivery_channel || '') + ': ' + (a.delivery_status || ''), 'mono')]
      .forEach(function (c) { tr.appendChild(c); });
    return tr;
  }

  // ---------------------------------------------------------------- live streams

  function initLiveTable(table, onMessage) {
    var pill = document.getElementById('sc-live-pill');
    var toggle = document.getElementById('sc-live-toggle');
    var pendingEl = document.getElementById('sc-live-pending');
    function setPill(text, cls) {
      if (!pill) return;
      pill.textContent = text;
      pill.className = 'badge ' + cls;
    }
    if (table.getAttribute('data-live') !== '1') {
      setPill('LIVE OFF (viewing older page)', 'badge-muted');
      if (toggle) toggle.disabled = true;
      return;
    }
    var paused = false, buffer = [], dropped = 0;
    function showPending() {
      if (!pendingEl) return;
      pendingEl.textContent = paused ? (buffer.length + ' new while paused' + (dropped ? ' (' + dropped + ' older not buffered)' : '')) : '';
    }
    if (toggle) {
      toggle.addEventListener('click', function () {
        paused = !paused;
        toggle.textContent = paused ? 'Resume' : 'Pause';
        setPill(paused ? 'PAUSED' : 'LIVE', paused ? 'badge-warn' : 'badge-ok');
        if (!paused) {
          buffer.forEach(function (m) { onMessage(m.type, m.data); });
          buffer = [];
          dropped = 0;
        }
        showPending();
      });
    }
    var url = table.getAttribute('data-stream');
    var after = table.getAttribute('data-after');
    if (after) url += (url.indexOf('?') >= 0 ? '&' : '?') + 'after_id=' + encodeURIComponent(after);
    var es = new EventSource(url);
    function handle(type) {
      return function (e) {
        var data;
        try { data = JSON.parse(e.data); } catch (err) { return; }
        if (paused) {
          buffer.push({ type: type, data: data });
          if (buffer.length > MAX_PAUSED_BUFFER) { buffer.shift(); dropped++; }
          showPending();
          return;
        }
        onMessage(type, data);
      };
    }
    es.addEventListener('fs_event', handle('fs_event'));
    es.addEventListener('alert', handle('alert'));
    es.addEventListener('ready', function () { if (!paused) setPill('LIVE', 'badge-ok'); });
    es.addEventListener('replay_truncated', function (e) {
      var d = {};
      try { d = JSON.parse(e.data); } catch (err) {}
      flash((d.message || 'Some history was not replayed') + '.', true);
    });
    es.addEventListener('stream_error', function () { setPill('LIVE (query retrying)', 'badge-warn'); });
    es.onerror = function () { setPill('RECONNECTING', 'badge-warn'); };
  }

  function trimRows(tbody) {
    while (tbody.children.length > MAX_LIVE_ROWS) tbody.removeChild(tbody.lastChild);
  }
  function clearEmpty(tbody) {
    var e = tbody.querySelector('tr.empty-row');
    if (e) e.remove();
  }

  function initActivityLive() {
    var table = document.getElementById('sc-events-table');
    if (!table) return;
    var tbody = document.getElementById('sc-events-tbody');
    initLiveTable(table, function (type, data) {
      if (type !== 'fs_event') return;
      clearEmpty(tbody);
      tbody.insertBefore(eventRow(data), tbody.firstChild);
      trimRows(tbody);
    });
  }

  var summaryTimer = null;
  function initAlertsLive() {
    var table = document.getElementById('sc-alerts-table');
    if (!table) return;
    var tbody = document.getElementById('sc-alerts-tbody');
    initLiveTable(table, function (type, data) {
      if (type !== 'alert') return;
      var a = data.alert || {}, t = data.transition || {};
      var existing = tbody.querySelector('tr[data-alert-id="' + CSS.escape(a.alert_id || '') + '"]');
      if (existing) {
        var st = existing.querySelector('span[data-col="status"]');
        if (st) {
          var nb = statusBadge(a.status);
          nb.setAttribute('data-col', 'status');
          st.replaceWith(nb);
        }
        var cell = existing.querySelector('td[data-col="assigned"]');
        if (cell) cell.textContent = a.assigned_to || '—';
        existing.classList.remove('live-new');
        void existing.offsetWidth; // restart the highlight animation
        existing.classList.add('live-new');
      } else if (t.to_status === 'NEW') {
        clearEmpty(tbody);
        tbody.insertBefore(alertRow(data), tbody.firstChild);
        trimRows(tbody);
      }
      scheduleSummary(table.getAttribute('data-summary'));
    });
  }

  function scheduleSummary(url) {
    if (!url || summaryTimer) return;
    summaryTimer = setTimeout(function () {
      summaryTimer = null;
      api(url, 'GET').then(function (sum) {
        $all('[data-sum]').forEach(function (n) {
          var k = n.getAttribute('data-sum');
          if (sum[k] !== undefined) n.textContent = sum[k];
        });
        var holder = document.getElementById('sc-chart-activity');
        if (holder) holder.setAttribute('data-trends', JSON.stringify(sum.trends || []));
        redrawCharts();
        renderTrendTable(sum.trends || []);
      }).catch(function () {});
    }, 2000);
  }

  function renderTrendTable(trends) {
    var tb = document.getElementById('sc-trend-tbody');
    if (!tb) return;
    tb.textContent = '';
    if (!trends.length) {
      var tr = el('tr');
      var c = td('No activity recorded in this window.');
      c.colSpan = 6;
      tr.appendChild(c);
      tb.appendChild(tr);
      return;
    }
    trends.forEach(function (p) {
      var tr = el('tr');
      [td(p.bucket, 'mono'), td(p.total_events), td(p.allowed), td(p.denied), td(p.failed), td(p.alerts)].forEach(function (c) { tr.appendChild(c); });
      tb.appendChild(tr);
    });
  }

  // ---------------------------------------------------------------- event drawer

  var DRAWER_FIELDS = [
    ['Event ID', function (e) { return e.event_id; }], ['Correlation ID', function (e) { return e.correlation_id; }],
    ['Host', function (e) { return e.host_id; }], ['OS', function (e) { return [e.os, e.os_version].filter(Boolean).join(' '); }],
    ['Kernel', function (e) { return e.kernel_version; }], ['Backend', function (e) { return e.source_backend; }],
    ['User', function (e) { return (e.actor || {}).username; }], ['Actor type', function (e) { return (e.actor || {}).type; }],
    ['UID', function (e) { var a = e.actor || {}; return a.uid === undefined ? '' : String(a.uid); }],
    ['Windows SID', function (e) { return (e.actor || {}).windows_sid; }], ['Service', function (e) { return (e.actor || {}).service_identity; }],
    ['Process', function (e) { return (e.process || {}).executable; }], ['PID', function (e) { return (e.process || {}).pid || ''; }],
    ['Parent PID', function (e) { return (e.process || {}).ppid || ''; }], ['Executable SHA-256', function (e) { return (e.process || {}).executable_sha256; }],
    ['Command line', function (e) { return (e.process || {}).command_line; }], ['Session ID', function (e) { return (e.session || {}).session_id; }],
    ['Remote IP', function (e) { return remoteIP(e); }], ['Remote port', function (e) { var s = e.session || {}; return s.correlated && s.remote_port ? String(s.remote_port) : ''; }],
    ['Protocol', function (e) { return (e.session || {}).protocol; }], ['Operation', function (e) { return e.operation; }],
    ['Path', function (e) { return e.current_path; }], ['Previous path', function (e) { return e.old_path; }], ['New path', function (e) { return e.new_path; }],
    ['Requested access', function (e) { return (e.requested_access || []).join(', '); }], ['Phase', function (e) { return e.event_phase; }],
    ['Result', function (e) { return e.outcome; }], ['Native status', function (e) { var n = e.native_status || {}; return n.system && n.system !== 'none' ? (n.system + ' ' + (n.name || '') + ' (' + n.code + ')') : ''; }],
    ['Denial reason', function (e) { return e.denial_reason; }], ['Severity', function (e) { return e.severity; }],
    ['Attribution confidence', function (e) { return e.attribution_confidence; }], ['Protected root', function (e) { return e.protected_root; }],
    ['Filesystem', function (e) { return [e.filesystem_type, e.mount_point].filter(Boolean).join(' on '); }],
    ['Metadata before', function (e) { return e.before_metadata ? JSON.stringify(e.before_metadata) : ''; }],
    ['Metadata after', function (e) { return e.after_metadata ? JSON.stringify(e.after_metadata) : ''; }],
    ['Collected', function (e) { return e.collection_timestamp; }]
  ];

  function initEventDrawer() {
    var drawer = document.getElementById('sc-event-drawer');
    if (!drawer) return;
    var fields = document.getElementById('sc-event-fields');
    var raw = document.getElementById('sc-event-json');
    var closeBtn = document.getElementById('sc-event-drawer-close');
    if (closeBtn) closeBtn.addEventListener('click', function () { drawer.classList.add('hidden'); });
    document.addEventListener('click', function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('[data-sc-event]') : null;
      if (!btn) return;
      var id = btn.getAttribute('data-sc-event');
      if (!id) return;
      api('/api/v1/events/' + encodeURIComponent(id), 'GET').then(function (ev) {
        fields.textContent = '';
        DRAWER_FIELDS.forEach(function (f) {
          var v = f[1](ev);
          fields.appendChild(el('dt', null, f[0]));
          var dd = el('dd', 'mono');
          if (v === undefined || v === null || v === '') {
            dd.appendChild(el('span', 'ev-chip ev-unavailable', f[0] === 'Remote IP' ? 'UNKNOWN' : 'unavailable'));
          } else if (f[0] === 'Collected') {
            dd.appendChild(timeCell(v));
          } else {
            dd.textContent = String(v);
          }
          fields.appendChild(dd);
        });
        raw.textContent = JSON.stringify(ev, null, 2);
        drawer.classList.remove('hidden');
        drawer.scrollIntoView({ block: 'nearest' });
      }).catch(function (err) { flash(err.message, true); });
    });
  }

  // ---------------------------------------------------------------- alert workflow

  function initWorkflow() {
    var box = document.getElementById('ad-actions');
    if (!box) return;
    var id = box.getAttribute('data-alert-id');
    $all('form[data-wf]', box).forEach(function (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        var action = form.getAttribute('data-wf');
        var body = {};
        new FormData(form).forEach(function (v, k) { body[k] = k === 'duration_minutes' ? parseInt(v, 10) : v; });
        var btn = form.querySelector('button[type="submit"]');
        if (btn) btn.disabled = true;
        api('/api/v1/alerts/' + encodeURIComponent(id) + '/' + action, 'POST', body).then(function () {
          flash('Alert updated.');
          setTimeout(function () { window.location.reload(); }, 400);
        }).catch(function (err) {
          if (btn) btn.disabled = false;
          if (err.status === 409) {
            flash('This alert was changed by someone else (' + err.message + '). Reloading the current state.', true);
            setTimeout(function () { window.location.reload(); }, 1500);
          } else {
            flash(err.message, true);
          }
        });
      });
    });
  }

  // ---------------------------------------------------------------- charts

  // Validated categorical slots (dark surface #1e293b): fixed order, never cycled.
  var SERIES = [
    { key: 'allowed', label: 'Allowed', color: '#338ced' },
    { key: 'denied', label: 'Denied', color: '#e76624' },
    { key: 'failed', label: 'Failed', color: '#00a888' },
    { key: 'other', label: 'Other (completed, pending, unknown)', color: '#d28e05' }
  ];
  var SVGNS = 'http://www.w3.org/2000/svg';
  function svgEl(tag, attrs) {
    var n = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    return n;
  }
  function bucketStep(b) {
    if (/T\d\d:\d\d:00Z$/.test(b) && !/T\d\d:00:00Z$/.test(b)) return 60e3;
    if (/T00:00:00Z$/.test(b)) return 864e5;
    if (/:00:00Z$/.test(b)) return 36e5;
    return 60e3;
  }
  // Fill missing intervals with zeros so the x axis stays proportional to time.
  function densify(trends) {
    if (!trends.length) return [];
    var step = trends.length > 1 ? Math.min.apply(null, trends.map(function (t) { return bucketStep(t.bucket); })) : bucketStep(trends[0].bucket);
    var byTime = {};
    trends.forEach(function (t) { byTime[new Date(t.bucket).getTime()] = t; });
    var start = new Date(trends[0].bucket).getTime(), end = new Date(trends[trends.length - 1].bucket).getTime();
    if (!isFinite(start) || !isFinite(end) || (end - start) / step > 400) return trends;
    var out = [];
    for (var t = start; t <= end; t += step) {
      out.push(byTime[t] || { bucket: new Date(t).toISOString().replace('.000Z', 'Z'), total_events: 0, allowed: 0, denied: 0, failed: 0, alerts: 0 });
    }
    return out;
  }
  function niceMax(v) {
    if (v <= 4) return 4;
    var p = Math.pow(10, Math.floor(Math.log10(v)));
    var m = [1, 2, 2.5, 5, 10].find(function (s) { return s * p >= v; });
    return m * p;
  }
  function compact(n) {
    if (n >= 1e6) return (n / 1e6).toFixed(n % 1e6 ? 1 : 0) + 'M';
    if (n >= 1e4) return (n / 1e3).toFixed(n % 1e3 ? 1 : 0) + 'K';
    return n.toLocaleString('en-US');
  }
  // Top-rounded column path: 4px data-end radius, square at the baseline.
  function colPath(x, y, w, h, r) {
    r = Math.max(0, Math.min(r, w / 2, h));
    return 'M' + x + ',' + (y + h) + 'V' + (y + r) + 'Q' + x + ',' + y + ' ' + (x + r) + ',' + y +
      'H' + (x + w - r) + 'Q' + (x + w) + ',' + y + ' ' + (x + w) + ',' + (y + r) + 'V' + (y + h) + 'Z';
  }

  var tooltip = null;
  function showTip(evt, lines) {
    if (!tooltip) {
      tooltip = el('div', 'chart-tip');
      document.body.appendChild(tooltip);
    }
    tooltip.textContent = '';
    lines.forEach(function (l, i) {
      var row = el('div', i === 0 ? 'tip-head' : 'tip-row');
      if (l.color) {
        var sw = el('span', 'tip-swatch');
        sw.style.background = l.color;
        row.appendChild(sw);
      }
      row.appendChild(document.createTextNode(l.text));
      tooltip.appendChild(row);
    });
    tooltip.classList.add('visible');
    var x = evt.clientX + 14, y = evt.clientY + 14;
    var w = tooltip.offsetWidth, h = tooltip.offsetHeight;
    if (x + w > window.innerWidth - 8) x = evt.clientX - w - 14;
    if (y + h > window.innerHeight - 8) y = evt.clientY - h - 14;
    tooltip.style.left = x + 'px';
    tooltip.style.top = y + 'px';
  }
  function hideTip() { if (tooltip) tooltip.classList.remove('visible'); }

  function bucketLabel(b, step) {
    var d = new Date(b);
    if (isNaN(d.getTime())) return b;
    var s = fmtTime(d, currentTZ());
    if (step >= 864e5) return s.slice(0, 10);
    return s.slice(5, 16);
  }

  function drawColumns(holder, points, series, opts) {
    holder.textContent = '';
    if (!points.length) {
      holder.appendChild(el('p', 'muted chart-empty', opts.empty));
      return;
    }
    var W = Math.max(280, holder.clientWidth || 600), H = 190;
    var m = { t: 10, r: 8, b: 26, l: 44 };
    var iw = W - m.l - m.r, ih = H - m.t - m.b;
    var totals = points.map(function (p) { return series.reduce(function (s, se) { return s + (p[se.key] || 0); }, 0); });
    var ymax = niceMax(Math.max.apply(null, totals.concat([1])));
    var svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, width: '100%', height: H, role: 'img', 'aria-label': opts.title });
    var title = svgEl('title');
    title.textContent = opts.title;
    svg.appendChild(title);
    // recessive hairline grid + y ticks
    for (var i = 0; i <= 4; i++) {
      var v = ymax * i / 4, y = m.t + ih - ih * i / 4;
      svg.appendChild(svgEl('line', { x1: m.l, x2: W - m.r, y1: y, y2: y, class: i === 0 ? 'chart-axis' : 'chart-grid' }));
      var tl = svgEl('text', { x: m.l - 6, y: y + 3, 'text-anchor': 'end', class: 'chart-tick' });
      tl.textContent = compact(v);
      svg.appendChild(tl);
    }
    var band = iw / points.length;
    var bw = Math.max(1, Math.min(24, band - 2));
    var step = points.length > 1 ? (new Date(points[1].bucket) - new Date(points[0].bucket)) : bucketStep(points[0].bucket);
    points.forEach(function (p, idx) {
      var x = m.l + idx * band + (band - bw) / 2;
      var base = m.t + ih;
      var segs = series.filter(function (se) { return (p[se.key] || 0) > 0; });
      segs.forEach(function (se, si) {
        var h = ih * (p[se.key] / ymax);
        var gap = si < segs.length - 1 && h > 3 ? 2 : 0; // 2px surface gap between stacked segments
        var top = base - h;
        if (si === segs.length - 1) {
          svg.appendChild(svgEl('path', { d: colPath(x, top, bw, h, 4), fill: se.color }));
        } else {
          svg.appendChild(svgEl('rect', { x: x, y: top + gap, width: bw, height: Math.max(0, h - gap), fill: se.color }));
        }
        base = top;
      });
      // hit target: the whole band, taller than the mark
      var hit = svgEl('rect', { x: m.l + idx * band, y: m.t, width: band, height: ih, class: 'chart-hit' });
      hit.addEventListener('mousemove', function (evt) {
        var lines = [{ text: bucketLabel(p.bucket, step) }];
        series.forEach(function (se) { lines.push({ text: se.label + ': ' + (p[se.key] || 0).toLocaleString('en-US'), color: series.length > 1 ? se.color : null }); });
        if (series.length > 1) lines.push({ text: 'Total: ' + totals[idx].toLocaleString('en-US') });
        showTip(evt, lines);
      });
      hit.addEventListener('mouseleave', hideTip);
      svg.appendChild(hit);
    });
    // x labels: first, middle, last
    [0, Math.floor((points.length - 1) / 2), points.length - 1].filter(function (v, i, a) { return a.indexOf(v) === i; }).forEach(function (idx, k, arr) {
      var anchor = arr.length > 1 && k === 0 ? 'start' : (k === arr.length - 1 && arr.length > 1 ? 'end' : 'middle');
      var x = anchor === 'start' ? m.l : (anchor === 'end' ? W - m.r : m.l + idx * band + band / 2);
      var t = svgEl('text', { x: x, y: H - 8, 'text-anchor': anchor, class: 'chart-tick' });
      t.textContent = bucketLabel(points[idx].bucket, step);
      svg.appendChild(t);
    });
    holder.appendChild(svg);
    if (series.length > 1) {
      var lg = el('div', 'chart-legend');
      series.forEach(function (se) {
        var item = el('span', 'legend-item');
        var sw = el('span', 'legend-swatch');
        sw.style.background = se.color;
        item.appendChild(sw);
        item.appendChild(document.createTextNode(se.label));
        lg.appendChild(item);
      });
      holder.appendChild(lg);
    }
  }

  function redrawCharts() {
    var act = document.getElementById('sc-chart-activity');
    if (!act) return;
    var trends = [];
    try { trends = JSON.parse(act.getAttribute('data-trends') || '[]') || []; } catch (e) {}
    var pts = densify(trends).map(function (t) {
      return {
        bucket: t.bucket, allowed: t.allowed || 0, denied: t.denied || 0, failed: t.failed || 0,
        other: Math.max(0, (t.total_events || 0) - (t.allowed || 0) - (t.denied || 0) - (t.failed || 0)),
        alerts: t.alerts || 0
      };
    });
    var hasEvents = pts.some(function (p) { return p.allowed + p.denied + p.failed + p.other > 0; });
    var hasAlerts = pts.some(function (p) { return p.alerts > 0; });
    drawColumns(act, hasEvents ? pts : [], SERIES, { title: 'Filesystem events per interval, by result', empty: 'No filesystem events recorded in this window.' });
    var al = document.getElementById('sc-chart-alerts');
    if (al) drawColumns(al, hasAlerts ? pts : [], [{ key: 'alerts', label: 'Alerts', color: '#338ced' }], { title: 'Alerts raised per interval', empty: 'No alerts raised in this window.' });
  }

  // ---------------------------------------------------------------- alert rules

  function lines(v) { return (v || '').split('\n').map(function (s) { return s.trim(); }).filter(Boolean); }

  function initRules() {
    var editor = document.getElementById('rule-editor');
    if (!editor) return;
    var title = document.getElementById('rule-editor-title');
    function ruleOf(id) {
      var row = $all('tr[data-rule]').find(function (r) {
        try { return JSON.parse(r.getAttribute('data-rule')).rule_id === id; } catch (e) { return false; }
      });
      return row ? JSON.parse(row.getAttribute('data-rule')) : null;
    }
    function fill(r) {
      editor.reset();
      editor.setAttribute('data-rule-id', r ? r.rule_id : '');
      title.textContent = r ? 'Edit rule: ' + r.name : 'New rule';
      if (!r) { editor.classList.remove('hidden'); return; }
      ['name', 'description', 'severity', 'detection', 'allowed_hours_utc', 'frequency_window'].forEach(function (k) {
        if (editor.elements[k]) editor.elements[k].value = r[k] || '';
      });
      ['frequency_threshold', 'group_window_sec', 'dedup_window_sec', 'rate_limit_per_min', 'suppress_duration_sec'].forEach(function (k) {
        editor.elements[k].value = r[k] || 0;
      });
      ['enabled', 'unexpected_remote', 'unknown_process_only'].forEach(function (k) { editor.elements[k].checked = !!r[k]; });
      ['path_prefixes', 'exclusion_paths', 'excluded_processes', 'excluded_users'].forEach(function (k) {
        editor.elements[k].value = (r[k] || []).join('\n');
      });
      ['operations', 'outcomes', 'actor_types'].forEach(function (k) {
        var set = {};
        (r[k] || []).forEach(function (v) { set[v] = true; });
        $all('input[name="' + k + '"]', editor).forEach(function (cb) { cb.checked = !!set[cb.value]; });
      });
      editor.classList.remove('hidden');
      editor.scrollIntoView({ block: 'start' });
    }
    function collect() {
      var f = editor.elements;
      var checked = function (name) { return $all('input[name="' + name + '"]:checked', editor).map(function (c) { return c.value; }); };
      return {
        name: f.name.value.trim(), description: f.description.value.trim(), severity: f.severity.value, enabled: f.enabled.checked,
        detection: f.detection.value, path_prefixes: lines(f.path_prefixes.value), operations: checked('operations'),
        outcomes: checked('outcomes'), actor_types: checked('actor_types'), unexpected_remote: f.unexpected_remote.checked,
        unknown_process_only: f.unknown_process_only.checked, allowed_hours_utc: f.allowed_hours_utc.value.trim(),
        frequency_threshold: parseInt(f.frequency_threshold.value, 10) || 0, frequency_window: f.frequency_window.value.trim() || '0s',
        group_window_sec: parseInt(f.group_window_sec.value, 10) || 0, dedup_window_sec: parseInt(f.dedup_window_sec.value, 10) || 0,
        rate_limit_per_min: parseInt(f.rate_limit_per_min.value, 10) || 0, suppress_duration_sec: parseInt(f.suppress_duration_sec.value, 10) || 0,
        exclusion_paths: lines(f.exclusion_paths.value), excluded_processes: lines(f.excluded_processes.value), excluded_users: lines(f.excluded_users.value)
      };
    }
    function done(res) {
      var r = (res && res.reload) || {};
      flash(r.applied ? 'Rule saved and applied by the monitoring service.' : ('Rule saved. ' + (r.note || '') + (r.error ? ' (' + r.error + ')' : '')), !r.applied);
      setTimeout(function () { window.location.reload(); }, r.applied ? 600 : 2500);
    }
    var newBtn = document.getElementById('rule-new');
    if (newBtn) newBtn.addEventListener('click', function () { fill(null); });
    document.getElementById('rule-cancel').addEventListener('click', function () { editor.classList.add('hidden'); });
    editor.addEventListener('submit', function (e) {
      e.preventDefault();
      var id = editor.getAttribute('data-rule-id');
      api(id ? '/api/v1/alert-rules/' + encodeURIComponent(id) : '/api/v1/alert-rules', id ? 'PUT' : 'POST', collect())
        .then(done).catch(function (err) { flash(err.message, true); });
    });
    document.addEventListener('click', function (e) {
      var t = e.target;
      if (!t || !t.getAttribute) return;
      var id;
      if ((id = t.getAttribute('data-rule-edit'))) {
        fill(ruleOf(id));
      } else if ((id = t.getAttribute('data-rule-toggle'))) {
        var r = ruleOf(id);
        if (!r) return;
        r.enabled = !r.enabled;
        api('/api/v1/alert-rules/' + encodeURIComponent(id), 'PUT', r).then(done).catch(function (err) { flash(err.message, true); });
      } else if ((id = t.getAttribute('data-rule-delete'))) {
        if (!window.confirm('Delete this rule? Stored events and existing alerts are kept.')) return;
        api('/api/v1/alert-rules/' + encodeURIComponent(id), 'DELETE').then(done).catch(function (err) { flash(err.message, true); });
      }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    initTimezone();
    initFilterBar();
    initActivityLive();
    initAlertsLive();
    initEventDrawer();
    initWorkflow();
    initRules();
    redrawCharts();
    var resizeT = null;
    window.addEventListener('resize', function () {
      clearTimeout(resizeT);
      resizeT = setTimeout(redrawCharts, 150);
    });
  });
})();
