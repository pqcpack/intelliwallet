(function () {
  function csrf() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.getAttribute('content') : '';
  }

  function showFlash(msg, isErr) {
    var box = document.getElementById('ui-flash');
    if (!box) return;
    box.className = 'flash ' + (isErr ? 'flash-err' : 'flash-ok');
    box.textContent = msg;
    box.classList.remove('hidden');
  }

  async function api(url, method, bodyObj) {
    var opts = {
      method: method || 'GET',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' }
    };
    if (method && method !== 'GET') {
      opts.headers['X-CSRF-Token'] = csrf();
      if (bodyObj !== undefined) opts.body = JSON.stringify(bodyObj);
    }
    var resp = await fetch(url, opts);
    var data = await resp.json().catch(function () { return {}; });
    if (!resp.ok) {
      throw new Error(data.error || ('HTTP ' + resp.status));
    }
    return data;
  }

  // Dashboard SSE status stream
  function initStatusSSE() {
    var pill = document.getElementById('sse-status-pill');
    var dashGrid = document.getElementById('dashboard-live');
    if (!pill && !dashGrid) return;
    var es = new EventSource('/api/v1/stream/status');
    es.addEventListener('status', function (ev) {
      try {
        var d = JSON.parse(ev.data);
        if (pill) {
          pill.textContent = d.agent_status || 'CONNECTED';
          pill.className = 'badge ' + (d.agent_status === 'HEALTHY' ? 'badge-ok' : 'badge-warn');
        }
        var map = {
          'dash-agent-status': d.agent_status,
          'dash-os': d.os,
          'dash-version': d.agent_version,
          'dash-collector-health': d.collector_health ? d.collector_health.state : '',
          'dash-roots': d.protected_root_count,
          'dash-fs': d.monitored_fs_count,
          'dash-events': d.event_count,
          'dash-attempts': d.access_attempt_count,
          'dash-allowed': d.allowed_count,
          'dash-denied': d.denied_count,
          'dash-failed': d.failed_count,
          'dash-alerts': d.active_alert_count,
          'dash-ram': d.ram_usage_mb ? d.ram_usage_mb.toFixed(2) + ' MB' : '0 MB',
          'dash-eps': d.events_per_sec ? d.events_per_sec.toFixed(1) + ' /s' : '0 /s',
          'dash-qutil': d.queue_utilization_pct ? d.queue_utilization_pct.toFixed(1) + '%' : '0%',
          'dash-gaps': d.monitoring_gap_count,
          'dash-last-ev': d.last_event_timestamp || 'none'
        };
        Object.keys(map).forEach(function (id) {
          var node = document.getElementById(id);
          if (node) node.textContent = map[id];
        });
      } catch (e) {}
    });
    es.onerror = function () {
      if (pill) {
        pill.textContent = 'SSE RECONNECTING';
        pill.className = 'badge badge-warn';
      }
    };
  }

  // Activity Monitor SSE event stream
  function initActivitySSE() {
    var tbody = document.getElementById('activity-tbody');
    if (!tbody) return;
    var es = new EventSource('/api/v1/stream/events');
    function handleEv(e) {
      try {
        var ev = JSON.parse(e.data);
        var tr = document.createElement('tr');
        var cells = [
          ev.attempt_timestamp || '',
          (ev.actor && ev.actor.username) || 'unknown',
          (ev.process && ev.process.executable) || '',
          (ev.process && ev.process.pid) || 0,
          (ev.process && ev.process.ppid) || 0,
          ev.operation || '',
          ev.current_path || '',
          ev.event_phase || '',
          ev.outcome || '',
          (ev.native_status && (ev.native_status.name || ev.native_status.code)) || '',
          (ev.session && ev.session.remote_ip) || '-',
          (ev.session && ev.session.protocol) || '',
          ev.outcome === 'DENIED' ? 'HIGH' : 'MEDIUM',
          ev.attribution_confidence || ''
        ];
        cells.forEach(function (val) {
          var td = document.createElement('td');
          td.textContent = String(val);
          tr.appendChild(td);
        });
        var inspectTd = document.createElement('td');
        var inspectBtn = document.createElement('button');
        inspectBtn.type = 'button';
        inspectBtn.className = 'btn btn-sm';
        inspectBtn.textContent = 'Details';
        inspectBtn.setAttribute('data-ev-inspect', ev.event_id || '');
        inspectTd.appendChild(inspectBtn);
        tr.appendChild(inspectTd);
        tbody.insertBefore(tr, tbody.firstChild);
        while (tbody.children.length > 200) {
          tbody.removeChild(tbody.lastChild);
        }
      } catch (err) {}
    }
    es.addEventListener('event', handleEv);
    es.addEventListener('attempt', handleEv);
    es.addEventListener('denied', handleEv);
  }

  // Directory browser & profile management on /folders
  function initFoldersPage() {
    var rootsSel = document.getElementById('browser-roots');
    var dirList = document.getElementById('browser-dir-list');
    var curPathInput = document.getElementById('browser-cur-path');
    var searchInput = document.getElementById('browser-search');
    var selectedBox = document.getElementById('selected-paths-list');
    if (!rootsSel || !dirList) return;

    var selectedPaths = new Set();

    function renderSelected() {
      if (!selectedBox) return;
      selectedBox.textContent = Array.from(selectedPaths).join(', ') || '(none selected)';
      var pInput = document.getElementById('prof-path');
      if (pInput && selectedPaths.size === 1) {
        pInput.value = Array.from(selectedPaths)[0];
      }
    }

    async function loadDir(path) {
      curPathInput.value = path;
      var q = encodeURIComponent(path) + '&search=' + encodeURIComponent(searchInput.value || '') + '&limit=100';
      try {
        var res = await api('/api/v1/filesystem/directories?path=' + q, 'GET');
        dirList.innerHTML = '';
        (res.entries || []).forEach(function (entry) {
          var row = document.createElement('div');
          row.className = 'dir-entry';

          var left = document.createElement('div');
          var chk = document.createElement('input');
          chk.type = 'checkbox';
          chk.checked = selectedPaths.has(entry.path);
          chk.disabled = !entry.selectable;
          chk.addEventListener('change', function () {
            if (chk.checked) selectedPaths.add(entry.path);
            else selectedPaths.delete(entry.path);
            renderSelected();
          });
          var lbl = document.createElement('span');
          lbl.className = 'mono';
          lbl.textContent = ' ' + entry.name + (entry.is_symlink ? ' [symlink]' : '') + (entry.is_mount_point ? ' [mount]' : '') + (entry.access_denied ? ' [access denied]' : '');
          left.appendChild(chk);
          left.appendChild(lbl);

          var openBtn = document.createElement('button');
          openBtn.type = 'button';
          openBtn.className = 'btn btn-sm';
          openBtn.textContent = 'Open';
          openBtn.disabled = !entry.is_dir || entry.is_symlink;
          openBtn.addEventListener('click', function () { loadDir(entry.path); });

          row.appendChild(left);
          row.appendChild(openBtn);
          dirList.appendChild(row);
        });
      } catch (e) {
        showFlash(e.message, true);
      }
    }

    api('/api/v1/filesystem/roots', 'GET').then(function (roots) {
      rootsSel.innerHTML = '';
      (roots || []).forEach(function (r) {
        var opt = document.createElement('option');
        opt.value = r.path;
        opt.textContent = r.path + (r.volume ? ' (' + r.volume + ')' : '');
        rootsSel.appendChild(opt);
      });
      if (roots && roots.length > 0) loadDir(roots[0].path);
    }).catch(function (e) { showFlash(e.message, true); });

    // Map live platform capability status onto UI checkboxes so unavailable options cannot be misrepresented.
    api('/api/v1/platform/capabilities', 'GET').then(function (caps) {
      var capMap = {};
      (caps.operation_capabilities || []).forEach(function (oc) {
        capMap[oc.operation] = oc;
      });
      var flagToOp = {
        open_attempt: 'FILE_OPEN', read_attempt: 'FILE_READ', write_attempt: 'FILE_WRITE',
        execute_attempt: 'FILE_EXECUTE', list_attempt: 'DIRECTORY_LIST', traverse_attempt: 'DIRECTORY_TRAVERSE',
        metadata_read_attempt: 'METADATA_READ', file_create: 'FILE_CREATE', folder_create: 'DIRECTORY_CREATE',
        file_truncate: 'FILE_TRUNCATE', file_delete: 'FILE_DELETE', folder_delete: 'DIRECTORY_DELETE',
        file_rename: 'FILE_RENAME', file_move: 'FILE_MOVE', file_copy: 'FILE_COPY',
        permission_change: 'PERMISSION_CHANGE', owner_change: 'OWNER_CHANGE', group_change: 'GROUP_CHANGE',
        acl_change: 'ACL_CHANGE', extended_attribute_change: 'EXTENDED_ATTRIBUTE_CHANGE',
        symlink_create: 'SYMLINK_CREATE', hardlink_create: 'HARDLINK_CREATE'
      };
      Object.keys(flagToOp).forEach(function (flag) {
        var oc = capMap[flagToOp[flag]];
        var el = document.querySelector('#profile-form input[name="' + flag + '"]');
        if (oc && el && oc.status === 'UNAVAILABLE') {
          el.checked = false;
          el.disabled = true;
          el.parentElement.title = oc.limitations || 'Unavailable on active OS';
        }
      });
    }).catch(function () {});

    rootsSel.addEventListener('change', function () { loadDir(rootsSel.value); });
    document.getElementById('browser-go-btn').addEventListener('click', function () { loadDir(curPathInput.value); });
    searchInput.addEventListener('input', function () { loadDir(curPathInput.value); });

    document.getElementById('browser-validate-btn').addEventListener('click', async function () {
      var p = document.getElementById('prof-path').value;
      try {
        var res = await api('/api/v1/configuration/validate', 'POST', { path: p, name: document.getElementById('prof-name').value || 'preview' });
        showFlash('Path validated cleanly: ' + (res.path || p), false);
      } catch (e) {
        showFlash('Path validation failed: ' + e.message, true);
      }
    });

    var form = document.getElementById('profile-form');
    if (form) {
      form.addEventListener('submit', async function (e) {
        e.preventDefault();
        var fd = new FormData(form);
        var opPol = { per_operation: {} };
        form.querySelectorAll('input[data-op-flag]').forEach(function (cb) {
          opPol[cb.name] = cb.checked;
        });
        opPol.excluded_patterns = (fd.get('excluded_patterns') || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);

        var capAttempt = fd.get('capture_attempt') === 'on';
        var capResult = fd.get('capture_result') === 'on';
        var alPol = {
          enabled: fd.get('alert_allowed') === 'on' || fd.get('alert_denied') === 'on' || fd.get('alert_failed') === 'on' || fd.get('alert_unknown') === 'on',
          alert_allowed: fd.get('alert_allowed') === 'on',
          alert_denied: fd.get('alert_denied') === 'on',
          alert_failed: fd.get('alert_failed') === 'on',
          alert_unknown: fd.get('alert_unknown') === 'on',
          severity: fd.get('severity') || 'HIGH'
        };
        [
          'FILE_CREATE', 'DIRECTORY_CREATE', 'FILE_OPEN', 'FILE_READ', 'FILE_WRITE',
          'FILE_DELETE', 'DIRECTORY_DELETE', 'FILE_RENAME', 'FILE_MOVE', 'FILE_COPY',
          'FILE_TRUNCATE', 'DIRECTORY_LIST', 'DIRECTORY_TRAVERSE', 'FILE_EXECUTE',
          'METADATA_READ', 'METADATA_CHANGE', 'PERMISSION_CHANGE', 'OWNER_CHANGE',
          'GROUP_CHANGE', 'ACL_CHANGE', 'SYMLINK_CREATE', 'HARDLINK_CREATE',
          'EXTENDED_ATTRIBUTE_CHANGE', 'FILE_ATTRIBUTE_CHANGE'
        ].forEach(function (opName) {
          opPol.per_operation[opName] = {
            capture_attempt: capAttempt,
            capture_result: capResult,
            alert_allowed: alPol.alert_allowed,
            alert_denied: alPol.alert_denied,
            alert_failed: alPol.alert_failed,
            alert_unknown: alPol.alert_unknown
          };
        });

        var pathsToSave = selectedPaths.size > 1 ? Array.from(selectedPaths) : [fd.get('path')];
        try {
          for (var i = 0; i < pathsToSave.length; i++) {
            var p = pathsToSave[i];
            var prof = {
              id: pathsToSave.length === 1 ? (fd.get('id') || '') : '',
              name: pathsToSave.length > 1 ? (fd.get('name') + '-' + (i + 1)) : fd.get('name'),
              description: fd.get('description') || '',
              path: p,
              enabled: fd.get('enabled') === 'on',
              recursive: fd.get('recursive') === 'on',
              symlink_policy: fd.get('follow_symlinks') === 'on' ? 'FOLLOW' : 'NO_FOLLOW',
              mount_boundary_policy: fd.get('monitor_mounted_fs') === 'on' ? 'MONITOR_MOUNTED' : 'STAY_ON_MOUNT',
              exclusion_rules: (fd.get('exclusion_rules') || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean),
              operation_policies: opPol,
              alert_policies: alPol
            };
            if (prof.id) {
              await api('/api/v1/monitoring/profiles/' + encodeURIComponent(prof.id), 'PUT', prof);
            } else {
              await api('/api/v1/monitoring/profiles', 'POST', prof);
            }
          }
          window.location.reload();
        } catch (err) {
          showFlash(err.message, true);
        }
      });
    }

    document.querySelectorAll('[data-prof-action]').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        var id = btn.getAttribute('data-id');
        var act = btn.getAttribute('data-prof-action');
        try {
          if (act === 'enable' || act === 'disable') {
            await api('/api/v1/monitoring/profiles/' + encodeURIComponent(id) + '/' + act, 'POST', {});
          } else if (act === 'delete') {
            await api('/api/v1/monitoring/profiles/' + encodeURIComponent(id), 'DELETE');
          } else if (act === 'clone') {
            var p = await api('/api/v1/monitoring/profiles/' + encodeURIComponent(id), 'GET');
            p.id = '';
            p.name = p.name + '-copy';
            await api('/api/v1/monitoring/profiles', 'POST', p);
          }
          window.location.reload();
        } catch (err) {
          showFlash(err.message, true);
        }
      });
    });
  }

  function initRollbackButtons() {
    document.querySelectorAll('[data-rollback-rev]').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        var rev = btn.getAttribute('data-rollback-rev');
        try {
          await api('/api/v1/configuration/rollback/' + encodeURIComponent(rev), 'POST', {});
          window.location.reload();
        } catch (err) {
          showFlash(err.message, true);
        }
      });
    });
  }

  function initSettingsPage() {
    var form = document.getElementById('settings-form');
    if (form) {
      form.addEventListener('submit', async function (e) {
        e.preventDefault();
        var fd = new FormData(form);
        var payload = {
          email_enabled: fd.get('email_enabled') === 'on',
          smtp_host: fd.get('smtp_host') || '',
          smtp_port: parseInt(fd.get('smtp_port') || '587', 10),
          smtp_username: fd.get('smtp_username') || '',
          smtp_password: fd.get('smtp_password') || '',
          smtp_from: fd.get('smtp_from') || '',
          smtp_recipients: fd.get('smtp_recipients') || '',
          smtp_use_tls: fd.get('smtp_use_tls') === 'on',
          webhook_enabled: fd.get('webhook_enabled') === 'on',
          webhook_url: fd.get('webhook_url') || '',
          webhook_secret: fd.get('webhook_secret') || '',
          syslog_enabled: fd.get('syslog_enabled') === 'on',
          syslog_address: fd.get('syslog_address') || '',
          syslog_transport: 'tcp_tls',
          retention_days: parseInt(fd.get('retention_days') || '90', 10),
          alert_throttle_per_min: parseInt(fd.get('alert_throttle_per_min') || '120', 10),
          event_group_window_sec: parseInt(fd.get('event_group_window_sec') || '5', 10),
          session_ttl_minutes: parseInt(fd.get('session_ttl_minutes') || '60', 10),
          max_failed_logins: parseInt(fd.get('max_failed_logins') || '5', 10),
          lockout_minutes: parseInt(fd.get('lockout_minutes') || '15', 10),
          remote_admin_enabled: fd.get('remote_admin_enabled') === 'on',
          remote_admin_bind_addr: fd.get('remote_admin_bind_addr') || '127.0.0.1:8787',
          remote_admin_require_tls: fd.get('remote_admin_require_tls') === 'on',
          remote_admin_mtls: fd.get('remote_admin_mtls') === 'on'
        };
        try {
          await api('/api/v1/alerts/settings', 'PUT', payload);
          showFlash('Settings saved and activated.', false);
        } catch (err) {
          showFlash(err.message, true);
        }
      });
    }

    var userForm = document.getElementById('create-user-form');
    if (userForm) {
      userForm.addEventListener('submit', async function (e) {
        e.preventDefault();
        var fd = new FormData(userForm);
        try {
          await api('/api/v1/users', 'POST', {
            username: fd.get('username'),
            password: fd.get('password'),
            role: fd.get('role')
          });
          window.location.reload();
        } catch (err) {
          showFlash(err.message, true);
        }
      });
    }

    var mfaGenBtn = document.getElementById('mfa-gen-btn');
    var mfaForm = document.getElementById('mfa-enable-form');
    if (mfaGenBtn && mfaForm) {
      mfaGenBtn.addEventListener('click', async function () {
        try {
          var res = await api('/api/v1/auth/mfa/enroll', 'POST', {});
          document.getElementById('mfa-secret').value = res.secret;
          mfaForm.classList.remove('hidden');
        } catch (err) { showFlash(err.message, true); }
      });
      mfaForm.addEventListener('submit', async function (e) {
        e.preventDefault();
        try {
          await api('/api/v1/auth/mfa/enroll', 'POST', {
            secret: document.getElementById('mfa-secret').value,
            code: document.getElementById('mfa-code').value
          });
          showFlash('MFA enabled for your account.', false);
        } catch (err) { showFlash(err.message, true); }
      });
    }
  }

  function initActivityInspector() {
    document.addEventListener('click', async function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('[data-ev-inspect]') : null;
      if (!btn) return;
      var id = btn.getAttribute('data-ev-inspect');
      if (!id) return;
      try {
        var ev = await api('/api/v1/events/' + encodeURIComponent(id), 'GET');
        var card = document.getElementById('event-detail-card');
        var pre = document.getElementById('event-detail-json');
        if (card && pre) {
          pre.textContent = JSON.stringify(ev, null, 2);
          card.classList.remove('hidden');
        }
      } catch (err) { showFlash(err.message, true); }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    initStatusSSE();
    initActivitySSE();
    initActivityInspector();
    initFoldersPage();
    initRollbackButtons();
    initSettingsPage();
  });
})();
