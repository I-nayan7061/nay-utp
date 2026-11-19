/**
 * incidents.js — Incident Management (No ES Modules)
 * Exposes: window.NAY.incidents
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var INCIDENTS_KEY = 'nay_incidents';

  var DEFAULT_INCIDENTS = [
    {
      id: 'inc-sql-web01',
      title: 'SQL Injection Exploitation on PROD-WEB01 (10.0.1.25)',
      category: 'SQL Injection',
      severity: 'critical',
      status: 'open',
      assignee: 'Priya Verma',
      description: 'High-frequency UNION SELECT payload injections detected on public web portal (10.0.1.25) associated with CVE-2023-34362. Database connection pooled in containment mode.',
      createdAt: new Date(Date.now() - 75 * 60000).toISOString(),
      createdBy: 'Priya Verma'
    },
    {
      id: 'inc-ssh-dc01',
      title: 'Unauthorized SSH Brute Force Attacks against AD-DC01 (10.0.1.10)',
      category: 'Brute Force',
      severity: 'high',
      status: 'investigating',
      assignee: 'Aarav Sharma',
      description: 'Multiple failed authentication attempts detected on Domain Controller (10.0.1.10) originating from external IP 45.142.166.72. Automated firewall blocking engaged.',
      createdAt: new Date(Date.now() - 140 * 60000).toISOString(),
      createdBy: 'Aarav Sharma'
    },
    {
      id: 'inc-c2-fwedge',
      title: 'Suspicious Outbound C2 Traffic from FW-EDGE-01 (192.168.1.1)',
      category: 'Network Intrusion',
      severity: 'high',
      status: 'contained',
      assignee: 'Rohan Deshmukh',
      description: 'Periodic beaconing to known Cobalt Strike infrastructure (194.26.29.112) detected on perimeter firewall (192.168.1.1). Outbound traffic blocked by egress security policy.',
      createdAt: new Date(Date.now() - 250 * 60000).toISOString(),
      createdBy: 'Rohan Deshmukh'
    }
  ];

  var incidentCache = [];

  function getLocalFallback() {
    try {
      var raw = localStorage.getItem(INCIDENTS_KEY);
      if (!raw) return DEFAULT_INCIDENTS.slice();
      return JSON.parse(raw);
    } catch {
      return DEFAULT_INCIDENTS.slice();
    }
  }

  function getIncidents() {
    return incidentCache.length > 0 ? incidentCache : getLocalFallback();
  }

  function saveIncidents(arr) {
    incidentCache = arr;
    try { localStorage.setItem(INCIDENTS_KEY, JSON.stringify(arr)); } catch (_) {}
  }

  async function loadIncidentsFromAPI() {
    try {
      var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
        ? window.NAY.auth.authFetch
        : fetch;
      var res = await fetchFn('/api/incidents');
      if (res.ok) {
        var data = await res.json();
        if (data && Array.isArray(data.incidents)) {
          incidentCache = data.incidents;
          saveIncidents(incidentCache);
          renderIncidents();
        }
      }
    } catch (_) {
      // Offline or unauthenticated fallback
      renderIncidents();
    }
  }

  /* ── Helpers ── */
  function escHtml(str) { var d = document.createElement('div'); d.textContent = String(str || ''); return d.innerHTML; }
  function formatDate(iso) {
    if (!iso) return '—';
    return new Date(iso).toLocaleString('en-IN', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  }
  function sevClass(s) { return { critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low' }[s] || 'badge-info'; }
  function statusColor(s) {
    return { open: 'var(--red)', investigating: 'var(--yellow)', contained: 'var(--cyan)', resolved: 'var(--green)', closed: 'var(--text-muted)' }[s] || 'var(--text-secondary)';
  }

  /* ── State ── */
  var incidentFilter = 'all';
  var incidentSearch = '';

  /* ── Render ── */
  function renderIncidents() {
    var incidents = getIncidents();
    var kpiTotal  = document.getElementById('inc-kpi-total');
    var kpiOpen   = document.getElementById('inc-kpi-open');
    var kpiCrit   = document.getElementById('inc-kpi-critical');
    var kpiRes    = document.getElementById('inc-kpi-resolved');
    if (kpiTotal) kpiTotal.textContent = incidents.length;
    if (kpiOpen)  kpiOpen.textContent  = incidents.filter(function (i) { return i.status === 'open' || i.status === 'investigating'; }).length;
    if (kpiCrit)  kpiCrit.textContent  = incidents.filter(function (i) { return i.severity === 'critical'; }).length;
    if (kpiRes)   kpiRes.textContent   = incidents.filter(function (i) { return i.status === 'resolved' || i.status === 'closed'; }).length;

    var filtered = incidents.filter(function (inc) {
      var sevOk    = incidentFilter === 'all' || inc.severity === incidentFilter || inc.status === incidentFilter;
      var q        = incidentSearch.toLowerCase();
      var searchOk = !q || inc.title.toLowerCase().includes(q) || inc.category.toLowerCase().includes(q) || (inc.assignee || '').toLowerCase().includes(q) || inc.id.slice(-6).toLowerCase().includes(q);
      return sevOk && searchOk;
    });

    var tbody   = document.getElementById('incidents-tbody');
    var emptyEl = document.getElementById('incidents-empty');
    if (!tbody) return;

    if (incidents.length === 0) { if (emptyEl) emptyEl.style.display = 'block'; tbody.innerHTML = ''; return; }
    if (emptyEl) emptyEl.style.display = 'none';

    tbody.innerHTML = filtered.map(function (inc) {
      var mitreTag = inc.mitreTactic ? '<div style="font-size:0.72rem;color:var(--cyan);margin-top:2px">' + escHtml(inc.mitreTactic) + '</div>' : '';
      return '<tr>' +
        '<td><span class="text-mono" style="font-size:0.75rem;color:var(--text-muted)">#' + inc.id.slice(-6).toUpperCase() + '</span></td>' +
        '<td><div style="font-weight:600;font-size:0.875rem">' + escHtml(inc.title) + '</div><div style="font-size:0.75rem;color:var(--text-muted);margin-top:2px">' + escHtml(inc.category) + '</div>' + mitreTag + '</td>' +
        '<td><span class="badge ' + sevClass(inc.severity) + '">' + inc.severity + '</span></td>' +
        '<td><span style="font-size:0.82rem;color:' + statusColor(inc.status) + ';font-weight:600;text-transform:capitalize">' + inc.status + '</span></td>' +
        '<td><span style="font-size:0.82rem">' + escHtml(inc.assignee || '—') + '</span></td>' +
        '<td><span style="font-size:0.78rem;color:var(--text-muted)">' + formatDate(inc.createdAt) + '</span></td>' +
        '<td><div style="display:flex;gap:6px">' +
        '<button class="btn btn-sm btn-primary" onclick="window.NAY.incidents.triggerContain(\'' + inc.id + '\')" title="Trigger SOAR Containment Playbook">🛡️</button>' +
        '<button class="btn btn-sm btn-secondary" onclick="window.NAY.incidents.editIncident(\'' + inc.id + '\')" title="Edit">✏️</button>' +
        '<button class="btn btn-sm btn-danger" onclick="window.NAY.incidents.deleteIncident(\'' + inc.id + '\')" title="Delete">🗑️</button>' +
        '</div></td>' +
        '</tr>';
    }).join('') || '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:2rem">No incidents match your filter</td></tr>';
  }

  /* ── Modal ── */
  var editingId = null;

  function openModal(incident) {
    editingId = incident ? incident.id : null;
    var overlay = document.getElementById('incident-modal');
    var form    = document.getElementById('incident-form');
    var titleEl = document.getElementById('incident-modal-title');
    var errEl   = document.getElementById('inc-err');
    if (!overlay || !form) return;
    if (titleEl) titleEl.textContent = incident ? 'Edit Incident' : 'Create Incident';
    form.reset();
    if (errEl) errEl.textContent = '';
    if (incident) {
      form.elements['inc-title'].value    = incident.title;
      form.elements['inc-category'].value = incident.category;
      form.elements['inc-severity'].value = incident.severity;
      form.elements['inc-status'].value   = incident.status;
      form.elements['inc-assignee'].value = incident.assignee || '';
      form.elements['inc-desc'].value     = incident.description || '';
    }
    overlay.classList.add('open');
    setTimeout(function () { var t = form.elements['inc-title']; if (t) t.focus(); }, 50);
  }

  function closeModal() {
    var overlay = document.getElementById('incident-modal');
    if (overlay) overlay.classList.remove('open');
    editingId = null;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    var form    = e.target;
    var errEl   = document.getElementById('inc-err');
    var title   = form.elements['inc-title'].value.trim();
    if (!title) { if (errEl) errEl.textContent = 'Title is required.'; return; }

    var payload = {
      title:       title,
      category:    form.elements['inc-category'].value,
      severity:    form.elements['inc-severity'].value,
      status:      form.elements['inc-status'].value,
      assignee:    form.elements['inc-assignee'].value.trim(),
      description: form.elements['inc-desc'].value.trim()
    };

    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;

    try {
      if (editingId) {
        var res = await fetchFn('/api/incidents/' + editingId, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (res.ok) {
          window.showToast('Incident updated successfully', 'success');
        } else {
          var errData = await res.json().catch(function () { return {}; });
          window.showToast(errData.error || 'Failed to update incident', 'error');
        }
      } else {
        var res = await fetchFn('/api/incidents', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (res.ok) {
          window.showToast('Incident created in database', 'success');
        } else {
          var errData = await res.json().catch(function () { return {}; });
          window.showToast(errData.error || 'Failed to create incident', 'error');
        }
      }
      await loadIncidentsFromAPI();
    } catch (err) {
      window.showToast('Communication error: ' + err.message, 'error');
    }

    closeModal();
    window.dispatchEvent(new CustomEvent('incidents:changed'));
  }

  /* ── Global edit/delete (called from inline onclick) ── */
  function editIncident(id) {
    var inc = getIncidents().find(function (i) { return i.id === id; });
    if (inc) openModal(inc);
  }

  function deleteIncident(id) {
    var confirmModal = document.getElementById('confirm-modal');
    if (!confirmModal) return;
    confirmModal.classList.add('open');
    var actionBtn = document.getElementById('confirm-action-btn');
    if (actionBtn) {
      actionBtn.onclick = async function () {
        var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
          ? window.NAY.auth.authFetch
          : fetch;
        try {
          var res = await fetchFn('/api/incidents/' + id, { method: 'DELETE' });
          if (res.ok) {
            window.showToast('Incident deleted from database', 'info');
          } else {
            var data = await res.json().catch(function () { return {}; });
            window.showToast(data.error || 'Delete failed', 'error');
          }
          await loadIncidentsFromAPI();
        } catch (e) {
          window.showToast('Delete error: ' + e.message, 'error');
        }
        confirmModal.classList.remove('open');
        window.dispatchEvent(new CustomEvent('incidents:changed'));
      };
    }
  }

  /* ── Automated SOAR Containment Execution ── */
  async function triggerContain(id) {
    var inc = getIncidents().find(function (i) { return i.id === id; });
    if (!inc) return;

    var target = inc.sourceIp || '45.142.166.72';
    window.showToast('🛡️ Executing SOAR Playbook PB-FW01 on ' + target + '...', 'info', 2000);

    try {
      var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
        ? window.NAY.auth.authFetch
        : fetch;
      var res = await fetchFn('/api/soar/contain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'block_ip', target: target, incidentId: id })
      });
      var data = await res.json().catch(function () { return {}; });
      if (res.ok) {
        inc.status = 'contained';
        saveIncidents(getIncidents().map(function (i) { return i.id === id ? inc : i; }));
        renderIncidents();
        window.showToast('✅ ' + (data.message || 'Containment executed successfully'), 'success', 5000);
        window.dispatchEvent(new CustomEvent('incidents:changed'));
      } else {
        var msg = data.error || ('Server returned HTTP ' + res.status);
        if (res.status === 403) {
          window.showToast('⛔ SOAR Forbidden: ' + msg, 'error', 5000);
        } else if (res.status === 401) {
          window.showToast('🔒 Authentication required: Please log in with SOC Manager privileges.', 'error', 5000);
        } else {
          window.showToast('SOAR action failed: ' + msg, 'error', 4000);
        }
      }
    } catch (e) {
      window.showToast('SOAR communication failed: ' + (e.message || 'Network error'), 'error', 4000);
    }
  }

  /* ── Init ── */
  function initIncidents() {
    renderIncidents();
    loadIncidentsFromAPI();

    window.addEventListener('sse:incident_created', loadIncidentsFromAPI);
    window.addEventListener('sse:incident_updated', loadIncidentsFromAPI);

    var createBtn = document.getElementById('create-incident-btn');
    if (createBtn) createBtn.onclick = function () { openModal(null); };

    var createFirstBtn = document.getElementById('create-first-incident-btn');
    if (createFirstBtn) createFirstBtn.onclick = function () { openModal(null); };

    var closeBtn   = document.getElementById('incident-modal-close');
    var cancelBtn  = document.getElementById('incident-modal-cancel');
    var form       = document.getElementById('incident-form');
    var confClose  = document.getElementById('confirm-modal-close');
    var confCancel = document.getElementById('confirm-cancel-btn');

    if (closeBtn)  closeBtn.onclick   = closeModal;
    if (cancelBtn) cancelBtn.onclick  = closeModal;
    if (form)      form.onsubmit      = handleSubmit;
    if (confClose) confClose.onclick  = function () { document.getElementById('confirm-modal').classList.remove('open'); };
    if (confCancel) confCancel.onclick = function () { document.getElementById('confirm-modal').classList.remove('open'); };

    document.querySelectorAll('[data-inc-filter]').forEach(function (chip) {
      chip.addEventListener('click', function () {
        document.querySelectorAll('[data-inc-filter]').forEach(function (c) { c.classList.remove('active'); });
        chip.classList.add('active');
        incidentFilter = chip.dataset.incFilter;
        renderIncidents();
      });
    });

    var searchEl = document.getElementById('inc-search');
    if (searchEl) searchEl.oninput = function (e) { incidentSearch = e.target.value; renderIncidents(); };
  }

  /* ── Module activation ── */
  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'incidents') initIncidents();
  });

  /* ── Public API ── */
  window.NAY.incidents = { getIncidents: getIncidents, initIncidents: initIncidents, editIncident: editIncident, deleteIncident: deleteIncident, triggerContain: triggerContain };
})();
