/**
 * assets-module.js — Asset Visibility (No ES Modules)
 * Exposes: window.NAY.assets
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var ASSETS_KEY = 'nay_assets';
  var assetCache = [];

  function getLocalFallback() {
    try {
      var raw = localStorage.getItem(ASSETS_KEY);
      if (!raw) return [];
      return JSON.parse(raw);
    } catch {
      return [];
    }
  }

  function getAssets() {
    return assetCache.length > 0 ? assetCache : getLocalFallback();
  }

  function saveAssets(a) {
    assetCache = a;
    try { localStorage.setItem(ASSETS_KEY, JSON.stringify(a)); } catch (_) {}
    window.dispatchEvent(new CustomEvent('assets:changed'));
  }

  async function loadAssetsFromAPI() {
    try {
      var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
        ? window.NAY.auth.authFetch
        : fetch;
      var res = await fetchFn('/api/assets');
      if (res.ok) {
        var data = await res.json();
        if (data && Array.isArray(data.assets)) {
          assetCache = data.assets;
          saveAssets(assetCache);
          renderAssets();
        }
      }
    } catch (_) {
      renderAssets();
    }
  }

  function escHtml(str) { var d = document.createElement('div'); d.textContent = String(str||''); return d.innerHTML; }
  function formatDate(iso) {
    if (!iso) return '—';
    return new Date(iso).toLocaleString('en-IN',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',hour12:false});
  }

  /* ── Risk score calculated logically from linked incidents & asset state ── */
  function calcRisk(asset) {
    if (!asset) return 0;
    var target = typeof asset === 'string' ? getAssets().find(function (a) { return a.id === asset; }) : asset;
    if (!target) return 0;

    var incidents = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
    var aName = (target.name || '').toLowerCase();
    var aIp   = (target.ip || '').toLowerCase();
    var aId   = (target.id || '').toLowerCase();
    var suf   = aId.slice(-6);

    var linked = incidents.filter(function (i) {
      if (i.status === 'resolved' || i.status === 'closed') return false;
      var text = ((i.title || '') + ' ' + (i.description || '')).toLowerCase();
      return (aIp && text.includes(aIp)) ||
             (aName && text.includes(aName)) ||
             (suf && text.includes(suf)) ||
             (i.assetId && i.assetId === target.id);
    });

    var score = 0;
    linked.forEach(function (i) {
      score += ({ critical: 40, high: 25, medium: 10, low: 5 }[i.severity] || 5);
    });

    if (target.status === 'warning') score += 15;
    else if (target.status === 'offline') score += 10;

    return Math.min(100, Math.max(0, score));
  }

  function riskColor(score) {
    if (score >= 70) return 'var(--red)';
    if (score >= 40) return 'var(--orange)';
    if (score >= 15) return 'var(--yellow)';
    return 'var(--green)';
  }

  /* ── State ── */
  var assetFilter = 'all';
  var assetSearch = '';
  var editingId   = null;

  var TYPE_ICONS = { server:'🖥️', endpoint:'💻', network:'🌐', cloud:'☁️', iot:'📡', other:'📦' };
  var STATUS_MAP = { online:'dot-green', offline:'dot-muted', maintenance:'dot-yellow', warning:'dot-red' };

  /* ── Render ── */
  function renderAssets() {
    var assets   = getAssets();
    var filtered = assets.filter(function (a) {
      var typeOk   = assetFilter === 'all' || a.type === assetFilter;
      var q        = assetSearch.toLowerCase();
      var searchOk = !q || a.name.toLowerCase().includes(q) || (a.ip||'').toLowerCase().includes(q) || a.type.toLowerCase().includes(q);
      return typeOk && searchOk;
    });

    var kpiTotal  = document.getElementById('ast-kpi-total');
    var kpiOnline = document.getElementById('ast-kpi-online');
    var kpiRisk   = document.getElementById('ast-kpi-risk');
    if (kpiTotal)  kpiTotal.textContent  = assets.length;
    if (kpiOnline) kpiOnline.textContent = assets.filter(function (a) { return a.status === 'online'; }).length;
    if (kpiRisk)   kpiRisk.textContent   = assets.filter(function (a) { return calcRisk(a) >= 40; }).length;

    var container = document.getElementById('assets-grid');
    var emptyEl   = document.getElementById('assets-empty');
    if (!container) return;

    if (assets.length === 0) { if (emptyEl) emptyEl.style.display = 'block'; container.innerHTML = ''; return; }
    if (emptyEl) emptyEl.style.display = 'none';

    if (filtered.length === 0) { container.innerHTML = '<div style="color:var(--text-muted);grid-column:1/-1;text-align:center;padding:2rem">No assets match filter</div>'; return; }

    container.innerHTML = filtered.map(function (a) {
      var risk = calcRisk(a);
      var issues = [];
      try { issues = typeof a.security_issues === 'string' ? JSON.parse(a.security_issues || '[]') : (a.security_issues || []); } catch (_) {}
      
      var statusColor = a.status === 'online' ? 'var(--green)' : (a.status === 'warning' ? 'var(--yellow)' : 'var(--red)');
      var latencyBadge = (a.last_latency_ms !== null && a.last_latency_ms !== undefined) ? (a.last_latency_ms + 'ms') : '—';
      var statusCodeBadge = a.last_status_code ? ('HTTP ' + a.last_status_code) : (a.status === 'critical' ? 'UNREACHABLE' : 'PENDING');
      var scoreVal = (a.security_score !== null && a.security_score !== undefined) ? a.security_score : (100 - risk);

      return '<div class="card asset-card" style="display:flex;flex-direction:column;justify-content:space-between;border-top:3px solid ' + statusColor + ';">' +
        '<div>' +
          '<div style="display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:var(--sp-3)">' +
            '<div style="display:flex;align-items:center;gap:var(--sp-3)">' +
              '<div style="width:40px;height:40px;border-radius:var(--r-md);background:var(--bg-elevated);border:1px solid var(--border);display:flex;align-items:center;justify-content:center;font-size:1.2rem">' + (TYPE_ICONS[a.type]||'🌐') + '</div>' +
              '<div>' +
                '<div style="font-weight:700;font-size:0.92rem;color:var(--text-primary)">' + escHtml(a.name) + '</div>' +
                '<div style="font-size:0.72rem;color:var(--text-muted);text-transform:capitalize">' + escHtml(a.environment || 'Production') + ' · ' + (a.type || 'web-app') + '</div>' +
              '</div>' +
            '</div>' +
            '<div style="display:flex;gap:4px">' +
              '<button class="btn btn-sm btn-secondary" onclick="window.NAY.assets.probeAsset(\'' + a.id + '\')" title="Run Live Security & Latency Audit" style="padding:4px 8px;font-size:0.72rem;">⚡ Audit</button>' +
              '<button class="btn btn-sm btn-ghost" onclick="window.NAY.assets.editAsset(\'' + a.id + '\')" title="Edit" style="padding:4px 6px;">✏️</button>' +
              '<button class="btn btn-sm btn-ghost" onclick="window.NAY.assets.deleteAsset(\'' + a.id + '\')" title="Delete" style="padding:4px 6px;color:var(--red);">🗑️</button>' +
            '</div>' +
          '</div>' +

          (a.url ? '<div style="font-family:var(--mono);font-size:0.75rem;margin-bottom:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;"><a href="' + escHtml(a.url) + '" target="_blank" rel="noopener" style="color:var(--cyan);text-decoration:none;">🔗 ' + escHtml(a.url) + '</a></div>' : '<div style="font-family:var(--mono);font-size:0.75rem;color:var(--text-secondary);margin-bottom:8px;">' + escHtml(a.ip || 'Internal IP') + '</div>') +

          '<div style="display:flex;align-items:center;justify-content:space-between;padding:8px 10px;background:var(--bg-surface);border-radius:var(--r-md);margin-bottom:10px;border:1px solid var(--border);">' +
            '<div style="display:flex;align-items:center;gap:6px;">' +
              '<span class="dot ' + (STATUS_MAP[a.status]||'dot-muted') + '"></span>' +
              '<span style="font-size:0.78rem;font-weight:600;color:' + statusColor + ';text-transform:uppercase;">' + escHtml(statusCodeBadge) + '</span>' +
            '</div>' +
            '<div style="font-family:var(--mono);font-size:0.75rem;color:var(--text-secondary);">Latency: <strong style="color:var(--text-primary)">' + latencyBadge + '</strong></div>' +
          '</div>' +

          '<div>' +
            '<div style="display:flex;justify-content:space-between;margin-bottom:4px">' +
              '<span style="font-size:0.72rem;color:var(--text-muted)">Security Posture Score</span>' +
              '<span style="font-size:0.75rem;color:' + (scoreVal >= 75 ? 'var(--green)' : (scoreVal >= 50 ? 'var(--yellow)' : 'var(--red)')) + ';font-weight:700">' + scoreVal + '/100</span>' +
            '</div>' +
            '<div style="height:4px;background:var(--bg-elevated);border-radius:var(--r-full);overflow:hidden">' +
              '<div style="height:100%;width:' + scoreVal + '%;background:' + (scoreVal >= 75 ? 'var(--green)' : (scoreVal >= 50 ? 'var(--yellow)' : 'var(--red)')) + ';border-radius:var(--r-full);"></div>' +
            '</div>' +
          '</div>' +

          (issues.length > 0 ? '<div style="font-size:0.7rem;color:var(--yellow);margin-top:8px;line-height:1.3;">⚠️ ' + escHtml(issues[0]) + (issues.length > 1 ? ' (+' + (issues.length - 1) + ' more)' : '') + '</div>' : '') +
        '</div>' +

        '<div style="font-size:0.68rem;color:var(--text-muted);margin-top:12px;display:flex;justify-content:space-between;border-top:1px solid var(--border);padding-top:6px;">' +
          '<span>Checked ' + (a.last_checked_at ? formatDate(a.last_checked_at) : 'Just now') + '</span>' +
          '<span>Tier: ' + escHtml(a.criticality || 'Normal') + '</span>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  /* ── Modal ── */
  function openAssetModal(asset) {
    editingId  = asset ? asset.id : null;
    var overlay = document.getElementById('asset-modal');
    var form    = document.getElementById('asset-form');
    var titleEl = document.getElementById('asset-modal-title');
    var errEl   = document.getElementById('asset-err');
    if (!overlay || !form) return;
    if (titleEl) titleEl.textContent = asset ? 'Edit Monitored System' : 'Connect Target Website / Application';
    form.reset();
    if (errEl) errEl.textContent = '';
    if (asset) {
      if (form.elements['asset-name']) form.elements['asset-name'].value = asset.name || '';
      if (form.elements['asset-url']) form.elements['asset-url'].value = asset.url || '';
      if (form.elements['asset-ip']) form.elements['asset-ip'].value = asset.ip || '';
      if (form.elements['asset-type']) form.elements['asset-type'].value = asset.type || 'web-app';
      if (form.elements['asset-env']) form.elements['asset-env'].value = asset.environment || 'Production';
      if (form.elements['asset-crit']) form.elements['asset-crit'].value = asset.criticality || 'high';
      if (form.elements['asset-notes']) form.elements['asset-notes'].value = asset.notes || '';
    }
    overlay.classList.add('open');
    setTimeout(function () { var el = form.elements['asset-name']; if (el) el.focus(); }, 50);
  }

  function closeAssetModal() {
    var overlay = document.getElementById('asset-modal');
    if (overlay) overlay.classList.remove('open');
    editingId = null;
  }

  async function handleAssetSubmit(e) {
    e.preventDefault();
    var form   = e.target;
    var errEl  = document.getElementById('asset-err');
    var name   = form.elements['asset-name'].value.trim();
    var url    = form.elements['asset-url'] ? form.elements['asset-url'].value.trim() : '';
    var ip     = form.elements['asset-ip'] ? form.elements['asset-ip'].value.trim() : '';

    if (!name) { if (errEl) errEl.textContent = 'Application / system name is required.'; return; }
    if (!url && !ip) { if (errEl) errEl.textContent = 'Target URL or IP endpoint is required.'; return; }

    var payload = {
      name: name,
      url: url,
      ip: ip,
      type: form.elements['asset-type'] ? form.elements['asset-type'].value : 'web-app',
      environment: form.elements['asset-env'] ? form.elements['asset-env'].value : 'Production',
      criticality: form.elements['asset-crit'] ? form.elements['asset-crit'].value : 'high',
      notes: form.elements['asset-notes'] ? form.elements['asset-notes'].value.trim() : ''
    };

    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;

    var saveBtn = document.getElementById('btn-save-asset');
    if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = 'Connecting & Probing...'; }

    try {
      if (editingId) {
        var res = await fetchFn('/api/assets/' + editingId, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (res.ok) {
          window.showToast('System configuration updated.', 'success');
        } else {
          var errData = await res.json().catch(function () { return {}; });
          window.showToast(errData.error || 'Update failed', 'error');
        }
      } else {
        var res = await fetchFn('/api/systems/connect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        var data = await res.json().catch(function () { return {}; });
        if (res.ok) {
          window.showToast('Application successfully connected and initial probe executed!', 'success');
        } else {
          window.showToast(data.error || 'Connection failed', 'error');
        }
      }
      await loadAssetsFromAPI();
      closeAssetModal();
    } catch (err) {
      window.showToast('Communication error: ' + err.message, 'error');
    } finally {
      if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = 'Connect & Probe Now'; }
    }
  }

  /* ── Live On-Demand Probe ── */
  async function probeAsset(id) {
    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;
    try {
      window.showToast('Executing live security & SLA audit...', 'info');
      var res = await fetchFn('/api/assets/' + id + '/probe', { method: 'POST' });
      var data = await res.json().catch(function () { return {}; });
      if (res.ok) {
        var p = data.probe || {};
        window.showToast('Audit complete: Score ' + (p.securityScore || 100) + '/100 (' + (p.latencyMs || 0) + 'ms)', p.status === 'critical' ? 'error' : 'success');
        await loadAssetsFromAPI();
      } else {
        window.showToast(data.error || 'Probe failed', 'error');
      }
    } catch (err) {
      window.showToast('Probe error: ' + err.message, 'error');
    }
  }

  /* ── Global API (called from inline onclick) ── */
  function editAsset(id) {
    var a = getAssets().find(function (a) { return a.id === id; });
    if (a) openAssetModal(a);
  }

  function deleteAsset(id) {
    var overlay = document.getElementById('asset-confirm-modal');
    if (!overlay) return;
    overlay.classList.add('open');
    var btn = document.getElementById('asset-confirm-btn');
    if (btn) {
      btn.onclick = async function () {
        var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
          ? window.NAY.auth.authFetch
          : fetch;
        try {
          var res = await fetchFn('/api/assets/' + id, { method: 'DELETE' });
          if (res.ok) {
            window.showToast('Asset removed from database', 'info');
          } else {
            var data = await res.json().catch(function () { return {}; });
            window.showToast(data.error || 'Delete failed', 'error');
          }
          await loadAssetsFromAPI();
        } catch (e) {
          window.showToast('Delete error: ' + e.message, 'error');
        }
        overlay.classList.remove('open');
      };
    }
  }

  /* ── Init ── */
  function initAssets() {
    renderAssets();
    loadAssetsFromAPI();

    window.addEventListener('sse:asset_created', loadAssetsFromAPI);
    window.addEventListener('sse:asset_updated', loadAssetsFromAPI);

    var addBtn  = document.getElementById('add-asset-btn');
    var closeBtn = document.getElementById('asset-modal-close');
    var cancelBtn = document.getElementById('asset-modal-cancel');
    var form    = document.getElementById('asset-form');
    var confClose  = document.getElementById('asset-confirm-close');
    var confCancel = document.getElementById('asset-confirm-cancel');

    if (addBtn)    addBtn.onclick    = function () { openAssetModal(null); };
    if (closeBtn)  closeBtn.onclick  = closeAssetModal;
    if (cancelBtn) cancelBtn.onclick = closeAssetModal;
    if (form)      form.onsubmit     = handleAssetSubmit;
    if (confClose)  confClose.onclick  = function () { document.getElementById('asset-confirm-modal').classList.remove('open'); };
    if (confCancel) confCancel.onclick = function () { document.getElementById('asset-confirm-modal').classList.remove('open'); };

    document.querySelectorAll('[data-ast-filter]').forEach(function (chip) {
      chip.onclick = function () {
        document.querySelectorAll('[data-ast-filter]').forEach(function (c) { c.classList.remove('active'); });
        chip.classList.add('active');
        assetFilter = chip.dataset.astFilter;
        renderAssets();
      };
    });

    var searchEl = document.getElementById('ast-search');
    if (searchEl) searchEl.oninput = function (e) { assetSearch = e.target.value; renderAssets(); };

    window.addEventListener('incidents:changed', renderAssets);
  }

  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'assets') initAssets();
  });

  async function getAssetRisk(assetId) {
    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;
    var res = await fetchFn('/api/assets/' + encodeURIComponent(assetId) + '/risk');
    return res.json();
  }

  async function recalculateRisk(assetId) {
    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;
    var res = await fetchFn('/api/assets/' + encodeURIComponent(assetId) + '/risk/recalculate', { method: 'POST' });
    return res.json();
  }

  async function listVulnerabilities(filters) {
    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;
    var res = await fetchFn('/api/vulnerabilities');
    return res.json();
  }

  async function updateVulnStatus(assetId, vulnId, status, notes) {
    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;
    var res = await fetchFn('/api/vulnerabilities/' + encodeURIComponent(vulnId) + '/status', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ asset_id: assetId, status: status, notes: notes })
    });
    return res.json();
  }

  window.NAY.assets = {
    initAssets: initAssets,
    openConnectModal: function () { openAssetModal(null); },
    probeAsset: probeAsset,
    editAsset: editAsset,
    deleteAsset: deleteAsset,
    getAssetRisk: getAssetRisk,
    recalculateRisk: recalculateRisk,
    listVulnerabilities: listVulnerabilities,
    updateVulnStatus: updateVulnStatus
  };
})();
