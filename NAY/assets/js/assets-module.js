/**
 * assets-module.js — Asset Visibility (No ES Modules)
 * Exposes: window.NAY.assets
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var ASSETS_KEY = 'nay_assets';

  var DEFAULT_ASSETS = [
    { id: 'asset-dc-01', name: 'AD-DC01 (Domain Controller)', ip: '10.0.1.10', type: 'server', status: 'online', notes: 'Primary Active Directory Domain Controller', createdAt: '2026-01-01T00:00:00.000Z' },
    { id: 'asset-web-01', name: 'PROD-WEB01 (Public Web App)', ip: '10.0.1.25', type: 'server', status: 'warning', notes: 'Customer-facing web portal behind reverse proxy', createdAt: '2026-01-01T00:00:00.000Z' },
    { id: 'asset-db-01', name: 'DB-PROD (PostgreSQL Cluster)', ip: '10.0.2.15', type: 'server', status: 'online', notes: 'Core database cluster with encrypted backups', createdAt: '2026-01-01T00:00:00.000Z' },
    { id: 'asset-fw-01', name: 'FW-EDGE-01 (Perimeter Firewall)', ip: '192.168.1.1', type: 'network', status: 'online', notes: 'Edge firewall and VPN termination appliance', createdAt: '2026-01-01T00:00:00.000Z' },
    { id: 'asset-ws-04', name: 'WS-SEC-04 (SOC Analyst Station)', ip: '10.0.5.42', type: 'endpoint', status: 'online', notes: 'Tier 2 SOC analyst workstation', createdAt: '2026-01-01T00:00:00.000Z' }
  ];

  var assetCache = [];

  function getLocalFallback() {
    try {
      var raw = localStorage.getItem(ASSETS_KEY);
      if (!raw) return DEFAULT_ASSETS.slice();
      return JSON.parse(raw);
    } catch {
      return DEFAULT_ASSETS.slice();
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
      return '<div class="card asset-card">' +
        '<div style="display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:var(--sp-4)">' +
        '<div style="display:flex;align-items:center;gap:var(--sp-3)">' +
        '<div style="width:44px;height:44px;border-radius:var(--r-lg);background:var(--bg-elevated);border:1px solid var(--border);display:flex;align-items:center;justify-content:center;font-size:1.3rem">' + (TYPE_ICONS[a.type]||'📦') + '</div>' +
        '<div><div style="font-weight:700;font-size:0.9rem">' + escHtml(a.name) + '</div><div style="font-size:0.72rem;color:var(--text-muted);text-transform:capitalize">' + a.type + '</div></div>' +
        '</div>' +
        '<div style="display:flex;gap:6px">' +
        '<button class="btn btn-sm btn-ghost" onclick="window.NAY.assets.editAsset(\'' + a.id + '\')" title="Edit">✏️</button>' +
        '<button class="btn btn-sm btn-danger" onclick="window.NAY.assets.deleteAsset(\'' + a.id + '\')" title="Delete">🗑️</button>' +
        '</div></div>' +
        '<div style="font-family:var(--mono);font-size:0.78rem;color:var(--text-secondary);margin-bottom:var(--sp-3)">' + escHtml(a.ip||'—') + '</div>' +
        '<div style="display:flex;align-items:center;gap:var(--sp-2);margin-bottom:var(--sp-4)">' +
        '<span class="dot ' + (STATUS_MAP[a.status]||'dot-muted') + '"></span>' +
        '<span style="font-size:0.78rem;color:var(--text-secondary);text-transform:capitalize">' + a.status + '</span>' +
        '</div>' +
        '<div><div style="display:flex;justify-content:space-between;margin-bottom:4px"><span style="font-size:0.72rem;color:var(--text-muted)">Risk Score</span><span style="font-size:0.72rem;color:' + riskColor(risk) + ';font-weight:600">' + risk + '</span></div>' +
        '<div style="height:4px;background:var(--bg-elevated);border-radius:var(--r-full);overflow:hidden"><div style="height:100%;width:' + risk + '%;background:' + riskColor(risk) + ';border-radius:var(--r-full);transition:width 0.5s ease"></div></div></div>' +
        '<div style="font-size:0.7rem;color:var(--text-muted);margin-top:var(--sp-3)">Added ' + formatDate(a.createdAt) + '</div>' +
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
    if (titleEl) titleEl.textContent = asset ? 'Edit Asset' : 'Add Asset';
    form.reset();
    if (errEl) errEl.textContent = '';
    if (asset) {
      form.elements['asset-name'].value   = asset.name;
      form.elements['asset-ip'].value     = asset.ip || '';
      form.elements['asset-type'].value   = asset.type;
      form.elements['asset-status'].value = asset.status;
      form.elements['asset-notes'].value  = asset.notes || '';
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
    var ip     = form.elements['asset-ip'].value.trim();
    if (!name) { if (errEl) errEl.textContent = 'Asset name is required.'; return; }
    if (ip && !/^(\d{1,3}\.){3}\d{1,3}$|^[a-zA-Z0-9\-.]+$/.test(ip)) { if (errEl) errEl.textContent = 'Enter a valid IP address or hostname.'; return; }

    var payload = {
      name: name,
      ip: ip,
      type: form.elements['asset-type'].value,
      status: form.elements['asset-status'].value,
      notes: form.elements['asset-notes'].value.trim()
    };

    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;

    try {
      if (editingId) {
        var res = await fetchFn('/api/assets/' + editingId, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (res.ok) {
          window.showToast('Asset updated in database', 'success');
        } else {
          var data = await res.json().catch(function () { return {}; });
          window.showToast(data.error || 'Update failed', 'error');
        }
      } else {
        var res = await fetchFn('/api/assets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (res.ok) {
          window.showToast('Asset created in database', 'success');
        } else {
          var data = await res.json().catch(function () { return {}; });
          window.showToast(data.error || 'Creation failed', 'error');
        }
      }
      await loadAssetsFromAPI();
    } catch (err) {
      window.showToast('Communication error: ' + err.message, 'error');
    }

    closeAssetModal();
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
    editAsset: editAsset,
    deleteAsset: deleteAsset,
    getAssetRisk: getAssetRisk,
    recalculateRisk: recalculateRisk,
    listVulnerabilities: listVulnerabilities,
    updateVulnStatus: updateVulnStatus
  };
})();
