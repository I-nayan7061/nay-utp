/**
 * detection.js — Detection Engine (No ES Modules)
 * Depends on: Chart.js (CDN global)
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var charts = {};
  var RULES_KEY = 'nay_detection_rules';

  function escHtml(str) { var d = document.createElement('div'); d.textContent = String(str||''); return d.innerHTML; }
  function getFeed() {
    try { return JSON.parse(localStorage.getItem('nay_threat_feed') || '[]'); } catch (e) { return []; }
  }

  function getIncidents() {
    return window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
  }

  function getAssets() {
    try { return JSON.parse(localStorage.getItem('nay_assets') || '[]'); } catch (e) { return []; }
  }

  var DEFAULT_RULES = [
    { id: 'rule-1', name: 'SSH Brute Force Detection', condition: 'failed_attempts > 5 within 60s', severity: 'high', createdAt: '2026-01-01T00:00:00.000Z' },
    { id: 'rule-2', name: 'C2 Beaconing Beacon Traffic', condition: 'outbound_interval == regular && port in [4444, 8080, 8443]', severity: 'critical', createdAt: '2026-01-01T00:00:00.000Z' },
    { id: 'rule-3', name: 'SQL Injection Signature', condition: 'payload matches /(?i)(union.*select|exec.*xp_)/', severity: 'high', createdAt: '2026-01-01T00:00:00.000Z' },
    { id: 'rule-4', name: 'Internal Port Scanning Sweep', condition: 'distinct_dest_ports > 25 within 10s', severity: 'medium', createdAt: '2026-01-01T00:00:00.000Z' }
  ];

  var ruleCache = [];

  function getLocalFallback() {
    try {
      var raw = localStorage.getItem(RULES_KEY);
      if (!raw) return DEFAULT_RULES.slice();
      return JSON.parse(raw);
    } catch {
      return DEFAULT_RULES.slice();
    }
  }

  function getRules() {
    return ruleCache.length > 0 ? ruleCache : getLocalFallback();
  }

  function saveRules(r) {
    ruleCache = r;
    try { localStorage.setItem(RULES_KEY, JSON.stringify(r)); } catch (_) {}
  }

  async function loadRulesFromAPI() {
    try {
      var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
        ? window.NAY.auth.authFetch
        : fetch;
      var res = await fetchFn('/api/detection/rules');
      if (res.ok) {
        var data = await res.json();
        if (data && Array.isArray(data.rules)) {
          ruleCache = data.rules;
          saveRules(ruleCache);
          renderRules();
        }
      }
    } catch (_) {
      renderRules();
    }
  }

  /* ── Detection Timeline (Actual 24h Hourly Distribution) ── */
  function initTimeline() {
    var ctx = document.getElementById('chart-detection-timeline');
    if (!ctx || !window.Chart) return;
    if (charts.timeline) charts.timeline.destroy();

    var labels = [];
    var hourBuckets = [];
    var now = new Date();

    for (var i = 23; i >= 0; i--) {
      var d = new Date(now.getTime() - i * 3600000);
      labels.push(d.getHours() + ':00');
      hourBuckets.push(d);
    }

    var feed = getFeed();
    var incidents = getIncidents();

    var data = hourBuckets.map(function (bHour) {
      var start = new Date(bHour.getFullYear(), bHour.getMonth(), bHour.getDate(), bHour.getHours(), 0, 0).getTime();
      var end   = start + 3600000;
      var fCount = feed.filter(function (t) {
        var tTime = new Date(t.timestamp).getTime();
        return tTime >= start && tTime < end;
      }).length;
      var iCount = incidents.filter(function (inc) {
        var iTime = new Date(inc.createdAt).getTime();
        return iTime >= start && iTime < end;
      }).length;
      return fCount + iCount;
    });

    charts.timeline = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [{
          label: 'Detections/hr',
          data: data,
          backgroundColor: data.map(function (v) {
            return v >= 5 ? 'rgba(255,60,90,0.75)' : v >= 2 ? 'rgba(255,124,42,0.75)' : 'rgba(0,212,255,0.55)';
          }),
          borderRadius: 3,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0d1224', borderColor: 'rgba(0,212,255,0.18)', borderWidth: 1, titleColor: '#dde6f0', bodyColor: '#8fa3be',
            callbacks: {
              label: function (ctx) { return ' Detections: ' + ctx.raw; }
            }
          }
        },
        scales: {
          x: { grid: { display: false }, ticks: { color: '#445570', maxTicksLimit: 8, font: { size: 10 } } },
          y: { grid: { color: 'rgba(0,212,255,0.07)' }, ticks: { color: '#445570', precision: 0 }, beginAtZero: true },
        },
      },
    });
  }

  /* ── Anomaly Gauge (Computed Mathematically from Risk Surface) ── */
  function initAnomalyGauge() {
    var ctx = document.getElementById('chart-anomaly');
    if (!ctx || !window.Chart) return;
    if (charts.anomaly) charts.anomaly.destroy();

    var feed = getFeed();
    var incidents = getIncidents();
    var assets = getAssets();

    // Logical risk weight accumulation
    var score = 0;
    feed.forEach(function (t) {
      if (t.status === 'Active') {
        if (t.severity === 'critical') score += 20;
        else if (t.severity === 'high') score += 10;
        else if (t.severity === 'medium') score += 5;
        else score += 2;
      }
    });

    incidents.forEach(function (i) {
      if (i.status === 'open' || i.status === 'investigating') {
        if (i.severity === 'critical') score += 25;
        else if (i.severity === 'high') score += 12;
        else if (i.severity === 'medium') score += 6;
        else score += 2;
      }
    });

    assets.forEach(function (a) {
      if (a.status === 'warning') score += 10;
      else if (a.status === 'offline') score += 5;
    });

    // Score clamped logically to 0 - 100
    score = Math.min(100, Math.max(0, score));

    var el = document.getElementById('anomaly-score-val');
    if (el) el.textContent = score;

    charts.anomaly = new Chart(ctx, {
      type: 'doughnut',
      data: {
        datasets: [{
          data: [score, 100 - score],
          backgroundColor: [
            score >= 70 ? 'rgba(255,60,90,0.85)' : score >= 40 ? 'rgba(255,124,42,0.85)' : 'rgba(0,212,255,0.85)',
            'rgba(255,255,255,0.05)',
          ],
          borderWidth: 0, hoverOffset: 0,
        }],
      },
      options: {
        cutout: '75%', responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { enabled: false } },
        animation: { animateRotate: true, duration: 800 },
      },
    });
  }

  /* ── Categories (Actual Category Distribution) ── */
  function initCategories() {
    var ctx = document.getElementById('chart-categories');
    if (!ctx || !window.Chart) return;
    if (charts.cat) charts.cat.destroy();

    var cats = ['Malware','Phishing','Brute Force','DDoS','SQL Injection','Ransomware'];
    var feed = getFeed();
    var incidents = getIncidents();

    var data = cats.map(function (cat) {
      var cNorm = cat.toLowerCase();
      var feedCount = feed.filter(function (t) {
        return (t.type || '').toLowerCase().includes(cNorm);
      }).length;
      var incCount = incidents.filter(function (i) {
        return (i.category || '').toLowerCase().includes(cNorm);
      }).length;
      return feedCount + incCount;
    });

    charts.cat = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: cats,
        datasets: [{
          label: 'Detections',
          data: data,
          backgroundColor: ['rgba(255,60,90,0.75)','rgba(255,124,42,0.75)','rgba(255,214,10,0.75)','rgba(0,212,255,0.75)','rgba(155,89,255,0.75)','rgba(0,255,157,0.75)'],
          borderRadius: 4,
        }],
      },
      options: {
        indexAxis: 'y', responsive: true, maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0d1224', borderColor: 'rgba(0,212,255,0.18)', borderWidth: 1, titleColor: '#dde6f0', bodyColor: '#8fa3be',
            callbacks: {
              label: function (ctx) { return ' Detections: ' + ctx.raw; }
            }
          }
        },
        scales: {
          x: { grid: { color: 'rgba(0,212,255,0.07)' }, ticks: { color: '#445570', precision: 0 }, beginAtZero: true },
          y: { grid: { display: false }, ticks: { color: '#8fa3be', font: { size: 11 } } },
        },
      },
    });
  }

  /* ── KPIs (Computed from real events) ── */
  function renderKPIs() {
    var feed = getFeed();
    var incidents = getIncidents();

    var totalDetections = feed.length + incidents.length;
    var blocked = feed.filter(function (t) { return t.status === 'Contained' || t.status === 'Blocked'; }).length +
                  incidents.filter(function (i) { return i.status === 'contained' || i.status === 'resolved'; }).length;

    var now = Date.now();
    var last24h = now - 24 * 3600000;
    var newDetections = feed.filter(function (t) { return new Date(t.timestamp).getTime() >= last24h; }).length +
                        incidents.filter(function (i) { return new Date(i.createdAt).getTime() >= last24h; }).length;

    var falsePositives = incidents.filter(function (i) { return (i.status === 'closed' && (i.description || '').toLowerCase().includes('false positive')); }).length;

    var kpis = {
      'det-kpi-total':   totalDetections,
      'det-kpi-blocked': blocked,
      'det-kpi-fp':      falsePositives,
      'det-kpi-new':     newDetections,
    };
    Object.keys(kpis).forEach(function (id) {
      var el = document.getElementById(id);
      if (el) el.textContent = kpis[id];
    });
  }

  /* ── Rules ── */
  function renderRules() {
    var list = document.getElementById('rules-list');
    if (!list) return;
    var rules = getRules();

    if (rules.length === 0) {
      list.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:var(--sp-6);font-size:0.875rem">No rules yet. Add your first detection rule above.</div>';
      return;
    }

    list.innerHTML = rules.map(function (rule) {
      return '<div style="display:flex;align-items:center;justify-content:space-between;padding:var(--sp-3);background:var(--bg-secondary);border-radius:var(--r-md);border:1px solid var(--border);margin-bottom:var(--sp-2)">' +
        '<div style="flex:1">' +
        '<div style="font-size:0.82rem;font-weight:600">' + escHtml(rule.name) + '</div>' +
        '<div style="font-size:0.72rem;color:var(--text-muted);margin-top:2px;font-family:var(--mono)">' + escHtml(rule.condition) + '</div>' +
        '</div>' +
        '<div style="display:flex;align-items:center;gap:var(--sp-3);margin-left:var(--sp-3)">' +
        '<span class="badge badge-' + rule.severity + '">' + rule.severity + '</span>' +
        '<button class="btn btn-sm btn-danger" onclick="window.NAY.detection.deleteRule(\'' + rule.id + '\')" title="Delete rule" aria-label="Delete rule">🗑️</button>' +
        '</div>' +
        '</div>';
    }).join('');
  }

  async function addRule() {
    var nameEl = document.getElementById('rule-name-input');
    var condEl = document.getElementById('rule-cond-input');
    var sevEl  = document.getElementById('rule-sev-select');
    if (!nameEl || !condEl || !sevEl) return;

    var name = nameEl.value.trim();
    var cond = condEl.value.trim();
    if (!name) { window.showToast('Rule name is required', 'warning'); nameEl.focus(); return; }
    if (!cond) { window.showToast('Rule condition is required', 'warning'); condEl.focus(); return; }

    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;

    try {
      var res = await fetchFn('/api/detection/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: name, condition: cond, severity: sevEl.value })
      });
      if (res.ok) {
        window.showToast('Detection rule added to database', 'success');
      } else {
        var errData = await res.json().catch(function () { return {}; });
        window.showToast(errData.error || 'Failed to add rule', 'error');
      }
      await loadRulesFromAPI();
    } catch (e) {
      window.showToast('Error saving rule: ' + e.message, 'error');
    }

    nameEl.value = ''; condEl.value = '';
  }

  async function deleteRule(id) {
    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;
    try {
      var res = await fetchFn('/api/detection/rules/' + id, { method: 'DELETE' });
      if (res.ok) {
        window.showToast('Rule deleted from database', 'info');
      } else {
        var errData = await res.json().catch(function () { return {}; });
        window.showToast(errData.error || 'Delete failed', 'error');
      }
      await loadRulesFromAPI();
    } catch (e) {
      window.showToast('Delete error: ' + e.message, 'error');
    }
  }

  var alertsCache = [];

  async function loadAlerts() {
    var alertsListEl = document.getElementById('detection-alerts-list');
    if (!alertsListEl) return;

    try {
      var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
        ? window.NAY.auth.authFetch
        : fetch;
      var res = await fetchFn('/api/detection/alerts?limit=50');
      if (res.ok) {
        var data = await res.json();
        alertsCache = data.alerts || [];
        if (alertsCache.length === 0) {
          try { alertsCache = JSON.parse(localStorage.getItem('nay_detection_alerts') || '[]'); } catch (_) {}
        }
        renderAlerts();
        return;
      }
    } catch (_) {}

    try { alertsCache = JSON.parse(localStorage.getItem('nay_detection_alerts') || '[]'); } catch (_) {}
    renderAlerts();
  }

  function renderAlerts() {
    var list = document.getElementById('detection-alerts-list');
    if (!list) return;

    if (!alertsCache || alertsCache.length === 0) {
      list.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:var(--sp-6);font-size:0.875rem">No active alerts recorded. Telemetry stream is within normal operational parameters.</div>';
      return;
    }

    list.innerHTML = alertsCache.map(function (alert) {
      var sev = alert.severity || 'medium';
      var occ = alert.occurrence_count || 1;
      var recActions = alert.recommended_actions || [];
      var actionsHtml = recActions.length > 0
        ? '<div style="margin-top:6px;font-size:0.75rem;color:var(--text-primary)"><strong>Prescribed SOC Actions:</strong><ol style="margin:4px 0 0 16px;padding:0">' +
          recActions.map(function (a) { return '<li>' + escHtml(a) + '</li>'; }).join('') + '</ol></div>'
        : '';

      return '<div style="padding:var(--sp-3);background:var(--bg-secondary);border-radius:var(--r-md);border:1px solid var(--border);margin-bottom:var(--sp-2)">' +
        '<div style="display:flex;align-items:center;justify-content:space-between">' +
          '<div style="display:flex;align-items:center;gap:var(--sp-2)">' +
            '<span class="badge badge-' + sev + '">' + sev.toUpperCase() + '</span>' +
            '<span style="font-size:0.85rem;font-weight:600;color:var(--text-primary)">' + escHtml(alert.title) + '</span>' +
            (occ > 1 ? '<span style="font-size:0.7rem;background:rgba(255,255,255,0.08);padding:2px 6px;border-radius:4px;color:#00d4ff">Occurrences: ' + occ + '</span>' : '') +
          '</div>' +
          '<div style="display:flex;align-items:center;gap:var(--sp-2)">' +
            '<select class="form-input form-select" style="font-size:0.75rem;padding:2px 8px;height:auto;" onchange="window.NAY.detection.updateStatus(\'' + alert.id + '\', this.value)">' +
              ['new', 'acknowledged', 'investigating', 'escalated', 'closed', 'false_positive'].map(function (st) {
                return '<option value="' + st + '"' + (alert.status === st ? ' selected' : '') + '>' + st.toUpperCase() + '</option>';
              }).join('') +
            '</select>' +
          '</div>' +
        '</div>' +
        '<div style="margin-top:6px;font-size:0.78rem;color:var(--text-muted);line-height:1.4">' +
          escHtml(alert.detection_explanation || alert.details || 'Deterministic alert triggered.') +
        '</div>' +
        actionsHtml +
      '</div>';
    }).join('');
  }

  async function updateAlertStatus(alertId, newStatus) {
    var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
      ? window.NAY.auth.authFetch
      : fetch;

    try {
      var res = await fetchFn('/api/detection/alerts/' + alertId + '/status', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: newStatus })
      });
      if (res.ok) {
        if (window.showToast) window.showToast('Alert status updated to ' + newStatus, 'success');
        await loadAlerts();
      } else {
        var err = await res.json().catch(function () { return {}; });
        if (window.showToast) window.showToast(err.error || 'Failed to update alert status', 'error');
      }
    } catch (e) {
      if (window.showToast) window.showToast('Update error: ' + e.message, 'error');
    }
  }

  /* ── Init ── */
  function initDetection() {
    renderKPIs();
    initTimeline();
    initAnomalyGauge();
    initCategories();
    renderRules();
    loadRulesFromAPI();
    loadAlerts();

    var addBtn = document.getElementById('add-rule-btn');
    if (addBtn) addBtn.onclick = addRule;

    var refreshDetection = function () {
      renderKPIs();
      initAnomalyGauge();
      initCategories();
      initTimeline();
    };

    window.addEventListener('incidents:changed', refreshDetection);
    window.addEventListener('threatfeed:changed', refreshDetection);
    window.addEventListener('assets:changed', refreshDetection);
  }

  function destroyAll() {
    Object.values(charts).forEach(function (c) { if (c) c.destroy(); });
    charts = {};
  }

  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'detection') { destroyAll(); initDetection(); }
    else { destroyAll(); }
  });

  window.NAY.detection = {
    initDetection: initDetection,
    deleteRule: deleteRule,
    loadAlerts: loadAlerts,
    updateStatus: updateAlertStatus
  };
})();
