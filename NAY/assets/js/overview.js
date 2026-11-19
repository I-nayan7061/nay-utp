/**
 * overview.js — Dashboard Overview (No ES Modules)
 * Depends on: incidents.js (window.NAY.incidents), Chart.js (CDN global)
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var charts = {};

  function escHtml(str) { var d = document.createElement('div'); d.textContent = String(str || ''); return d.innerHTML; }
  function formatDate(iso) {
    if (!iso) return '—';
    return new Date(iso).toLocaleString('en-IN', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  }

  function destroyAll() {
    Object.values(charts).forEach(function (c) { if (c) c.destroy(); });
    charts = {};
  }

  function getStoredFeed() {
    if (window.NAY && window.NAY.threatFeed && typeof window.NAY.threatFeed.getFeed === 'function') {
      return window.NAY.threatFeed.getFeed();
    }
    try { return JSON.parse(localStorage.getItem('nay_threat_feed') || '[]'); } catch (e) { return []; }
  }

  function getStoredAssets() {
    if (window.NAY && window.NAY.assets && typeof window.NAY.assets.getAssets === 'function') {
      return window.NAY.assets.getAssets();
    }
    try { return JSON.parse(localStorage.getItem('nay_assets') || '[]'); } catch (e) { return []; }
  }

  /* ── Activity Chart ── */
  function initActivityChart() {
    var ctx = document.getElementById('chart-activity');
    if (!ctx || !window.Chart) return;
    if (charts.activity) { charts.activity.destroy(); }

    var labels = [];
    var dayBuckets = [];
    var now = new Date();
    for (var i = 6; i >= 0; i--) {
      var d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
      labels.push(d.toLocaleDateString('en-IN', { weekday: 'short', month: 'short', day: 'numeric' }));
      dayBuckets.push(d);
    }

    var incidents = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
    var feed = getStoredFeed();

    // Group genuine platform telemetry by 24h day buckets
    var threatData = dayBuckets.map(function (bDate) {
      var start = new Date(bDate.getFullYear(), bDate.getMonth(), bDate.getDate(), 0, 0, 0, 0).getTime();
      var end = new Date(bDate.getFullYear(), bDate.getMonth(), bDate.getDate(), 23, 59, 59, 999).getTime();
      return feed.filter(function (t) {
        var tTime = new Date(t.timestamp).getTime();
        return tTime >= start && tTime <= end;
      }).length;
    });

    var incidentData = dayBuckets.map(function (bDate) {
      var start = new Date(bDate.getFullYear(), bDate.getMonth(), bDate.getDate(), 0, 0, 0, 0).getTime();
      var end = new Date(bDate.getFullYear(), bDate.getMonth(), bDate.getDate(), 23, 59, 59, 999).getTime();
      return incidents.filter(function (inc) {
        var iTime = new Date(inc.createdAt).getTime();
        return iTime >= start && iTime <= end;
      }).length;
    });

    var blockedData = dayBuckets.map(function (bDate) {
      var start = new Date(bDate.getFullYear(), bDate.getMonth(), bDate.getDate(), 0, 0, 0, 0).getTime();
      var end = new Date(bDate.getFullYear(), bDate.getMonth(), bDate.getDate(), 23, 59, 59, 999).getTime();
      var feedBlocked = feed.filter(function (t) {
        var tTime = new Date(t.timestamp).getTime();
        return (t.status === 'Contained' || t.status === 'Blocked') && tTime >= start && tTime <= end;
      }).length;
      var incResolved = incidents.filter(function (inc) {
        var iTime = new Date(inc.createdAt).getTime();
        return (inc.status === 'resolved' || inc.status === 'contained') && iTime >= start && iTime <= end;
      }).length;
      return feedBlocked + incResolved;
    });

    charts.activity = new Chart(ctx, {
      type: 'line',
      data: {
        labels: labels,
        datasets: [
          { label: 'Threats Detected', data: threatData, borderColor: '#00d4ff', backgroundColor: 'rgba(0,212,255,0.08)', tension: 0.35, fill: true, pointRadius: 4, pointBackgroundColor: '#00d4ff' },
          { label: 'Incidents Opened', data: incidentData, borderColor: '#ff3c5a', backgroundColor: 'rgba(255,60,90,0.06)', tension: 0.35, fill: true, pointRadius: 4, pointBackgroundColor: '#ff3c5a' },
          { label: 'Blocked / Contained', data: blockedData, borderColor: '#00ff9d', backgroundColor: 'rgba(0,255,157,0.05)', tension: 0.35, fill: true, pointRadius: 4, pointBackgroundColor: '#00ff9d' },
        ],
      },
      options: {
        responsive: true, maintainAspectRatio: false, animation: { duration: 600 },
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: { position: 'top', labels: { color: '#dde6f0', font: { family: 'Inter', size: 12 }, boxWidth: 10, usePointStyle: true } },
          tooltip: { backgroundColor: '#0d1224', borderColor: 'rgba(0,212,255,0.18)', borderWidth: 1, titleColor: '#dde6f0', bodyColor: '#8fa3be' },
        },
        scales: {
          x: { grid: { color: 'rgba(0,212,255,0.06)' }, ticks: { color: '#445570', font: { size: 11 } } },
          y: { grid: { color: 'rgba(0,212,255,0.06)' }, ticks: { color: '#445570', precision: 0 }, beginAtZero: true },
        },
      },
    });
  }

  /* ── Severity Donut ── */
  function initSeverityDonut() {
    var ctx = document.getElementById('chart-severity');
    if (!ctx || !window.Chart) return;
    if (charts.severity) { charts.severity.destroy(); }

    var incidents = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
    var counts = ['critical','high','medium','low'].map(function (s) {
      return incidents.filter(function (i) { return (i.severity || '').toLowerCase() === s; }).length;
    });

    var total = counts.reduce(function (a, b) { return a + b; }, 0);
    // If no incidents, check threat feed severities so chart is informative and consistent
    if (total === 0) {
      var feed = getStoredFeed();
      counts = ['critical','high','medium','low'].map(function (s) {
        return feed.filter(function (t) { return (t.severity || '').toLowerCase() === s; }).length;
      });
      total = counts.reduce(function (a, b) { return a + b; }, 0);
    }

    var displayCounts = total > 0 ? counts : [0, 0, 0, 0];

    charts.severity = new Chart(ctx, {
      type: 'doughnut',
      data: {
        labels: ['Critical','High','Medium','Low'],
        datasets: [{
          data: displayCounts,
          backgroundColor: ['rgba(255,60,90,0.8)','rgba(255,124,42,0.8)','rgba(255,214,10,0.8)','rgba(0,255,157,0.8)'],
          borderColor: ['#ff3c5a','#ff7c2a','#ffd60a','#00ff9d'],
          borderWidth: 1.5, hoverOffset: 6,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: '68%',
        plugins: {
          legend: { position: 'right', labels: { color: '#dde6f0', font: { family: 'Inter', size: 12 }, padding: 12, boxWidth: 12, usePointStyle: true } },
          tooltip: {
            backgroundColor: '#0d1224', borderColor: 'rgba(0,212,255,0.18)', borderWidth: 1, titleColor: '#dde6f0', bodyColor: '#8fa3be',
            callbacks: {
              label: function (item) {
                return ' ' + item.label + ': ' + item.raw + (total > 0 ? ' (' + Math.round((item.raw / total) * 100) + '%)' : '');
              }
            }
          },
        },
      },
    });
  }

  /* ── Recent Incidents ── */
  function renderRecentIncidents() {
    var tbody = document.getElementById('recent-incidents-tbody');
    if (!tbody) return;
    var incidents = (window.NAY.incidents ? window.NAY.incidents.getIncidents() : []).slice(0, 6);
    if (incidents.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:1.5rem">No incidents recorded. Go to Incidents to create or track your first case.</td></tr>';
      return;
    }
    var statusColor = function (s) { return { open:'var(--red)', investigating:'var(--yellow)', contained:'var(--cyan)', resolved:'var(--green)' }[s] || 'var(--text-secondary)'; };
    tbody.innerHTML = incidents.map(function (inc) {
      return '<tr>' +
        '<td><span class="text-mono" style="font-size:0.72rem;color:var(--text-muted)">#' + inc.id.slice(-6).toUpperCase() + '</span></td>' +
        '<td><span style="font-size:0.875rem;font-weight:500">' + escHtml(inc.title) + '</span></td>' +
        '<td><span class="badge badge-' + inc.severity + '">' + inc.severity + '</span></td>' +
        '<td><span style="font-size:0.82rem;color:' + statusColor(inc.status) + ';font-weight:600;text-transform:capitalize">' + inc.status + '</span></td>' +
        '<td><span style="font-size:0.75rem;color:var(--text-muted)">' + formatDate(inc.createdAt) + '</span></td>' +
        '</tr>';
    }).join('');
  }

  /* ── KPIs ── */
  function animateCount(el, target) {
    if (!el) return;
    target = target || 0;
    var start    = parseInt(el.textContent) || 0;
    if (start === target) { el.textContent = target; return; }
    var duration = 500;
    var step     = (target - start) / (duration / 16);
    var current  = start;
    var timer    = setInterval(function () {
      current += step;
      if ((step > 0 && current >= target) || (step < 0 && current <= target) || step === 0) {
        el.textContent = target; clearInterval(timer);
      } else { el.textContent = Math.round(current); }
    }, 16);
  }

  function renderKPIs() {
    var incidents = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
    var assets    = getStoredAssets();
    var feed      = getStoredFeed();

    // Logically accurate counters based directly on platform database
    var activeThreats = feed.filter(function (t) { return t.status === 'Active'; }).length;
    var openIncidents = incidents.filter(function (i) { return i.status === 'open' || i.status === 'investigating'; }).length;
    var totalAssets   = assets.length;

    var now = Date.now();
    var last24h = now - 24 * 3600000;
    var alertsToday = feed.filter(function (t) { return new Date(t.timestamp).getTime() >= last24h; }).length +
                      incidents.filter(function (i) { return new Date(i.createdAt).getTime() >= last24h; }).length;

    var kpis = {
      'ov-kpi-threats':   activeThreats,
      'ov-kpi-incidents': openIncidents,
      'ov-kpi-assets':    totalAssets,
      'ov-kpi-alerts':    alertsToday,
    };
    Object.keys(kpis).forEach(function (id) { animateCount(document.getElementById(id), kpis[id]); });
  }

  /* ── Init ── */
  function initOverview() {
    renderKPIs();
    initActivityChart();
    initSeverityDonut();
    renderRecentIncidents();

    var refreshOverview = function () {
      renderRecentIncidents();
      renderKPIs();
      initSeverityDonut();
      initActivityChart();
    };

    window.addEventListener('incidents:changed', refreshOverview);
    window.addEventListener('threatfeed:changed', refreshOverview);
    window.addEventListener('assets:changed', refreshOverview);
  }

  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'overview') { destroyAll(); initOverview(); }
  });

  window.NAY.overview = { initOverview: initOverview };
})();
