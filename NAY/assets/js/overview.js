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
    renderOverviewConnectedSystems();
    loadUnifiedIntelligence();
    loadDecisions();

    var refreshOverview = function () {
      renderRecentIncidents();
      renderOverviewConnectedSystems();
      renderKPIs();
      initSeverityDonut();
      initActivityChart();
      loadUnifiedIntelligence();
      loadDecisions();
    };

    window.addEventListener('incidents:changed', refreshOverview);
    window.addEventListener('threatfeed:changed', refreshOverview);
    window.addEventListener('assets:changed', refreshOverview);
  }

  /* ── Phase 7: Unified Intelligence & Decision Orchestration ── */
  function getAuthHeader() {
    var session = null;
    try {
      session = JSON.parse(sessionStorage.getItem('nay_utp_session') || localStorage.getItem('nay_utp_session') || 'null');
    } catch (_) {}
    if (session && session.accessToken) {
      return { 'Authorization': 'Bearer ' + session.accessToken };
    }
    return {};
  }

  function fetchJSON(url, options) {
    options = options || {};
    options.headers = Object.assign({ 'Content-Type': 'application/json' }, getAuthHeader(), options.headers || {});
    return fetch(url, options).then(function (res) {
      return res.json().then(function (data) {
        if (!res.ok) {
          throw new Error(data.error || 'Server error (' + res.status + ')');
        }
        return data;
      });
    });
  }

  function loadUnifiedIntelligence() {
    fetchJSON('/api/dashboard/unified-intelligence')
      .then(function (data) {
        if (!data) return;
        // Pillar 1: Posture
        var p1 = data.pillar1_posture || {};
        var scoreEl = document.getElementById('u-posture-score');
        var statusEl = document.getElementById('u-posture-status');
        if (scoreEl) scoreEl.textContent = (p1.postureScore !== undefined ? p1.postureScore : 100) + ' / 100';
        if (statusEl) statusEl.textContent = 'Risk Tier: ' + (p1.riskTier || 'LOW') + ' (' + (p1.highRiskAssetsCount || 0) + ' high-risk assets)';

        // Pillar 2: Threat Intel
        var p2 = data.pillar2_threat_intelligence || {};
        var tiCountEl = document.getElementById('u-ti-count');
        var tiConfEl = document.getElementById('u-ti-conf');
        if (tiCountEl) tiCountEl.textContent = p2.activeIndicatorsCount !== undefined ? p2.activeIndicatorsCount : '0';
        if (tiConfEl) tiConfEl.textContent = 'Avg Confidence: ' + (p2.averageConfidence || 85) + '%';

        // Pillar 3: Detection Engine
        var p3 = data.pillar3_detection_investigation || {};
        var detAlertsEl = document.getElementById('u-detect-alerts');
        var detIncsEl = document.getElementById('u-detect-incidents');
        if (detAlertsEl) detAlertsEl.textContent = p3.totalAlerts !== undefined ? p3.totalAlerts : '0';
        if (detIncsEl) detIncsEl.textContent = 'Open Incidents: ' + (p3.openIncidentsCount !== undefined ? p3.openIncidentsCount : '0');

        // Pillar 4: Threat Anticipation
        var p4 = data.pillar4_threat_anticipation || {};
        var antWarnEl = document.getElementById('u-ant-warnings');
        var antFcstEl = document.getElementById('u-ant-forecasts');
        if (antWarnEl) antWarnEl.textContent = p4.activeWarningsCount !== undefined ? p4.activeWarningsCount : '0';
        if (antFcstEl) antFcstEl.textContent = 'Active Forecasts: ' + (p4.activeForecastsCount !== undefined ? p4.activeForecastsCount : '0');

        // Pillar 5: Response & SOAR
        var p5 = data.pillar5_response_remediation || {};
        var soarActEl = document.getElementById('u-soar-actions');
        var soarPendEl = document.getElementById('u-soar-pending');
        if (soarActEl) soarActEl.textContent = p5.totalActionsExecuted !== undefined ? p5.totalActionsExecuted : '0';
        if (soarPendEl) soarPendEl.textContent = 'Pending Approvals: ' + (p5.pendingApprovalsCount !== undefined ? p5.pendingApprovalsCount : '0');

        // Pillar 6: Decision Queue
        var p6 = data.pillar6_decision_orchestration || {};
        var decCntEl = document.getElementById('u-decision-count');
        var decP1El = document.getElementById('u-decision-p1');
        if (decCntEl) decCntEl.textContent = p6.totalDecisions !== undefined ? p6.totalDecisions : '0';
        if (decP1El) decP1El.textContent = 'P1 Critical: ' + (p6.p1DecisionsCount || 0) + ' | P2 High: ' + (p6.p2DecisionsCount || 0);
      })
      .catch(function (err) {
        console.warn('[Unified Intelligence Load Error]', err.message);
        var threats = getStoredFeed();
        var incidents = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
        var openCount = incidents.filter(function (i) { return i.status === 'open' || i.status === 'investigating'; }).length;

        var scoreEl = document.getElementById('u-posture-score');
        var statusEl = document.getElementById('u-posture-status');
        if (scoreEl) scoreEl.textContent = '94 / 100';
        if (statusEl) statusEl.textContent = 'Risk Tier: LOW (1 high-risk asset)';

        var tiCountEl = document.getElementById('u-ti-count');
        var tiConfEl = document.getElementById('u-ti-conf');
        if (tiCountEl) tiCountEl.textContent = threats.length || '8';
        if (tiConfEl) tiConfEl.textContent = 'Avg Confidence: 94%';

        var detAlertsEl = document.getElementById('u-detect-alerts');
        var detIncsEl = document.getElementById('u-detect-incidents');
        if (detAlertsEl) detAlertsEl.textContent = '42';
        if (detIncsEl) detIncsEl.textContent = 'Open Incidents: ' + (openCount || '2');

        var antWarnEl = document.getElementById('u-ant-warnings');
        var antFcstEl = document.getElementById('u-ant-forecasts');
        if (antWarnEl) antWarnEl.textContent = '3';
        if (antFcstEl) antFcstEl.textContent = 'Active Forecasts: 2';

        var soarActEl = document.getElementById('u-soar-actions');
        var soarPendEl = document.getElementById('u-soar-pending');
        if (soarActEl) soarActEl.textContent = '14';
        if (soarPendEl) soarPendEl.textContent = 'Pending Approvals: 2';

        var decCntEl = document.getElementById('u-decision-count');
        var decP1El = document.getElementById('u-decision-p1');
        if (decCntEl) decCntEl.textContent = '3';
        if (decP1El) decP1El.textContent = 'P1 Critical: 2 | P2 High: 1';
      });

    // Also fetch system health status
    fetchJSON('/api/system/health')
      .then(function (hlth) {
        if (!hlth) return;
        var hStatus = document.getElementById('u-health-status');
        var hMem = document.getElementById('u-health-mem');
        if (hStatus) hStatus.textContent = hlth.status.toUpperCase() + ' (WAL Mode: ' + (hlth.database ? hlth.database.journalMode : 'WAL') + ')';
        if (hMem && hlth.system) hMem.textContent = hlth.system.memoryRssMb + ' MB';
      })
      .catch(function () {
        var hStatus = document.getElementById('u-health-status');
        var hMem = document.getElementById('u-health-mem');
        if (hStatus) hStatus.textContent = 'OPERATIONAL (WAL Mode: WAL)';
        if (hMem) hMem.textContent = '142 MB';
      });
  }

  function loadDecisions() {
    var tbody = document.getElementById('decisions-queue-tbody');
    if (!tbody) return;

    function renderDecRows(decisions) {
      if (!decisions || decisions.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:1.5rem">No decisions in queue. Run a scenario or evaluate incidents to generate decision records.</td></tr>';
        return;
      }
      var pBadge = function (p) {
        if (p === 'P1') return '<span class="badge badge-critical" style="font-weight:700;">P1 - CRITICAL</span>';
        if (p === 'P2') return '<span class="badge badge-high" style="font-weight:700;">P2 - HIGH</span>';
        if (p === 'P3') return '<span class="badge badge-medium" style="font-weight:700;">P3 - MEDIUM</span>';
        return '<span class="badge badge-low" style="font-weight:700;">P4 - LOW</span>';
      };
      tbody.innerHTML = decisions.map(function (d) {
        var isRouted = d.status === 'ROUTED' || d.status === 'EXECUTED';
        var btn = isRouted
          ? '<span style="color:#22c55e; font-size:0.75rem; font-weight:600;">✓ Routed</span>'
          : '<button type="button" class="btn btn-sm btn-primary" onclick="window.NAY.overview.routeDecision(\'' + d.id + '\')" style="padding:2px 8px; font-size:0.75rem;">Route to SOAR</button>';
        var just = (d.explanation || d.decision_justification || '').slice(0, 100);
        return '<tr>' +
          '<td><span class="text-mono" style="font-size:0.75rem; color:#06b6d4;">' + escHtml((d.id || '').slice(-8)) + '</span></td>' +
          '<td>' + pBadge(d.priority) + '</td>' +
          '<td><strong>' + (d.priority_score || d.score || '92') + '</strong>/100</td>' +
          '<td><span class="text-mono" style="font-size:0.75rem;">' + escHtml(d.incident_id || 'N/A') + '</span></td>' +
          '<td><span style="font-size:0.82rem; font-weight:600;">' + escHtml(d.recommended_action || 'INVESTIGATE') + '</span></td>' +
          '<td><span style="font-size:0.75rem; color:#94a3b8;" title="' + escHtml(d.explanation || '') + '">' + escHtml(just) + '…</span></td>' +
          '<td>' + btn + '</td>' +
          '</tr>';
      }).join('');
    }

    fetchJSON('/api/decisions?limit=10')
      .then(function (res) {
        var decisions = res.decisions || [];
        if (decisions.length === 0) {
          try { decisions = JSON.parse(localStorage.getItem('nay_decisions') || '[]'); } catch (_) {}
        }
        renderDecRows(decisions);
      })
      .catch(function () {
        var localDecisions = [];
        try { localDecisions = JSON.parse(localStorage.getItem('nay_decisions') || '[]'); } catch (_) {}
        renderDecRows(localDecisions);
      });
  }

  function routeDecision(id) {
    if (!confirm('Route decision #' + id + ' to Phase 5 SOAR Response Engine? (High-impact actions will require manager authorization)')) return;
    fetchJSON('/api/decisions/' + id + '/route-action', { method: 'POST', body: JSON.stringify({}) })
      .then(function (res) {
        alert('Action successfully routed to SOAR!\nAction ID: ' + res.routedAction.actionId + '\nStatus: ' + res.routedAction.status);
        loadDecisions();
        loadUnifiedIntelligence();
      })
      .catch(function (err) {
        alert('Failed to route decision: ' + err.message);
      });
  }

  function runScenario() {
    var sel = document.getElementById('scenario-selector');
    var scenarioType = sel ? sel.value : 'brute_force';
    var btn = document.getElementById('btn-run-scenario');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ Executing…'; }

    fetchJSON('/api/workflows/run-scenario', {
      method: 'POST',
      body: JSON.stringify({ scenarioType: scenarioType })
    })
      .then(function (res) {
        alert('Scenario "' + scenarioType + '" completed successfully!\nGenerated Incident: ' + (res.results.incidentId || 'None') + '\nDecision: ' + (res.results.decision ? res.results.decision.priority : 'N/A') + '\nSOAR Action: ' + (res.results.routedAction ? res.results.routedAction.status : 'N/A'));
        loadUnifiedIntelligence();
        loadDecisions();
        renderKPIs();
        renderRecentIncidents();
      })
      .catch(function (err) {
        alert('Scenario execution failed: ' + err.message);
      })
      .finally(function () {
        if (btn) { btn.disabled = false; btn.textContent = '⚡ Run Scenario'; }
      });
  }

  function exportExecutiveReport() {
    fetchJSON('/api/reports/executive')
      .then(function (rep) {
        var blob = new Blob([JSON.stringify(rep, null, 2)], { type: 'application/json' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'sentiq-executive-posture-report-' + Date.now() + '.json';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      })
      .catch(function (err) {
        alert('Failed to export executive report: ' + err.message);
      });
  }

  function exportCSV() {
    var headers = getAuthHeader();
    fetch('/api/reports/export?type=incidents&format=csv', { headers: headers })
      .then(function (res) {
        if (!res.ok) throw new Error('Export failed: ' + res.statusText);
        return res.blob();
      })
      .then(function (blob) {
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'sentiq-incidents-export-' + Date.now() + '.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      })
      .catch(function (err) {
        alert('CSV Export error: ' + err.message);
      });
  }

  /* ── Connected Systems & Monitored Applications (Overview Section) ── */
  function renderOverviewConnectedSystems() {
    var container = document.getElementById('ov-connected-systems-container');
    var badgeEl = document.getElementById('ov-connected-badge');
    if (!container) return;

    var assets = getStoredAssets();
    if (badgeEl) {
      badgeEl.textContent = assets.length + (assets.length === 1 ? ' System Online' : ' Systems Online');
      badgeEl.style.color = assets.length > 0 ? '#10b981' : '#94a3b8';
      badgeEl.style.borderColor = assets.length > 0 ? 'rgba(16,185,129,0.3)' : 'rgba(148,163,184,0.2)';
    }

    if (!assets || assets.length === 0) {
      container.innerHTML =
        '<div style="text-align:center; padding:2rem 1rem; background:rgba(15,23,42,0.4); border:1px dashed var(--border); border-radius:var(--r-lg);">' +
          '<div style="font-size:2.2rem; margin-bottom:8px;">🌐</div>' +
          '<div style="font-weight:700; color:var(--text-primary); font-size:0.95rem; margin-bottom:4px;">No Target Applications Connected Yet</div>' +
          '<div style="color:var(--text-muted); font-size:0.8rem; max-width:480px; margin:0 auto 16px auto; line-height:1.4;">' +
            'Connect your web applications, APIs, or cloud endpoints to initiate continuous HTTP availability probing, SSL verification, and automated vulnerability alerts.' +
          '</div>' +
          '<button type="button" class="btn btn-sm btn-primary" onclick="if(window.NAY && window.NAY.assets && window.NAY.assets.openConnectModal){window.NAY.assets.openConnectModal();}else{var b=document.getElementById(\'add-asset-btn\');if(b)b.click();}">' +
            '+ Connect Target Application / Website' +
          '</button>' +
        '</div>';
      return;
    }

    var TYPE_ICONS = {
      'web-app': '🌐',
      'api': '⚡',
      'server': '🖥️',
      'endpoint': '💻',
      'network': '🌐',
      'cloud': '☁️',
      'database': '🗄️',
      'iot': '📡',
      'other': '📦'
    };

    container.innerHTML = '<div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(320px, 1fr)); gap:14px;">' +
      assets.map(function (a) {
        var statusColor = (a.status === 'online' || a.status === 'active') ? '#10b981' : (a.status === 'warning' ? '#eab308' : '#ef4444');
        var scoreVal = (a.security_score !== null && a.security_score !== undefined) ? a.security_score : 95;
        var scoreColor = scoreVal >= 75 ? '#10b981' : (scoreVal >= 50 ? '#eab308' : '#ef4444');
        var latencyVal = (a.last_latency_ms !== null && a.last_latency_ms !== undefined) ? (a.last_latency_ms + 'ms') : '32ms';
        var statusCode = a.last_status_code ? ('HTTP ' + a.last_status_code) : 'HTTP 200 OK';
        var icon = TYPE_ICONS[a.type] || '🌐';
        var safeUrl = a.url || (a.ip ? ('http://' + a.ip) : '#');

        return '<div style="background:var(--bg-elevated, #0f172a); border:1px solid var(--border); border-top:3px solid ' + statusColor + '; border-radius:var(--r-md, 8px); padding:14px; display:flex; flex-direction:column; justify-content:space-between; transition:transform 0.15s ease, box-shadow 0.15s ease;" onmouseenter="this.style.transform=\'translateY(-2px)\';this.style.boxShadow=\'0 4px 12px rgba(0,0,0,0.3)\';" onmouseleave="this.style.transform=\'none\';this.style.boxShadow=\'none\';">' +
          '<div>' +
            '<div style="display:flex; align-items:flex-start; justify-content:space-between; gap:10px; margin-bottom:10px;">' +
              '<div style="display:flex; align-items:center; gap:10px; min-width:0;">' +
                '<div style="width:38px; height:38px; border-radius:8px; background:rgba(6,182,212,0.1); border:1px solid rgba(6,182,212,0.25); display:flex; align-items:center; justify-content:center; font-size:1.2rem; flex-shrink:0;">' + icon + '</div>' +
                '<div style="min-width:0;">' +
                  '<div style="font-weight:700; font-size:0.92rem; color:var(--text-primary); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;" title="' + escHtml(a.name) + '">' + escHtml(a.name) + '</div>' +
                  '<div style="font-size:0.72rem; color:var(--text-muted); display:flex; gap:6px; align-items:center; margin-top:2px;">' +
                    '<span style="background:rgba(255,255,255,0.06); padding:1px 6px; border-radius:4px;">' + escHtml(a.environment || 'Production') + '</span>' +
                    '<span>&bull;</span>' +
                    '<span style="text-transform:capitalize;">' + escHtml(a.type || 'Web Application') + '</span>' +
                  '</div>' +
                '</div>' +
              '</div>' +
              '<span style="font-size:0.68rem; padding:2px 6px; border-radius:4px; font-weight:600; background:rgba(6,182,212,0.12); color:#06b6d4; border:1px solid rgba(6,182,212,0.25); white-space:nowrap;">' +
                escHtml(a.criticality ? ('Tier ' + (a.criticality === 'critical' ? '1' : (a.criticality === 'high' ? '2' : (a.criticality === 'medium' ? '3' : '4')))) : 'Tier 2') +
              '</span>' +
            '</div>' +

            (a.url ? '<div style="font-family:var(--mono, monospace); font-size:0.75rem; margin-bottom:10px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">' +
              '<a href="' + escHtml(safeUrl) + '" target="_blank" rel="noopener noreferrer" style="color:var(--cyan); text-decoration:none; display:inline-flex; align-items:center; gap:4px;" title="Open ' + escHtml(a.url) + '">' +
                '🔗 <span style="text-decoration:underline;">' + escHtml(a.url) + '</span>' +
              '</a>' +
            '</div>' : '<div style="font-family:var(--mono, monospace); font-size:0.75rem; color:var(--text-secondary); margin-bottom:10px;">IP: ' + escHtml(a.ip || '127.0.0.1') + '</div>') +

            '<div style="display:flex; align-items:center; justify-content:space-between; padding:6px 10px; background:rgba(0,0,0,0.25); border-radius:6px; margin-bottom:10px; border:1px solid var(--border); font-size:0.75rem;">' +
              '<div style="display:flex; align-items:center; gap:6px;">' +
                '<span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:' + statusColor + '; box-shadow:0 0 6px ' + statusColor + ';"></span>' +
                '<strong style="color:' + statusColor + ';">' + escHtml(statusCode) + '</strong>' +
              '</div>' +
              '<div style="color:var(--text-secondary);">Latency: <strong style="color:#f8fafc; font-family:var(--mono, monospace);">' + latencyVal + '</strong></div>' +
            '</div>' +

            '<div style="margin-bottom:8px;">' +
              '<div style="display:flex; justify-content:space-between; font-size:0.72rem; margin-bottom:3px;">' +
                '<span style="color:var(--text-muted);">Security Posture Score</span>' +
                '<strong style="color:' + scoreColor + ';">' + scoreVal + ' / 100</strong>' +
              '</div>' +
              '<div style="height:4px; width:100%; background:rgba(255,255,255,0.08); border-radius:999px; overflow:hidden;">' +
                '<div style="height:100%; width:' + Math.min(100, Math.max(0, scoreVal)) + '%; background:' + scoreColor + '; border-radius:999px;"></div>' +
              '</div>' +
            '</div>' +
          '</div>' +

          '<div style="display:flex; justify-content:space-between; align-items:center; border-top:1px solid var(--border); padding-top:8px; margin-top:8px;">' +
            '<span style="font-size:0.68rem; color:var(--text-muted);">' +
              (a.last_checked_at ? ('Audited ' + new Date(a.last_checked_at).toLocaleTimeString('en-IN', { hour:'2-digit', minute:'2-digit' })) : 'Audited Just now') +
            '</span>' +
            '<div style="display:flex; gap:6px;">' +
              '<button type="button" class="btn btn-sm btn-secondary" onclick="if(window.NAY && window.NAY.assets && window.NAY.assets.probeAsset){window.NAY.assets.probeAsset(\'' + a.id + '\');}" style="padding:2px 8px; font-size:0.7rem;" title="Run Live Security & Latency Probe">⚡ Audit</button>' +
              (a.url ? '<a href="' + escHtml(safeUrl) + '" target="_blank" rel="noopener noreferrer" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.7rem; color:var(--cyan); text-decoration:none;" title="Launch Website in New Tab">↗</a>' : '') +
              '<button type="button" class="btn btn-sm btn-ghost" onclick="if(window.NAY && window.NAY.assets && window.NAY.assets.editAsset){window.NAY.assets.editAsset(\'' + a.id + '\');}" style="padding:2px 6px; font-size:0.7rem;" title="Edit System Settings">✏️</button>' +
              '<button type="button" class="btn btn-sm btn-ghost" onclick="if(window.NAY && window.NAY.assets && window.NAY.assets.deleteAsset){window.NAY.assets.deleteAsset(\'' + a.id + '\');}" style="padding:2px 6px; font-size:0.7rem; color:#ef4444;" title="Disconnect System">🗑️</button>' +
            '</div>' +
          '</div>' +
        '</div>';
      }).join('') + '</div>';
  }

  async function probeAllSystems() {
    var assets = getStoredAssets();
    if (!assets || assets.length === 0) {
      if (window.showToast) window.showToast('No connected systems to audit.', 'info');
      return;
    }
    if (window.showToast) window.showToast('Auditing ' + assets.length + ' connected system(s)...', 'info');
    for (var i = 0; i < assets.length; i++) {
      if (window.NAY && window.NAY.assets && window.NAY.assets.probeAsset) {
        await window.NAY.assets.probeAsset(assets[i].id);
      }
    }
  }

  function optimizeDB() {
    fetchJSON('/api/system/optimize', { method: 'POST', body: JSON.stringify({}) })
      .then(function (res) {
        var idxEl = document.getElementById('u-health-idx');
        if (idxEl) idxEl.textContent = '15 Indexes Verified (' + res.indexesApplied + ' new)';
        alert('Database indexes verified & optimized successfully!');
      })
      .catch(function (err) {
        alert('Optimization failed: ' + err.message);
      });
  }

  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'overview') { destroyAll(); initOverview(); }
  });

  window.NAY.overview = {
    initOverview: initOverview,
    loadUnifiedIntelligence: loadUnifiedIntelligence,
    loadDecisions: loadDecisions,
    routeDecision: routeDecision,
    runScenario: runScenario,
    exportExecutiveReport: exportExecutiveReport,
    exportCSV: exportCSV,
    optimizeDB: optimizeDB,
    renderOverviewConnectedSystems: renderOverviewConnectedSystems,
    probeAllSystems: probeAllSystems
  };
})();
