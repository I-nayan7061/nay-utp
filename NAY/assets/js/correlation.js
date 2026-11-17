/**
 * correlation.js — Correlation Engine (No ES Modules)
 * Depends on: incidents.js (window.NAY.incidents), Chart.js with date adapter
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  var corrChart = null;

  function escHtml(str) { var d = document.createElement('div'); d.textContent = String(str||''); return d.innerHTML; }

  /* ── Build data ── */
  function buildData() {
    var incidents = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
    var points    = incidents.map(function (inc) {
      return { x: new Date(inc.createdAt).getTime(), y: ({critical:4,high:3,medium:2,low:1}[inc.severity]||1), inc: inc };
    });
    var sorted = incidents.slice().sort(function (a, b) { return new Date(a.createdAt) - new Date(b.createdAt); });
    var chains = [];
    for (var i = 0; i < sorted.length; i++) {
      var window1 = sorted.filter(function (inc, j) {
        return j >= i && Math.abs(new Date(inc.createdAt) - new Date(sorted[i].createdAt)) <= 3600000;
      });
      if (window1.length >= 3 && !chains.find(function (c) { return c[0].id === window1[0].id; })) chains.push(window1);
    }
    return { points: points, chains: chains, sorted: sorted };
  }

  /* ── Chart ── */
  function initChart() {
    if (corrChart) { corrChart.destroy(); corrChart = null; }
    var ctx = document.getElementById('chart-correlation');
    if (!ctx || !window.Chart) return;

    var data = buildData();
    var placeholder = document.getElementById('correlation-empty-placeholder');
    if (data.points.length === 0) {
      ctx.style.display = 'none';
      if (!placeholder) {
        placeholder = document.createElement('div');
        placeholder.id = 'correlation-empty-placeholder';
        placeholder.style.cssText = 'display:flex;flex-direction:column;align-items:center;justify-content:center;height:340px;color:var(--text-muted);gap:var(--sp-4)';
        placeholder.innerHTML = '<div style="font-size:2.5rem">🔗</div><div style="font-size:0.9rem;font-weight:600">No events to correlate yet</div><div style="font-size:0.82rem">Log incidents or threats to view the correlated attack timeline.</div>';
        ctx.parentElement.appendChild(placeholder);
      } else {
        placeholder.style.display = 'flex';
      }
      return;
    }

    if (placeholder) placeholder.style.display = 'none';
    ctx.style.display = 'block';

    var sevColors = {4:'#ff3c5a', 3:'#ff7c2a', 2:'#ffd60a', 1:'#00ff9d'};
    var mainData  = data.points.map(function (p, idx) {
      var offset = (idx % 3 - 1) * 0.04;
      return { x: p.x, y: p.y + offset, label: p.inc.title };
    });
    var chainData = data.chains.reduce(function (arr, chain) {
      return arr.concat(chain.map(function (inc, idx) {
        var offset = (idx % 3 - 1) * 0.04;
        return { x: new Date(inc.createdAt).getTime(), y: ({critical:4,high:3,medium:2,low:1}[inc.severity]||1) + offset, label: inc.title };
      }));
    }, []);

    corrChart = new Chart(ctx, {
      type: 'scatter',
      data: {
        datasets: [
          {
            label: 'Incidents',
            data: mainData,
            backgroundColor: data.points.map(function (p) { return (sevColors[p.y]||'#00d4ff') + '88'; }),
            borderColor:     data.points.map(function (p) { return sevColors[p.y]||'#00d4ff'; }),
            pointRadius: 7, pointHoverRadius: 10, borderWidth: 1.5,
          },
          chainData.length > 0 ? {
            label: 'Attack Chains',
            data: chainData,
            backgroundColor: 'rgba(155,89,255,0.25)',
            borderColor: '#9b59ff',
            pointRadius: 12, pointStyle: 'triangle', borderWidth: 2,
          } : null,
        ].filter(Boolean),
      },
      options: {
        responsive: true, maintainAspectRatio: false, animation: { duration: 800 },
        plugins: {
          legend: { position: 'top', labels: { color: '#e2e8f0', font: { family: 'Inter', size: 12 }, boxWidth: 12, usePointStyle: true } },
          tooltip: {
            backgroundColor: '#0f1629', borderColor: 'rgba(0,212,255,0.2)', borderWidth: 1, titleColor: '#e2e8f0', bodyColor: '#94a3b8',
            callbacks: {
              title: function (items) { return (items[0] && items[0].raw && items[0].raw.label) ? items[0].raw.label : 'Incident'; },
              label: function (item) { return ' Severity: ' + ({4:'Critical',3:'High',2:'Medium',1:'Low'}[Math.round(item.raw.y)]||'?'); },
            },
          },
        },
        scales: {
          x: {
            type: 'time',
            time: { unit: 'hour', displayFormats: { hour: 'MMM d, HH:mm' } },
            grid: { color: 'rgba(0,212,255,0.07)' }, ticks: { color: '#445570', maxTicksLimit: 6 },
          },
          y: {
            min: 0.5, max: 4.5,
            grid: { color: 'rgba(0,212,255,0.07)' },
            ticks: { color: '#445570', stepSize: 1, callback: function (v) { return {1:'Low',2:'Medium',3:'High',4:'Critical'}[v]||''; } },
          },
        },
      },
    });
  }

  /* ── Chain table ── */
  function renderChains() {
    var data      = buildData();
    var container = document.getElementById('chain-list');
    var kpiChains = document.getElementById('corr-kpi-chains');
    var kpiEvents = document.getElementById('corr-kpi-events');
    var incidents = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];

    if (kpiChains) kpiChains.textContent = data.chains.length;
    if (kpiEvents) kpiEvents.textContent = incidents.length;

    if (!container) return;
    if (data.chains.length === 0) {
      container.innerHTML = '<div style="padding:var(--sp-8);text-align:center;color:var(--text-muted)">' +
        '<div style="font-size:2rem;margin-bottom:var(--sp-3)">🔗</div>' +
        '<div style="font-size:0.9rem">No attack chains detected.</div>' +
        '<div style="font-size:0.8rem;margin-top:var(--sp-2)">Create 3+ incidents within 1 hour to trigger detection.</div></div>';
      return;
    }

    var ORDER = ['low','medium','high','critical'];
    container.innerHTML = data.chains.map(function (chain, i) {
      var maxSev = chain.reduce(function (max, inc) { return ORDER.indexOf(inc.severity) > ORDER.indexOf(max) ? inc.severity : max; }, 'low');
      var start  = new Date(chain[0].createdAt).toLocaleString('en-IN',{hour12:false});
      return '<div style="background:var(--bg-elevated);border:1px solid ' + (maxSev==='critical'?'rgba(255,60,90,0.3)':'var(--border)') + ';border-radius:var(--r-lg);padding:var(--sp-4);margin-bottom:var(--sp-3)">' +
        '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:var(--sp-3)">' +
        '<div><span style="font-size:0.7rem;color:var(--text-muted)">CHAIN #' + (i+1) + '</span><div style="font-size:0.875rem;font-weight:700;margin-top:2px">' + chain.length + ' correlated incidents</div></div>' +
        '<div style="display:flex;gap:var(--sp-2)"><span class="badge badge-' + maxSev + '">' + maxSev + ' risk</span><span style="font-size:0.72rem;color:var(--text-muted);align-self:center">' + start + '</span></div>' +
        '</div>' +
        '<div style="display:flex;flex-direction:column;gap:var(--sp-2)">' +
        chain.map(function (inc) {
          return '<div style="display:flex;align-items:center;gap:var(--sp-3);padding:var(--sp-2) var(--sp-3);background:var(--bg-secondary);border-radius:var(--r-md)">' +
            '<span class="badge badge-' + inc.severity + '" style="flex-shrink:0">' + inc.severity + '</span>' +
            '<span style="font-size:0.82rem;flex:1">' + escHtml(inc.title) + '</span>' +
            '<span style="font-size:0.72rem;color:var(--text-muted)">' + new Date(inc.createdAt).toLocaleTimeString('en-IN',{hour12:false}) + '</span>' +
            '</div>';
        }).join('') +
        '</div></div>';
    }).join('');
  }

  /* ── Init ── */
  function initCorrelation() {
    initChart();
    renderChains();
    window.addEventListener('incidents:changed', function () { initChart(); renderChains(); });
  }

  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'correlation') { initCorrelation(); }
    else { if (corrChart) { corrChart.destroy(); corrChart = null; } }
  });

  window.NAY.correlation = { initCorrelation: initCorrelation };
})();
