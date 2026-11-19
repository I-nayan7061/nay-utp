/**
 * dashboard.js — Shell Controller & Real-Time Event Broker
 * Depends on: auth.js (loaded first)
 * Exposes: window.NAY.dash
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  /* ──────────────────────────────────────────────
     UTILITIES (exported)
  ────────────────────────────────────────────── */
  function escHtml(str) {
    const d = document.createElement('div');
    d.textContent = String(str || '');
    return d.innerHTML;
  }

  function formatDate(iso) {
    if (!iso) return '—';
    return new Date(iso).toLocaleString('en-IN', {
      day: '2-digit', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit', hour12: false,
    });
  }

  function getSessionData() { return window.NAY.auth.getSession(); }

  /* ──────────────────────────────────────────────
     TOAST
  ────────────────────────────────────────────── */
  function showToast(message, type, duration) {
    type     = type     || 'info';
    duration = duration || 4000;
    let container = document.getElementById('toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'toast-container';
      document.body.appendChild(container);
    }
    const icons = { success: '✅', error: '❌', info: 'ℹ️', warning: '⚠️' };
    const toast = document.createElement('div');
    toast.className = 'toast toast-' + type;
    toast.innerHTML = '<span>' + (icons[type] || 'ℹ️') + '</span><span>' + escHtml(message) + '</span>';
    container.appendChild(toast);
    setTimeout(function () {
      toast.style.animation = 'toastOut 0.3s ease forwards';
      setTimeout(function () { toast.remove(); }, 320);
    }, duration);
  }

  window.showToast = showToast;

  /* ──────────────────────────────────────────────
     SESSION POPULATION
  ────────────────────────────────────────────── */
  function populateSession(session) {
    if (!session) return;
    var initials = session.fullName.split(' ').map(function (n) { return n[0]; }).join('').slice(0, 2).toUpperCase();
    document.querySelectorAll('.user-avatar-init').forEach(function (el) { el.textContent = initials; });
    document.querySelectorAll('.user-name-val').forEach(function (el) { el.textContent = session.fullName; });
    document.querySelectorAll('.user-role-val').forEach(function (el) { el.textContent = (session.role || '').replace(/-/g, ' '); });
    document.querySelectorAll('.user-email-val').forEach(function (el) { el.textContent = session.email; });
    document.querySelectorAll('.user-org-val').forEach(function (el) { el.textContent = session.organization; });
  }

  /* ──────────────────────────────────────────────
     SIDEBAR
  ────────────────────────────────────────────── */
  function initSidebar() {
    var sidebar  = document.getElementById('sidebar');
    var toggleBtn = document.getElementById('sidebar-toggle-btn');
    if (!sidebar) return;

    if (localStorage.getItem('nay_sidebar_collapsed') === '1') sidebar.classList.add('collapsed');

    if (toggleBtn) {
      toggleBtn.addEventListener('click', function () {
        sidebar.classList.toggle('collapsed');
        localStorage.setItem('nay_sidebar_collapsed', sidebar.classList.contains('collapsed') ? '1' : '0');
      });
    }

    var mobileBtn = document.getElementById('mobile-menu-btn');
    if (mobileBtn) {
      mobileBtn.addEventListener('click', function () { sidebar.classList.toggle('mobile-open'); });
    }

    document.addEventListener('click', function (e) {
      if (window.innerWidth <= 768 && sidebar && !sidebar.contains(e.target) && e.target !== mobileBtn) {
        sidebar.classList.remove('mobile-open');
      }
    });
  }

  /* ──────────────────────────────────────────────
     NAVIGATION
  ────────────────────────────────────────────── */
  var MODULE_TITLES = {
    overview:       'Overview',
    'threat-feed':  'Threat Intelligence Feed',
    anticipation:   'Threat Anticipation & Analytics',
    detection:      'Detection Engine',
    incidents:      'Incident Management',
    assets:         'Asset Visibility',
    correlation:    'Correlation Engine',
    soar:           'Incident Response & SOAR',
    settings:       'Settings',
  };

  var currentModule = null;

  function navigateTo(moduleId) {
    if (moduleId === currentModule) return;
    currentModule = moduleId;

    document.querySelectorAll('.nav-item[data-module]').forEach(function (item) {
      item.classList.toggle('active', item.dataset.module === moduleId);
    });
    document.querySelectorAll('.module-section').forEach(function (sec) {
      sec.classList.toggle('active', sec.id === 'module-' + moduleId);
    });

    var title = MODULE_TITLES[moduleId] || moduleId;
    var pageTitleEl  = document.getElementById('page-title');
    var breadcrumbEl = document.getElementById('breadcrumb-section');
    if (pageTitleEl)  pageTitleEl.textContent  = title;
    if (breadcrumbEl) breadcrumbEl.textContent = title;

    history.replaceState(null, '', '#' + moduleId);
    closeDropdowns();
    window.dispatchEvent(new CustomEvent('module:activate', { detail: { moduleId: moduleId } }));

    var sidebar = document.getElementById('sidebar');
    if (window.innerWidth <= 768 && sidebar) sidebar.classList.remove('mobile-open');
  }

  window.NAY = window.NAY || {};
  window.NAY.navigateTo = navigateTo;

  function initNav() {
    document.querySelectorAll('.nav-item[data-module]').forEach(function (item) {
      item.addEventListener('click', function () { navigateTo(item.dataset.module); });
    });
    var hash  = location.hash.slice(1);
    var start = (hash && MODULE_TITLES[hash]) ? hash : 'overview';
    navigateTo(start);
  }

  /* ──────────────────────────────────────────────
     NOTIFICATIONS
  ────────────────────────────────────────────── */
  var NOTIFS_KEY = 'nay_notifications';
  var notifsCache = [];

  function getPlatformNotifications() {
    if (notifsCache && notifsCache.length > 0) return notifsCache;
    var stored = localStorage.getItem(NOTIFS_KEY);
    if (stored) { try { return JSON.parse(stored); } catch { } }
    return [
      { id: 'notif-baseline', type: 'info', title: 'Platform Online & Monitoring', body: 'Database-backed security telemetry ingestion active.', time: new Date().toISOString(), read: true }
    ];
  }

  async function loadNotificationsFromAPI() {
    try {
      var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
        ? window.NAY.auth.authFetch
        : fetch;
      var res = await fetchFn('/api/notifications');
      if (res.ok) {
        var data = await res.json();
        if (data && Array.isArray(data.notifications)) {
          notifsCache = data.notifications.map(function (n) {
            return {
              id: n.id,
              type: n.type || 'info',
              title: n.title,
              body: n.message,
              time: n.created_at,
              read: !!n.is_read
            };
          });
          try { localStorage.setItem(NOTIFS_KEY, JSON.stringify(notifsCache)); } catch (_) {}
          renderNotifications();
        }
      }
    } catch (_) {
      renderNotifications();
    }
  }

  function renderNotifications() {
    var notifs  = getPlatformNotifications();
    var unread  = notifs.filter(function (n) { return !n.read; }).length;
    var dot     = document.getElementById('notif-dot');
    var list    = document.getElementById('notif-list');
    if (dot) dot.style.display = unread > 0 ? 'block' : 'none';
    if (!list) return;

    var icons = { critical: '🚨', warning: '⚠️', high: '⚠️', info: 'ℹ️', low: 'ℹ️', success: '✅' };
    var bgs   = { critical: 'var(--red-dim)', warning: 'var(--yellow-dim)', high: 'var(--orange-dim)', info: 'var(--cyan-dim)', success: 'rgba(16,185,129,0.15)' };

    function diff(iso) {
      var d = Date.now() - new Date(iso).getTime();
      var m = Math.floor(d / 60000);
      if (m < 1) return 'Just now';
      if (m < 60) return m + 'm ago';
      return Math.floor(m / 60) + 'h ago';
    }

    list.innerHTML = notifs.map(function (n) {
      return '<div class="notif-item ' + (n.read ? '' : 'unread') + '" data-nid="' + n.id + '" role="button" tabindex="0">' +
        '<div class="notif-item-icon" style="background:' + (bgs[n.type] || 'var(--cyan-dim)') + '">' + (icons[n.type] || 'ℹ️') + '</div>' +
        '<div><div class="notif-item-title">' + escHtml(n.title) + '</div><div class="notif-item-body">' + escHtml(n.body) + '</div><div class="notif-item-time">' + diff(n.time) + '</div></div>' +
        '</div>';
    }).join('');

    list.querySelectorAll('.notif-item').forEach(function (el) {
      el.addEventListener('click', async function () {
        var nid = el.dataset.nid;
        var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
          ? window.NAY.auth.authFetch
          : fetch;
        try {
          await fetchFn('/api/notifications/' + nid + '/read', { method: 'PUT' });
        } catch (_) {}
        var ns = getPlatformNotifications();
        var n  = ns.find(function (x) { return x.id === nid; });
        if (n) { n.read = true; }
        renderNotifications();
      });
    });
  }

  /* ──────────────────────────────────────────────
     DROPDOWNS
  ────────────────────────────────────────────── */
  function closeDropdowns() {
    var np = document.getElementById('notif-panel');
    var ud = document.getElementById('user-dropdown');
    if (np) np.classList.remove('open');
    if (ud) ud.classList.remove('open');
  }

  function initDropdowns() {
    var notifBtn   = document.getElementById('notif-btn');
    var notifPanel = document.getElementById('notif-panel');
    var userBtn    = document.getElementById('user-menu-btn');
    var userDrop   = document.getElementById('user-dropdown');

    if (notifBtn && notifPanel) {
      notifBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        var open = notifPanel.classList.contains('open');
        closeDropdowns();
        if (!open) { notifPanel.classList.add('open'); renderNotifications(); }
      });
    }

    if (userBtn && userDrop) {
      userBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        var open = userDrop.classList.contains('open');
        closeDropdowns();
        if (!open) userDrop.classList.add('open');
      });
    }

    document.addEventListener('click', closeDropdowns);
    if (notifPanel) notifPanel.addEventListener('click', function (e) { e.stopPropagation(); });
    if (userDrop)   userDrop.addEventListener('click',   function (e) { e.stopPropagation(); });

    document.getElementById('go-to-settings') && document.getElementById('go-to-settings').addEventListener('click', function () {
      navigateTo('settings'); closeDropdowns();
    });
  }

  /* ──────────────────────────────────────────────
     LIVE TELEMETRY STREAM & SIMULATOR
  ────────────────────────────────────────────── */
  function initLiveStream() {
    var streamStatus = document.getElementById('stream-status');
    var streamDot = document.getElementById('stream-dot');
    var simBtn = document.getElementById('btn-simulate-attack');
    var simSelect = document.getElementById('sim-scenario-select');

    if (!window.EventSource || (window.location.protocol !== 'http:' && window.location.protocol !== 'https:')) {
      if (streamStatus) streamStatus.textContent = 'Telemetry: Sandbox Mode';
      if (streamDot) streamDot.className = 'dot dot-yellow';
      return;
    }

    try {
      var evtSource = new EventSource('/api/stream/events');

      evtSource.onopen = function () {
        if (streamStatus) streamStatus.textContent = 'Live Stream: Active';
        if (streamDot) streamDot.className = 'dot dot-green';
      };

      evtSource.onerror = function () {
        if (streamStatus) streamStatus.textContent = 'Stream: Reconnecting...';
        if (streamDot) streamDot.className = 'dot dot-yellow';
      };

      evtSource.addEventListener('telemetry', function (e) {
        try {
          var ev = JSON.parse(e.data);
          if (ev.severity === 'critical' || ev.severity === 'high') {
            var actor = (ev.threatIntel && ev.threatIntel.actor) || 'Unattributed';
            window.showToast('🚨 Ingested: ' + ev.eventType + ' from ' + ev.sourceIp + ' [' + actor + ']', 'warning', 3500);
          }
        } catch (err) {}
      });

      evtSource.addEventListener('incident_created', function (e) {
        try {
          var inc = JSON.parse(e.data);
          window.showToast('🔥 Attack Chain Correlated: ' + inc.title, 'error', 5500);
          var current = window.NAY.incidents ? window.NAY.incidents.getIncidents() : [];
          if (!current.some(function (x) { return x.id === inc.id; })) {
            current.unshift(inc);
            localStorage.setItem('nay_incidents', JSON.stringify(current));
            window.dispatchEvent(new CustomEvent('incidents:changed'));
          }
        } catch (err) {}
      });

      evtSource.addEventListener('attack_chain_formed', function (e) {
        try {
          var chain = JSON.parse(e.data);
          window.showToast('🔗 Attack Chain [' + chain.chainId + ']: ' + chain.incident.mitreTactic, 'info', 4500);
          window.dispatchEvent(new CustomEvent('incidents:changed'));
        } catch (err) {}
      });

      evtSource.addEventListener('soar_action', function (e) {
        try {
          var soar = JSON.parse(e.data);
          window.showToast('🛡️ SOAR Response: ' + soar.result, 'success', 5000);
        } catch (err) {}
      });

      evtSource.addEventListener('threat_feed_updated', function (e) {
        try {
          var p = JSON.parse(e.data);
          window.showToast('🛡️ ' + (p.message || 'Threat feed updated with live OSINT data'), 'info', 4500);
          window.dispatchEvent(new CustomEvent('threatfeed:changed'));
        } catch (err) {}
      });
    } catch (e) {
      console.warn('[SSE] EventSource init failed:', e);
    }

    if (simBtn) {
      simBtn.onclick = async function () {
        var scenario = simSelect ? simSelect.value : 'cobalt_strike';
        simBtn.disabled = true;
        simBtn.innerHTML = '<span>⚡ Simulating...</span>';

        window.showToast('🚀 Injecting ' + scenario + ' attack telemetry stream...', 'info', 2500);

        try {
          var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
            ? window.NAY.auth.authFetch
            : fetch;
          var res = await fetchFn('/api/telemetry/simulate-attack', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ scenario: scenario })
          });
          var data = await res.json().catch(function () { return {}; });
          if (res.ok) {
            window.showToast('✅ ' + data.message + ' (' + data.eventsGenerated + ' events, ' + data.incidentsCorrelated + ' incident formed)', 'success', 5000);
          } else {
            window.showToast('Simulation failed: ' + (data.error || ('HTTP ' + res.status)), 'error');
          }
        } catch (err) {
          window.showToast('Failed to trigger simulation: ' + err.message, 'error');
        } finally {
          simBtn.disabled = false;
          simBtn.innerHTML = '<span>⚡ Run Attack Simulation</span>';
        }
      };
    }
  }

  /* ──────────────────────────────────────────────
     LOGOUT
  ────────────────────────────────────────────── */
  function initLogout() {
    document.querySelectorAll('[data-action="logout"]').forEach(function (btn) {
      btn.addEventListener('click', function () { window.NAY.auth.logout(); });
    });
  }

  /* ──────────────────────────────────────────────
     STATUS BAR CLOCK
  ────────────────────────────────────────────── */
  function initClock() {
    var clockEl = document.getElementById('status-clock');
    function tick() { if (clockEl) clockEl.textContent = new Date().toLocaleTimeString('en-IN', { hour12: false }); }
    tick();
    setInterval(tick, 1000);
  }

  /* ──────────────────────────────────────────────
     INIT
  ────────────────────────────────────────────── */
  document.addEventListener('DOMContentLoaded', async function () {
    var session = window.NAY.auth.getSession();
    if (!session) { window.location.replace('login.html'); return; }

    populateSession(session);
    initSidebar();
    initDropdowns();
    initLogout();
    initClock();
    initLiveStream();
    renderNotifications();
    loadNotificationsFromAPI();
    window.addEventListener('incidents:changed', function () { renderNotifications(); loadNotificationsFromAPI(); });
    window.addEventListener('threatfeed:changed', function () { renderNotifications(); loadNotificationsFromAPI(); });
    initNav();

    if (window.location.protocol === 'http:' || window.location.protocol === 'https:') {
      try {
        var meRes = await window.NAY.auth.authFetch('/api/auth/me');
        if (meRes.status === 401) {
          console.warn('[AUTH] Session revoked on server. Logging out...');
          window.NAY.auth.logout();
        }
      } catch (e) {}
    }
  });

  /* ──────────────────────────────────────────────
     PUBLIC API
  ────────────────────────────────────────────── */
  window.NAY.dash = { showToast: showToast, escHtml: escHtml, formatDate: formatDate, getSessionData: getSessionData };
})();
