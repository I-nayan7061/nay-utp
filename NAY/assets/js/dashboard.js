/**
 * dashboard.js — Shell Controller (No ES Modules)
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

  // Also expose globally so module files can call it before NAY.dash is set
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
    detection:      'Detection Engine',
    incidents:      'Incident Management',
    assets:         'Asset Visibility',
    correlation:    'Correlation Engine',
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
  /* ──────────────────────────────────────────────
     NOTIFICATIONS
  ────────────────────────────────────────────── */
  var NOTIFS_KEY = 'nay_notifications';

  function getPlatformNotifications() {
    var stored = localStorage.getItem(NOTIFS_KEY);
    if (stored) { try { return JSON.parse(stored); } catch { } }

    var notifs = [];
    var feed = [];
    var incidents = [];
    try { feed = JSON.parse(localStorage.getItem('nay_threat_feed') || '[]'); } catch (e) {}
    try { incidents = JSON.parse(localStorage.getItem('nay_incidents') || '[]'); } catch (e) {}

    // Pull notifications directly from active high/critical threats
    feed.forEach(function (t) {
      if (t.status === 'Active' && (t.severity === 'critical' || t.severity === 'high')) {
        notifs.push({
          id: 'notif-tf-' + t.id,
          type: t.severity,
          title: t.severity.toUpperCase() + ': ' + t.type,
          body: 'Threat indicator ' + t.ioc + ' detected (' + t.actor + '). Confidence: ' + t.confidence + '%.',
          time: t.timestamp,
          read: false
        });
      }
    });

    // Pull notifications from open critical incidents
    incidents.forEach(function (i) {
      if ((i.status === 'open' || i.status === 'investigating') && i.severity === 'critical') {
        notifs.push({
          id: 'notif-inc-' + i.id,
          type: 'critical',
          title: 'Critical Incident: #' + i.id.slice(-6).toUpperCase(),
          body: i.title + ' (' + i.category + '). Assigned to: ' + (i.assignee || 'Unassigned'),
          time: i.createdAt,
          read: false
        });
      }
    });

    if (notifs.length === 0) {
      notifs.push({
        id: 'notif-baseline',
        type: 'info',
        title: 'Platform Online & Monitoring',
        body: 'Security engine initialized. Real-time telemetry ingestion active.',
        time: new Date().toISOString(),
        read: true
      });
    }

    localStorage.setItem(NOTIFS_KEY, JSON.stringify(notifs));
    return notifs;
  }

  function renderNotifications() {
    var notifs  = getPlatformNotifications();
    var unread  = notifs.filter(function (n) { return !n.read; }).length;
    var dot     = document.getElementById('notif-dot');
    var list    = document.getElementById('notif-list');
    if (dot) dot.style.display = unread > 0 ? 'block' : 'none';
    if (!list) return;

    var icons = { critical: '🚨', warning: '⚠️', high: '⚠️', info: 'ℹ️', low: 'ℹ️' };
    var bgs   = { critical: 'var(--red-dim)', warning: 'var(--yellow-dim)', high: 'var(--orange-dim)', info: 'var(--cyan-dim)' };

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
      el.addEventListener('click', function () {
        var ns = getPlatformNotifications();
        var n  = ns.find(function (x) { return x.id === el.dataset.nid; });
        if (n) { n.read = true; localStorage.setItem(NOTIFS_KEY, JSON.stringify(ns)); renderNotifications(); }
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
  document.addEventListener('DOMContentLoaded', function () {
    var session = window.NAY.auth.getSession();
    if (!session) { window.location.replace('login.html'); return; }

    populateSession(session);
    initSidebar();
    initDropdowns();
    initLogout();
    initClock();
    renderNotifications();
    window.addEventListener('incidents:changed', renderNotifications);
    window.addEventListener('threatfeed:changed', renderNotifications);
    initNav(); // triggers first module:activate — must be LAST
  });

  /* ──────────────────────────────────────────────
     PUBLIC API
  ────────────────────────────────────────────── */
  window.NAY.dash = { showToast: showToast, escHtml: escHtml, formatDate: formatDate, getSessionData: getSessionData };
})();
