/**
 * settings.js - Settings & Profile (No ES Modules)
 * Depends on: auth.js (window.NAY.auth)
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  function escHtml(str) {
    const d = document.createElement('div');
    d.textContent = String(str || '');
    return d.innerHTML;
  }

  function formatDate(iso) {
    if (!iso) return '—';
    return new Date(iso).toLocaleString('en-IN', {
      day: '2-digit', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
    });
  }

  function populateSettings() {
    var session = window.NAY.auth.getSession();
    if (!session) return;
    var f = document.getElementById('profile-form');
    if (!f) return;
    if (f.elements['pf-name'])  f.elements['pf-name'].value  = session.fullName;
    if (f.elements['pf-email']) f.elements['pf-email'].value = session.email;
    if (f.elements['pf-org'])   f.elements['pf-org'].value   = session.organization;
    if (f.elements['pf-role'])  f.elements['pf-role'].value  = (session.role || '').replace(/-/g, ' ').toUpperCase();
    
    var loginEl = document.getElementById('session-login-time');
    if (loginEl) loginEl.textContent = formatDate(session.loginTime);

    var sessIdEl = document.getElementById('session-id-val');
    if (sessIdEl) sessIdEl.textContent = session.sessionId || 'Local Session';

    var engineEl = document.getElementById('session-engine-val');
    if (engineEl) {
      engineEl.textContent = session.authMode === 'JWT_SERVER' ? 'RFC 7519 JWT Mode' : 'Local Sandbox Mode';
      engineEl.className = 'badge ' + (session.authMode === 'JWT_SERVER' ? 'badge-success' : 'badge-warning');
    }
  }

  function applyStrength(pw, fillId, labelId) {
    var result = window.NAY.auth.validatePassword(pw);
    var fillEl  = document.getElementById(fillId);
    var labelEl = document.getElementById(labelId);
    var widths  = { weak:'28%', medium:'65%', strong:'100%' };
    if (fillEl)  { fillEl.style.width = pw ? widths[result.strength] : '0%'; fillEl.className = 'pw-strength-fill ' + (pw ? result.strength : ''); }
    if (labelEl) { labelEl.textContent = pw ? result.strength.charAt(0).toUpperCase() + result.strength.slice(1) : ''; labelEl.className = 'pw-strength-label ' + result.strength; }
  }

  function initProfileForm() {
    var form = document.getElementById('profile-form');
    if (!form) return;
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      var errEl = document.getElementById('pf-err');
      var name  = form.elements['pf-name'].value.trim();
      var org   = form.elements['pf-org'].value.trim();
      if (!name || name.length < 3) { if (errEl) errEl.textContent = 'Name must be at least 3 characters.'; return; }
      if (!org)                      { if (errEl) errEl.textContent = 'Organization is required.'; return; }
      if (errEl) errEl.textContent = '';
      var session = window.NAY.auth.getSession();
      if (!session) return;
      try {
        var updated = await window.NAY.auth.updateProfile(session.userId, { fullName: name, organization: org });
        var activeName = (updated && updated.fullName) || name;
        var activeOrg = (updated && updated.organization) || org;
        document.querySelectorAll('.user-name-val').forEach(function (el) { el.textContent = activeName; });
        document.querySelectorAll('.user-org-val').forEach(function (el) { el.textContent = activeOrg; });
        document.querySelectorAll('.user-avatar-init').forEach(function (el) { el.textContent = activeName.split(' ').map(function (n) { return n[0]; }).join('').slice(0,2).toUpperCase(); });
        window.showToast('Profile updated successfully', 'success');
      } catch (err) {
        if (errEl) errEl.textContent = err.message || 'Profile update failed.';
        window.showToast(err.message || 'Profile update failed', 'error');
      }
    });
  }

  function initPasswordForm() {
    var form = document.getElementById('password-form');
    if (!form) return;
    var newPwEl = form.elements['pw-new'];
    if (newPwEl) newPwEl.addEventListener('input', function () { applyStrength(newPwEl.value, 'pw-chg-strength-fill', 'pw-chg-strength-label'); });
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var errEl   = document.getElementById('pw-err');
      var session = window.NAY.auth.getSession();
      var current = form.elements['pw-current'].value;
      var newPw   = newPwEl ? newPwEl.value : '';
      var confEl  = form.elements['pw-confirm'];
      var confirm = confEl ? confEl.value : '';
      if (newPw !== confirm) { if (errEl) errEl.textContent = 'New passwords do not match.'; return; }
      var submitBtn = document.getElementById('pw-submit-btn');
      if (submitBtn) submitBtn.classList.add('loading');
      window.NAY.auth.changePassword(session.userId, current, newPw).then(function () {
        if (errEl) errEl.textContent = '';
        form.reset();
        applyStrength('', 'pw-chg-strength-fill', 'pw-chg-strength-label');
        window.showToast('Password changed successfully. Signing out for security...', 'success', 3500);
        setTimeout(function () { window.NAY.auth.logout(); }, 2500);
      }).catch(function (err) {
        if (errEl) errEl.textContent = err.message;
      }).finally(function () {
        if (submitBtn) submitBtn.classList.remove('loading');
      });
    });
  }

  /* ── Active Sessions & Remote Revocation ── */
  async function loadActiveSessions() {
    var tbody = document.getElementById('sessions-tbody');
    if (!tbody) return;

    tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">Loading active sessions...</td></tr>';
    var sessions = await window.NAY.auth.getActiveSessions();

    if (!sessions || sessions.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">No active remote sessions found. (Current session active)</td></tr>';
      return;
    }

    var html = '';
    sessions.forEach(function (s) {
      var ua = s.userAgent || 'Unknown Device';
      var shortUa = ua.length > 45 ? ua.slice(0, 42) + '...' : ua;
      var isCurrent = s.isCurrent;

      html += '<tr>' +
        '<td><strong>' + escHtml(shortUa) + '</strong>' + (isCurrent ? ' <span class="badge badge-success ml-2" style="font-size:0.7rem;">THIS DEVICE</span>' : '') + '</td>' +
        '<td class="font-mono">' + escHtml(s.ip || '127.0.0.1') + '</td>' +
        '<td>' + formatDate(s.createdAt) + '</td>' +
        '<td>' + formatDate(s.lastSeenAt) + '</td>' +
        '<td><span class="badge badge-success">Active</span></td>' +
        '<td>' +
          (isCurrent
            ? '<button type="button" class="btn btn-secondary btn-sm" onclick="window.NAY.auth.logout()">Sign Out</button>'
            : '<button type="button" class="btn btn-danger btn-sm revoke-btn" data-sess="' + escHtml(s.sessionId) + '">Revoke</button>') +
        '</td>' +
      '</tr>';
    });
    tbody.innerHTML = html;

    // Attach click events to revoke buttons
    tbody.querySelectorAll('.revoke-btn').forEach(function (btn) {
      btn.onclick = async function () {
        var sessId = btn.getAttribute('data-sess');
        btn.disabled = true;
        btn.textContent = 'Revoking...';
        try {
          await window.NAY.auth.revokeSession(sessId);
          window.showToast('Remote session revoked successfully', 'success');
          loadActiveSessions();
        } catch (err) {
          window.showToast(err.message, 'error');
          btn.disabled = false;
          btn.textContent = 'Revoke';
        }
      };
    });
  }

  /* ── Security Audit Logs Explorer ── */
  async function loadAuditLogs() {
    var session = window.NAY.auth.getSession();
    var card = document.getElementById('audit-log-card');
    var tbody = document.getElementById('audit-tbody');
    if (!card || !tbody) return;

    // Show only for security-admin and ciso
    if (!session || !['security-admin', 'ciso'].includes(session.role)) {
      card.style.display = 'none';
      return;
    }

    card.style.display = 'block';
    tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">Fetching security audit events...</td></tr>';

    var logs = await window.NAY.auth.getAuditLogs();
    if (!logs || logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">No security audit events logged yet.</td></tr>';
      return;
    }

    var sevClasses = {
      info: 'badge-info',
      warning: 'badge-warning',
      critical: 'badge-critical'
    };

    var html = '';
    logs.slice(0, 50).forEach(function (l) {
      html += '<tr>' +
        '<td class="font-mono" style="font-size:0.75rem;">' + formatDate(l.timestamp) + '</td>' +
        '<td><span class="font-mono text-cyan" style="font-weight:600;">' + escHtml(l.eventType) + '</span></td>' +
        '<td>' + escHtml(l.email || 'anonymous') + '</td>' +
        '<td class="font-mono">' + escHtml(l.ip) + '</td>' +
        '<td><span class="badge ' + (sevClasses[l.severity] || 'badge-info') + '">' + escHtml((l.severity||'info').toUpperCase()) + '</span></td>' +
        '<td style="font-size:0.78rem; color:var(--text-secondary); max-width:240px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">' +
          escHtml(JSON.stringify(l.details || {})) +
        '</td>' +
      '</tr>';
    });
    tbody.innerHTML = html;
  }

  /* ── Token Refresh Button ── */
  function initTokenRefreshBtn() {
    var btn = document.getElementById('btn-refresh-token-now');
    if (btn) {
      btn.onclick = async function () {
        btn.disabled = true;
        btn.textContent = 'Refreshing...';
        try {
          var res = await fetch('/api/auth/refresh', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ refreshToken: localStorage.getItem('nay_utp_refresh_token') })
          });
          if (!res.ok) throw new Error('Token refresh rejected by server');
          var data = await res.json();
          sessionStorage.setItem('nay_utp_access_token', data.accessToken);
          localStorage.setItem('nay_utp_refresh_token', data.refreshToken);
          window.showToast('Access Token & Refresh Token rotated successfully (HS256)', 'success');
        } catch (e) {
          window.showToast('Token refresh failed: ' + e.message, 'warning');
        } finally {
          btn.disabled = false;
          btn.textContent = '🔄 Force Token Refresh';
        }
      };
    }

    var reloadSessionsBtn = document.getElementById('btn-reload-sessions');
    if (reloadSessionsBtn) {
      reloadSessionsBtn.onclick = function () {
        loadActiveSessions();
        window.showToast('Device list refreshed', 'info');
      };
    }
  }

  function initDataManagement() {
    var exportBtn = document.getElementById('export-data-btn');
    if (exportBtn) exportBtn.onclick = async function () {
      var fetchFn = (window.NAY && window.NAY.auth && window.NAY.auth.authFetch)
        ? window.NAY.auth.authFetch
        : fetch;
      try {
        var res = await fetchFn('/api/data/export');
        var exportData = res.ok ? await res.json() : null;
        if (!exportData) {
          exportData = {
            exportedAt: new Date().toISOString(),
            incidents: window.NAY.incidents ? window.NAY.incidents.getIncidents() : [],
            assets: window.NAY.assets ? window.NAY.assets.getAssets() : [],
            threatFeed: window.NAY.threatFeed ? window.NAY.threatFeed.getFeed() : []
          };
        }
        var blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
        var url  = URL.createObjectURL(blob);
        var a    = document.createElement('a');
        a.href   = url; a.download = 'sentiq-database-export-' + new Date().toISOString().split('T')[0] + '.json';
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
        URL.revokeObjectURL(url);
        window.showToast('Database records exported successfully', 'success');
      } catch (e) {
        window.showToast('Export failed: ' + e.message, 'error');
      }
    };
    var clearBtn = document.getElementById('clear-data-btn');
    if (clearBtn) clearBtn.onclick = function () { var m = document.getElementById('clear-confirm-modal'); if (m) m.classList.add('open'); };
    var clearClose   = document.getElementById('clear-confirm-close');
    var clearCancel  = document.getElementById('clear-cancel-btn');
    var clearConfirm = document.getElementById('clear-confirm-btn');
    if (clearClose)   clearClose.onclick  = function () { document.getElementById('clear-confirm-modal').classList.remove('open'); };
    if (clearCancel)  clearCancel.onclick = function () { document.getElementById('clear-confirm-modal').classList.remove('open'); };
    if (clearConfirm) clearConfirm.onclick = function () {
      ['nay_incidents','nay_assets','nay_threat_feed','nay_detection_rules','nay_notifications'].forEach(function (k) { localStorage.removeItem(k); });
      document.getElementById('clear-confirm-modal').classList.remove('open');
      window.dispatchEvent(new CustomEvent('incidents:changed'));
      window.dispatchEvent(new CustomEvent('threatfeed:changed'));
      window.dispatchEvent(new CustomEvent('assets:changed'));
      window.showToast('All platform data cleared', 'warning');
    };
  }

  function initSettings() {
    populateSettings();
    initProfileForm();
    initPasswordForm();
    initTokenRefreshBtn();
    loadActiveSessions();
    loadAuditLogs();
    initDataManagement();
  }

  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'settings') initSettings();
  });

  window.NAY.settings = { initSettings: initSettings };
})();
