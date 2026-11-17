/**
 * settings.js - Settings & Profile (No ES Modules)
 * Depends on: auth.js (window.NAY.auth)
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  function populateSettings() {
    var session = window.NAY.auth.getSession();
    if (!session) return;
    var f = document.getElementById('profile-form');
    if (!f) return;
    if (f.elements['pf-name'])  f.elements['pf-name'].value  = session.fullName;
    if (f.elements['pf-email']) f.elements['pf-email'].value = session.email;
    if (f.elements['pf-org'])   f.elements['pf-org'].value   = session.organization;
    if (f.elements['pf-role'])  f.elements['pf-role'].value  = session.role;
    var loginEl = document.getElementById('session-login-time');
    if (loginEl) loginEl.textContent = new Date(session.loginTime).toLocaleString('en-IN',{hour12:false});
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
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var errEl = document.getElementById('pf-err');
      var name  = form.elements['pf-name'].value.trim();
      var org   = form.elements['pf-org'].value.trim();
      var role  = form.elements['pf-role'].value;
      if (!name || name.length < 3) { if (errEl) errEl.textContent = 'Name must be at least 3 characters.'; return; }
      if (!org)                      { if (errEl) errEl.textContent = 'Organization is required.'; return; }
      if (errEl) errEl.textContent = '';
      var session = window.NAY.auth.getSession();
      window.NAY.auth.updateProfile(session.userId, { fullName: name, organization: org, role: role });
      document.querySelectorAll('.user-name-val').forEach(function (el) { el.textContent = name; });
      document.querySelectorAll('.user-role-val').forEach(function (el) { el.textContent = role.replace(/-/g,' '); });
      document.querySelectorAll('.user-org-val').forEach(function (el) { el.textContent = org; });
      document.querySelectorAll('.user-avatar-init').forEach(function (el) { el.textContent = name.split(' ').map(function (n) { return n[0]; }).join('').slice(0,2).toUpperCase(); });
      window.showToast('Profile updated successfully', 'success');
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
        window.showToast('Password changed. Signing out in 3 seconds...', 'success', 4000);
        setTimeout(function () { window.NAY.auth.logout(); }, 3000);
      }).catch(function (err) {
        if (errEl) errEl.textContent = err.message;
      }).finally(function () {
        if (submitBtn) submitBtn.classList.remove('loading');
      });
    });
  }

  function initDataManagement() {
    var exportBtn = document.getElementById('export-data-btn');
    if (exportBtn) exportBtn.onclick = function () {
      var allData = { exportedAt: new Date().toISOString(), incidents: JSON.parse(localStorage.getItem('nay_incidents')||'[]'), assets: JSON.parse(localStorage.getItem('nay_assets')||'[]'), threatFeed: JSON.parse(localStorage.getItem('nay_threat_feed')||'[]'), rules: JSON.parse(localStorage.getItem('nay_detection_rules')||'[]') };
      var blob = new Blob([JSON.stringify(allData, null, 2)], { type: 'application/json' });
      var url  = URL.createObjectURL(blob);
      var a    = document.createElement('a');
      a.href   = url; a.download = 'nay-utp-export-' + new Date().toISOString().split('T')[0] + '.json';
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
      URL.revokeObjectURL(url);
      window.showToast('Data exported successfully', 'success');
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
    initDataManagement();
  }

  window.addEventListener('module:activate', function (e) {
    if (e.detail.moduleId === 'settings') initSettings();
  });

  window.NAY.settings = { initSettings: initSettings };
})();
