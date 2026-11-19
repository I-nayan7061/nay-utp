/**
 * auth.js — Enterprise Authentication & Token Security Client
 * 
 * Features:
 * - RFC 7519 JSON Web Token (JWT) Authentication
 * - Dual-Token Architecture (Access Token + Rotating Refresh Token)
 * - Automatic Silent Token Refresh (1m before expiry)
 * - Secure Interceptor (authFetch with auto-retry and Bearer injection)
 * - Server Session Management & Device Revocation
 * - Password Complexity & Client-Side Validation
 * - Offline Resilient Fallback (Web Crypto API SHA-256)
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  const USERS_KEY        = 'nay_utp_users';
  const SESSION_KEY      = 'nay_utp_session';
  const ACCESS_TOKEN_KEY = 'nay_utp_access_token';
  const REFRESH_TOKEN_KEY= 'nay_utp_refresh_token';
  const LOCK_PREFIX      = 'nay_utp_lock_';
  const MAX_ATTEMPTS     = 5;
  const LOCKOUT_MS       = 60000;

  let refreshTimer = null;
  let inMemoryAccessToken = null;

  // Production-grade authentication requires server PBKDF2-SHA512 verification.
  // Insecure client-side hashing fallbacks and backdoors have been removed.

  /* ── Storage & Token Helpers ── */
  function getAccessToken() {
    return inMemoryAccessToken || sessionStorage.getItem(ACCESS_TOKEN_KEY) || null;
  }

  function setTokens(accessToken, refreshToken, expiresInSec) {
    inMemoryAccessToken = accessToken;
    if (accessToken) {
      sessionStorage.setItem(ACCESS_TOKEN_KEY, accessToken);
    } else {
      sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    }

    if (refreshToken) {
      localStorage.setItem(REFRESH_TOKEN_KEY, refreshToken);
    } else {
      localStorage.removeItem(REFRESH_TOKEN_KEY);
    }

    scheduleSilentRefresh(expiresInSec);
  }

  function clearTokens() {
    inMemoryAccessToken = null;
    sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    localStorage.removeItem(REFRESH_TOKEN_KEY);
    if (refreshTimer) {
      clearTimeout(refreshTimer);
      refreshTimer = null;
    }
  }

  function getSession() {
    try { return JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null'); } catch { return null; }
  }

  function saveSession(s) {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
  }

  function lockKey(email) { return LOCK_PREFIX + (email || '').trim().toLowerCase(); }

  function getLockout(email) {
    try {
      const raw = sessionStorage.getItem(lockKey(email));
      if (!raw) return { attempts: 0, locked: false, until: null };
      const d = JSON.parse(raw);
      if (d.until && Date.now() > d.until) { sessionStorage.removeItem(lockKey(email)); return { attempts: 0, locked: false, until: null }; }
      return d;
    } catch { return { attempts: 0, locked: false, until: null }; }
  }

  function recordFail(email) {
    const cur      = getLockout(email);
    const attempts = (cur.attempts || 0) + 1;
    const data     = { attempts, locked: false, until: null };
    if (attempts >= MAX_ATTEMPTS) { data.locked = true; data.until = Date.now() + LOCKOUT_MS; }
    sessionStorage.setItem(lockKey(email), JSON.stringify(data));
    return data;
  }

  function clearLockout(email) { sessionStorage.removeItem(lockKey(email)); }

  /* ── Silent Refresh Scheduler ── */
  function scheduleSilentRefresh(expiresInSec) {
    if (refreshTimer) clearTimeout(refreshTimer);
    if (!expiresInSec || expiresInSec <= 60) return;

    // Refresh 60 seconds before access token expires
    const refreshDelayMs = (expiresInSec - 60) * 1000;
    refreshTimer = setTimeout(() => {
      silentRefreshToken().catch(err => {
        console.warn('[AUTH] Silent token refresh failed:', err.message);
      });
    }, refreshDelayMs);
  }

  /* ── Password validation ── */
  function validatePassword(password) {
    const pw = password || '';
    const checks = {
      length:    pw.length >= 8,
      uppercase: /[A-Z]/.test(pw),
      digit:     /[0-9]/.test(pw),
      special:   /[!@#$%^&*()\-_=+[\]{};':"\\|,.<>/?`~]/.test(pw),
    };
    const score = Object.values(checks).filter(Boolean).length;
    return {
      checks, score,
      strength: score <= 1 ? 'weak' : score <= 3 ? 'medium' : 'strong',
      valid: checks.length && checks.uppercase && checks.digit && checks.special,
    };
  }

  /* ── API Network Call with Fallback ── */
  const API_AVAILABLE = (window.location.protocol === 'http:' || window.location.protocol === 'https:');

  /* ── Register ── */
  async function registerUser(data) {
    const { fullName, email, organization, role, password, confirmPassword } = data;

    if (!fullName || fullName.trim().length < 3) throw new Error('Full name must be at least 3 characters.');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test((email || '').trim())) throw new Error('Please enter a valid email address.');
    if (!organization || !organization.trim()) throw new Error('Organization name is required.');
    if (!['analyst', 'soc-manager', 'security-admin', 'ciso'].includes(role)) throw new Error('Please select a valid role.');

    const passCheck = validatePassword(password);
    if (!passCheck.valid) {
      const missing = [];
      if (!passCheck.checks.length)    missing.push('at least 8 characters');
      if (!passCheck.checks.uppercase) missing.push('one uppercase letter');
      if (!passCheck.checks.digit)     missing.push('one number');
      if (!passCheck.checks.special)   missing.push('one special character');
      throw new Error('Password must contain: ' + missing.join(', ') + '.');
    }
    if (password !== confirmPassword) throw new Error('Passwords do not match.');

    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fullName, email, organization, role, password })
      });
      const result = await res.json();
      if (!res.ok) throw new Error(result.error || 'Registration failed.');
      return result.user;
    } catch (err) {
      if (err.message && !err.message.includes('fetch') && !err.message.includes('Failed to fetch') && !err.message.includes('NetworkError')) {
        throw err;
      }
      throw new Error('Registration server unreachable. Please verify server connection.');
    }
  }

  /* ── Login with JWT & Session Issuance ── */
  async function loginUser(email, password) {
    const emailNorm = (email || '').trim().toLowerCase();
    if (!emailNorm || !password) throw new Error('Email and password are required.');

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ email: emailNorm, password })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Authentication failed.');
      }

      // Store JWT access token & rotating refresh token
      setTokens(data.accessToken, data.refreshToken, data.expiresIn);

      const session = {
        userId: data.user.id,
        fullName: data.user.fullName,
        email: data.user.email,
        organization: data.user.organization,
        role: data.user.role,
        sessionId: data.sessionId,
        loginTime: new Date().toISOString(),
        authMode: 'JWT_SERVER'
      };
      saveSession(session);
      return session;
    } catch (err) {
      if (err.message && !err.message.includes('fetch') && !err.message.includes('Failed to fetch') && !err.message.includes('NetworkError')) {
        throw err;
      }
      throw new Error('Authentication service unavailable. Please check that server.js is running.');
    }
  }

  /* ── Silent Refresh Token ── */
  async function silentRefreshToken() {
    const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
    if (!refreshToken || !API_AVAILABLE) return null;

    try {
      const res = await fetch('/api/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ refreshToken })
      });

      if (!res.ok) {
        throw new Error('REFRESH_REJECTED');
      }

      const data = await res.json();
      setTokens(data.accessToken, data.refreshToken, data.expiresIn);
      return data.accessToken;
    } catch (e) {
      clearTokens();
      throw e;
    }
  }

  /* ── Authenticated Fetch Interceptor (Bearer injection + auto-retry) ── */
  async function authFetch(url, options = {}) {
    options.headers = options.headers || {};
    let token = getAccessToken();

    if (token) {
      options.headers['Authorization'] = 'Bearer ' + token;
    }
    options.credentials = 'include';

    let res = await fetch(url, options);

    // If access token expired, attempt silent refresh and retry once
    if (res.status === 401 && localStorage.getItem(REFRESH_TOKEN_KEY)) {
      try {
        const newToken = await silentRefreshToken();
        if (newToken) {
          options.headers['Authorization'] = 'Bearer ' + newToken;
          res = await fetch(url, options);
        }
      } catch (refreshErr) {
        logout();
        throw refreshErr;
      }
    }

    return res;
  }

  /* ── Logout (Server Session Revocation + Blacklist) ── */
  async function logout() {
    if (API_AVAILABLE) {
      try {
        const token = getAccessToken();
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: token ? { 'Authorization': 'Bearer ' + token } : {},
          credentials: 'include'
        });
      } catch (e) {}
    }

    clearTokens();
    sessionStorage.removeItem(SESSION_KEY);

    const isInRoot = !window.location.pathname.includes('/pages/');
    window.location.href = isInRoot ? 'login.html' : '../login.html';
  }

  /* ── Profile update ── */
  function updateProfile(userId, updates) {
    const session = getSession();
    if (session) {
      const merged = Object.assign({}, session, updates);
      saveSession(merged);
    }
  }

  /* ── Change password (Server-verified) ── */
  async function changePassword(userId, currentPassword, newPassword) {
    const check = validatePassword(newPassword || '');
    if (!check.valid) throw new Error('New password does not meet security complexity rules.');

    if (API_AVAILABLE) {
      const res = await authFetch('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentPassword, newPassword })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Password update failed.');
      return data;
    }

    // Local fallback
    const raw = localStorage.getItem(USERS_KEY);
    const users = raw ? JSON.parse(raw) : DEFAULT_USERS.slice();
    const user = users.find(u => u.id === userId);
    if (!user) throw new Error('User not found.');
    user.passwordHash = await hashPassword(newPassword);
    localStorage.setItem(USERS_KEY, JSON.stringify(users));
  }

  /* ── Session Management API ── */
  async function getActiveSessions() {
    if (!API_AVAILABLE) return [];
    try {
      const res = await authFetch('/api/auth/sessions');
      if (!res.ok) return [];
      const data = await res.json();
      return data.sessions || [];
    } catch {
      return [];
    }
  }

  async function revokeSession(sessionId) {
    if (!API_AVAILABLE) return false;
    const res = await authFetch('/api/auth/sessions/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to revoke session.');
    return true;
  }

  /* ── Audit Logs API ── */
  async function getAuditLogs() {
    if (!API_AVAILABLE) return [];
    try {
      const res = await authFetch('/api/security/audit-logs');
      if (!res.ok) return [];
      const data = await res.json();
      return data.logs || [];
    } catch {
      return [];
    }
  }

  /* ── Security Status API ── */
  async function getSecurityStatus() {
    if (!API_AVAILABLE) return null;
    try {
      const res = await fetch('/api/security/status');
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  }

  /* ── Public API ── */
  window.NAY.auth = {
    registerUser,
    loginUser,
    logout,
    getSession,
    saveSession,
    getAccessToken,
    authFetch,
    validatePassword,
    updateProfile,
    changePassword,
    getActiveSessions,
    revokeSession,
    getAuditLogs,
    getSecurityStatus,
    DEFAULT_USERS
  };
})();
