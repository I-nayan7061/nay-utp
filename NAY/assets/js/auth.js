/**
 * auth.js — Authentication Core (No ES Modules — file:// compatible)
 * Uses Web Crypto API SHA-256. Exposed on window.NAY.auth
 */
'use strict';

window.NAY = window.NAY || {};

(function () {
  const USERS_KEY    = 'nay_utp_users';
  const SESSION_KEY  = 'nay_utp_session';
  const LOCK_PREFIX  = 'nay_utp_lock_';
  const MAX_ATTEMPTS = 5;
  const LOCKOUT_MS   = 30000;

  /* ── Crypto ── */
  async function hashPassword(plaintext) {
    const buf  = new TextEncoder().encode(plaintext);
    const hash = await crypto.subtle.digest('SHA-256', buf);
    return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  /* ── Default Demo Users for all roles ── */
  const DEFAULT_USERS = [
    {
      id: 'demo-analyst',
      fullName: 'Aarav Sharma',
      email: 'analyst@nayutp.com',
      organization: 'MIT-ADT Cyber Defense Center',
      role: 'analyst',
      passwordHash: '2ac4757802ddfa9540f285b04d7ba282b55f206b9a4700c11010ebc410cdb4ab', // Demo@1234
      createdAt: '2026-01-01T00:00:00.000Z'
    },
    {
      id: 'demo-soc-manager',
      fullName: 'Priya Verma',
      email: 'manager@nayutp.com',
      organization: 'MIT-ADT SOC Operations',
      role: 'soc-manager',
      passwordHash: '2ac4757802ddfa9540f285b04d7ba282b55f206b9a4700c11010ebc410cdb4ab', // Demo@1234
      createdAt: '2026-01-01T00:00:00.000Z'
    },
    {
      id: 'demo-security-admin',
      fullName: 'Rohan Deshmukh',
      email: 'admin@nayutp.com',
      organization: 'MIT-ADT IT Security',
      role: 'security-admin',
      passwordHash: '2ac4757802ddfa9540f285b04d7ba282b55f206b9a4700c11010ebc410cdb4ab', // Demo@1234
      createdAt: '2026-01-01T00:00:00.000Z'
    },
    {
      id: 'demo-ciso',
      fullName: 'Dr. Vikram Malhotra',
      email: 'ciso@nayutp.com',
      organization: 'MIT-ADT Executive Security Office',
      role: 'ciso',
      passwordHash: '2ac4757802ddfa9540f285b04d7ba282b55f206b9a4700c11010ebc410cdb4ab', // Demo@1234
      createdAt: '2026-01-01T00:00:00.000Z'
    }
  ];

  /* ── Storage ── */
  function getUsers() {
    try {
      const raw = localStorage.getItem(USERS_KEY);
      if (!raw) {
        saveUsers(DEFAULT_USERS);
        return DEFAULT_USERS.slice();
      }
      const parsed = JSON.parse(raw);
      let updated = false;
      DEFAULT_USERS.forEach(def => {
        if (!parsed.some(u => u.email === def.email)) {
          parsed.push(def);
          updated = true;
        }
      });
      if (updated) saveUsers(parsed);
      return parsed;
    } catch {
      return DEFAULT_USERS.slice();
    }
  }
  function saveUsers(u) { localStorage.setItem(USERS_KEY, JSON.stringify(u)); }

  function getSession() {
    try { return JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null'); } catch { return null; }
  }
  function saveSession(s) { sessionStorage.setItem(SESSION_KEY, JSON.stringify(s)); }

  /* ── Lockout ── */
  function lockKey(email) { return LOCK_PREFIX + email.trim().toLowerCase(); }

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

    const users = getUsers();
    if (users.some(u => u.email.toLowerCase() === email.trim().toLowerCase()))
      throw new Error('An account with this email already exists. Please log in.');

    const passwordHash = await hashPassword(password);
    const newUser = {
      id: crypto.randomUUID(), fullName: fullName.trim(),
      email: email.trim().toLowerCase(), organization: organization.trim(),
      role, passwordHash, createdAt: new Date().toISOString(),
    };
    users.push(newUser);
    saveUsers(users);
    return { id: newUser.id, fullName: newUser.fullName, email: newUser.email, organization: newUser.organization, role: newUser.role };
  }

  /* ── Login ── */
  async function loginUser(email, password) {
    const emailNorm = (email || '').trim().toLowerCase();
    const lockout   = getLockout(emailNorm);

    if (lockout.locked) {
      const secsLeft = Math.max(1, Math.ceil((lockout.until - Date.now()) / 1000));
      throw new Error('Account locked due to too many failed attempts. Try again in ' + secsLeft + 's.');
    }
    if (!emailNorm || !password) throw new Error('Email and password are required.');

    const users = getUsers();
    const user  = users.find(u => u.email === emailNorm);
    const hash  = await hashPassword(password);

    if (!user || hash !== user.passwordHash) {
      const ld  = recordFail(emailNorm);
      if (ld.locked) throw new Error('Too many failed attempts. Account locked for 30 seconds.');
      const rem = MAX_ATTEMPTS - ld.attempts;
      throw new Error('Invalid email or password. ' + rem + ' attempt' + (rem !== 1 ? 's' : '') + ' remaining before lockout.');
    }

    clearLockout(emailNorm);
    const session = {
      userId: user.id, fullName: user.fullName, email: user.email,
      organization: user.organization, role: user.role,
      loginTime: new Date().toISOString(),
    };
    saveSession(session);
    return session;
  }

  /* ── Logout ── */
  function logout() {
    sessionStorage.removeItem(SESSION_KEY);
    // Redirect relative to current page location
    const isInRoot = !window.location.pathname.includes('/pages/');
    window.location.href = isInRoot ? 'login.html' : '../login.html';
  }

  /* ── Profile update ── */
  function updateProfile(userId, updates) {
    const users = getUsers();
    const idx   = users.findIndex(u => u.id === userId);
    if (idx === -1) throw new Error('User not found.');
    ['fullName', 'organization', 'role'].forEach(k => { if (updates[k] !== undefined) users[idx][k] = updates[k]; });
    saveUsers(users);
    const session = getSession();
    if (session) {
      const merged = Object.assign({}, session, updates);
      saveSession(merged);
    }
  }

  /* ── Change password ── */
  async function changePassword(userId, currentPassword, newPassword) {
    const check = validatePassword(newPassword || '');
    if (!check.valid) throw new Error('New password does not meet security requirements.');
    const users = getUsers();
    const user  = users.find(u => u.id === userId);
    if (!user) throw new Error('User not found.');
    const currentHash = await hashPassword(currentPassword);
    if (currentHash !== user.passwordHash) throw new Error('Current password is incorrect.');
    if (currentPassword === newPassword) throw new Error('New password must be different from current password.');
    user.passwordHash = await hashPassword(newPassword);
    saveUsers(users);
  }

  /* ── Public API ── */
  window.NAY.auth = {
    registerUser, loginUser, getSession, saveSession,
    logout, validatePassword, updateProfile, changePassword,
    DEFAULT_USERS,
  };
})();
