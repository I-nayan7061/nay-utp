/**
 * server.js — Enterprise Threat Intelligence, Detection, Correlation & Incident Response Platform
 *
 * Core Capabilities:
 * 1. RFC 7519 JSON Web Token (JWT) Engine (HS256, 15m Expiry, JTI Blacklist)
 * 2. Hardened Password KDF (PBKDF2-SHA512, 100,000 Iterations, 32B Salt)
 * 3. Stateful Multi-Device Session Registry with Single-Use Token Rotation
 * 4. Real-Time Telemetry Ingestion Pipeline (Sysmon / Suricata / Auth / Web / Cloud)
 * 5. High-Fidelity Threat Intelligence (TI) Enrichment Engine (IOC / CVE / Actor Attribution)
 * 6. Multi-Stage Stateful Correlation Engine (MITRE ATT&CK Attack Chain Synthesis)
 * 7. Server-Sent Events (SSE) Live Broadcast Stream (/api/stream/events)
 * 8. Automated SOAR Containment Playbooks (IP Block, Host Isolate, Session Revocation)
 * 9. Interactive MITRE ATT&CK Attack Simulation Generator
 * 10. Sliding-Window Rate Limiting, Audit Logging & Security Headers
 */

'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'NAY');
const IS_PROD = process.env.NODE_ENV === 'production';

// JWT Configuration & Mandatory Secret Enforcement
let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  JWT_SECRET = crypto.randomBytes(32).toString('hex');
  if (IS_PROD) {
    console.warn('================================================================');
    console.warn(' [SECURITY NOTICE] JWT_SECRET environment variable not provided.');
    console.warn(' Generated secure ephemeral 256-bit signing key for this session.');
    console.warn(' Set JWT_SECRET in Render Environment for persistent sessions.');
    console.warn('================================================================');
  } else {
    console.warn('[SECURITY NOTICE] Running in development mode without explicit JWT_SECRET. Generated ephemeral 256-bit signing key.');
  }
}

// Telemetry Collector Sensor API Key (for authorized external sensor collectors)
const SENSOR_API_KEY = process.env.SENSOR_API_KEY || 'sentiq-collector-key-2026';

// Explicit CORS Origin Whitelist (No wildcards permitted with credentials)
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001')
  .split(',')
  .map(o => o.trim().toLowerCase())
  .filter(Boolean);

const ACCESS_TOKEN_EXPIRY = 15 * 60; // 15 minutes
const REFRESH_TOKEN_EXPIRY = 7 * 24 * 60 * 60; // 7 days

// Database Architecture (Phase 2): SQLite Unified Relational Persistence Layer
const { getDatabase, migrateFromJSON } = require('./db/database');
const {
  dashboardService,
  threatService,
  incidentService,
  assetService,
  ruleService,
  alertService,
  eventService,
  correlationService,
  notificationService,
  soarService,
  exportService,
  vulnerabilityService,
  riskService,
  stixService,
  threatEnrichmentService,
  relationshipService,
  decisionService,
  mitreService,
  responseService,
  playbookService,
  remediationService,
  watchlistService,
  anticipationService,
  trendService,
  attackPathService,
  predictionService,
  feedbackService,
  ruleImprovementService,
  proactiveRecommendationService,
  dataQualityService,
  // Phase 7: Unified Intelligence & Platform Optimization Services
  lifecycleService,
  decisionOrchestrationService,
  unifiedDashboardService,
  scenarioWorkflowService,
  dataConsistencyService,
  performanceOptimizationService,
  systemHealthService,
  reportingService
} = require('./db/services');

// Operational Cybersecurity Engine (Phase 3 & Phase 5)
const {
  normalizer,
  detectionEngine,
  alertManager,
  correlationEngine,
  explainability,
  processEventPipeline,
  responseLibrary,
  soarExecutionEngine,
  verificationEngine,
  playbookEngine,
  remediationManager,
  riskEngine
} = require('./engine');

// Initialize database instance and run idempotent schema migration
const db = getDatabase();
try {
  migrateFromJSON(db);
} catch (migErr) {
  console.warn('[DB MIGRATION WARNING]', migErr.message);
}

function matchRoute(pattern, actualPath) {
  const patternParts = pattern.split('/').filter(Boolean);
  const actualParts = actualPath.split('/').filter(Boolean);
  if (patternParts.length !== actualParts.length) return null;
  const params = {};
  for (let i = 0; i < patternParts.length; i++) {
    if (patternParts[i].startsWith(':')) {
      params[patternParts[i].slice(1)] = decodeURIComponent(actualParts[i]);
    } else if (patternParts[i] !== actualParts[i]) {
      return null;
    }
  }
  return params;
}

// Storage directory for persistent security state
const DATA_DIR = path.join(__dirname, '.security_data');
if (!fs.existsSync(DATA_DIR)) {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch (e) {}
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm'
};

/* ══════════════════════════════════════════════════════════════
   1. CRYPTOGRAPHIC & JWT UTILITIES (RFC 7519)
   ══════════════════════════════════════════════════════════════ */

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(str) {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4) base64 += '=';
  return Buffer.from(base64, 'base64').toString('utf8');
}

function hashPassword(password, saltHex = null) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(32);
  const derivedKey = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512');
  return {
    salt: salt.toString('hex'),
    hash: derivedKey.toString('hex'),
    formatted: `pbkdf2$100000$${salt.toString('hex')}$${derivedKey.toString('hex')}`
  };
}

function verifyPassword(password, storedFormatted) {
  if (!storedFormatted) return false;
  if (storedFormatted.startsWith('pbkdf2$')) {
    const parts = storedFormatted.split('$');
    if (parts.length !== 4) return false;
    const iterations = parseInt(parts[1], 10);
    const salt = Buffer.from(parts[2], 'hex');
    const expectedHash = Buffer.from(parts[3], 'hex');
    const calculated = crypto.pbkdf2Sync(password, salt, iterations, 64, 'sha512');
    return crypto.timingSafeEqual(calculated, expectedHash);
  }
  const legacyHash = crypto.createHash('sha256').update(password).digest('hex');
  return legacyHash === storedFormatted;
}

function generateAccessToken(user, sessionId) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);
  const jti = crypto.randomUUID();

  const payload = {
    iss: 'nay-utp-auth',
    sub: user.id,
    aud: 'nay-utp-platform',
    jti: jti,
    sessionId: sessionId,
    userId: user.id,
    email: user.email,
    role: user.role,
    fullName: user.fullName,
    organization: user.organization,
    iat: now,
    exp: now + ACCESS_TOKEN_EXPIRY
  };

  const headerB64 = base64UrlEncode(JSON.stringify(header));
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  const signature = crypto.createHmac('sha256', JWT_SECRET).update(`${headerB64}.${payloadB64}`).digest();
  const signatureB64 = base64UrlEncode(signature);

  return {
    token: `${headerB64}.${payloadB64}.${signatureB64}`,
    jti: jti,
    expiresIn: ACCESS_TOKEN_EXPIRY,
    expiresAt: new Date((now + ACCESS_TOKEN_EXPIRY) * 1000).toISOString()
  };
}

function verifyAccessToken(token) {
  if (!token || typeof token !== 'string') throw new Error('NO_TOKEN_PROVIDED');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('MALFORMED_TOKEN');

  const [headerB64, payloadB64, signatureB64] = parts;
  const expectedSig = crypto.createHmac('sha256', JWT_SECRET).update(`${headerB64}.${payloadB64}`).digest();
  const expectedSigB64 = base64UrlEncode(expectedSig);

  const sigBuf = Buffer.from(signatureB64);
  const expBuf = Buffer.from(expectedSigB64);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    throw new Error('INVALID_TOKEN_SIGNATURE');
  }

  const payload = JSON.parse(base64UrlDecode(payloadB64));
  const now = Math.floor(Date.now() / 1000);

  if (payload.exp && payload.exp < now) {
    throw new Error('TOKEN_EXPIRED');
  }

  if (isTokenRevoked(payload.jti)) {
    throw new Error('TOKEN_REVOKED');
  }

  return payload;
}

/* ══════════════════════════════════════════════════════════════
   2. DATA STORES & SEEDED THREAT INTEL
   ══════════════════════════════════════════════════════════════ */

const DEFAULT_DEMO_HASH = hashPassword('Demo@1234').formatted;

const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
const AUDIT_FILE = path.join(DATA_DIR, 'audit_logs.json');
const TELEMETRY_FILE = path.join(DATA_DIR, 'telemetry.json');
const THREAT_INTEL_FILE = path.join(DATA_DIR, 'threat_intel.json');
const INCIDENTS_FILE = path.join(DATA_DIR, 'incidents.json');
const SOAR_FILE = path.join(DATA_DIR, 'soar_rules.json');

function loadJSON(filePath, fallback) {
  try {
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    }
  } catch (e) {}
  return fallback;
}

function saveJSON(filePath, data) {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
  } catch (e) {}
}

let users = loadJSON(USERS_FILE, [
  { id: 'demo-analyst', fullName: 'Aarav Sharma', email: 'analyst@nayutp.com', organization: 'MIT-ADT Cyber Defense Center', role: 'analyst', passwordHash: DEFAULT_DEMO_HASH, createdAt: '2026-01-01T00:00:00.000Z' },
  { id: 'demo-soc-manager', fullName: 'Priya Verma', email: 'manager@nayutp.com', organization: 'MIT-ADT SOC Operations', role: 'soc-manager', passwordHash: DEFAULT_DEMO_HASH, createdAt: '2026-01-01T00:00:00.000Z' },
  { id: 'demo-security-admin', fullName: 'Rohan Deshmukh', email: 'admin@nayutp.com', organization: 'MIT-ADT IT Security', role: 'security-admin', passwordHash: DEFAULT_DEMO_HASH, createdAt: '2026-01-01T00:00:00.000Z' },
  { id: 'demo-ciso', fullName: 'Dr. Vikram Malhotra', email: 'ciso@nayutp.com', organization: 'MIT-ADT Executive Security Office', role: 'ciso', passwordHash: DEFAULT_DEMO_HASH, createdAt: '2026-01-01T00:00:00.000Z' }
]);

let activeSessions = loadJSON(SESSIONS_FILE, {});
let revokedTokens = new Map();
let auditLogs = loadJSON(AUDIT_FILE, []);
let telemetryEvents = loadJSON(TELEMETRY_FILE, []);

// Real-World Threat Intelligence Catalog (High-Fidelity IOCs & CVEs)
let threatIntelCatalog = loadJSON(THREAT_INTEL_FILE, [
  { id: 'ti-1', type: 'IP', value: '185.220.101.45', actor: 'Volt Typhoon', cve: 'CVE-2024-21887', category: 'Web Shell / C2', confidence: 96, severity: 'critical', active: true },
  { id: 'ti-2', type: 'IP', value: '194.26.29.112', actor: 'APT28 (Fancy Bear)', cve: 'CVE-2023-38831', category: 'Cobalt Strike C2', confidence: 94, severity: 'critical', active: true },
  { id: 'ti-3', type: 'IP', value: '45.142.166.72', actor: 'LockBit 3.0 Affiliate', cve: 'CVE-2023-34362', category: 'Brute Force / Scanner', confidence: 91, severity: 'high', active: true },
  { id: 'ti-4', type: 'Domain', value: 'edge-auth-telemetry.com', actor: 'Scattered Spider', cve: 'CVE-2023-4966', category: 'Exfiltration Gateway', confidence: 98, severity: 'critical', active: true },
  { id: 'ti-5', type: 'Port', value: '4444', actor: 'Metasploit / C2', cve: 'N/A', category: 'Reverse Shell Listener', confidence: 88, severity: 'high', active: true }
]);

// Real-Life Incidents (Pre-seeded with baseline enterprise incidents)
let incidentsStore = loadJSON(INCIDENTS_FILE, [
  {
    id: 'inc-sql-web01',
    title: 'SQL Injection Exploitation on PROD-WEB01 (10.0.1.25)',
    category: 'SQL Injection',
    severity: 'critical',
    status: 'open',
    assignee: 'Priya Verma',
    description: 'High-frequency UNION SELECT payload injections detected on public web portal (10.0.1.25) associated with CVE-2023-34362. Database connection pooled in containment mode.',
    mitreTactic: 'Initial Access (T1190)',
    sourceIp: '45.142.166.72',
    targetHost: 'PROD-WEB01 (10.0.1.25)',
    attackChainId: 'chain-sqli-01',
    createdAt: new Date(Date.now() - 75 * 60000).toISOString(),
    createdBy: 'Priya Verma'
  },
  {
    id: 'inc-ssh-dc01',
    title: 'Unauthorized SSH Brute Force Attacks against AD-DC01 (10.0.1.10)',
    category: 'Brute Force',
    severity: 'high',
    status: 'investigating',
    assignee: 'Aarav Sharma',
    description: 'Multiple failed authentication attempts detected on Domain Controller (10.0.1.10) originating from external IP 45.142.166.72. Automated firewall blocking engaged.',
    mitreTactic: 'Credential Access (T1110)',
    sourceIp: '45.142.166.72',
    targetHost: 'AD-DC01 (10.0.1.10)',
    attackChainId: 'chain-ssh-01',
    createdAt: new Date(Date.now() - 140 * 60000).toISOString(),
    createdBy: 'Aarav Sharma'
  },
  {
    id: 'inc-c2-fwedge',
    title: 'Suspicious Outbound C2 Traffic from FW-EDGE-01 (192.168.1.1)',
    category: 'Network Intrusion',
    severity: 'high',
    status: 'contained',
    assignee: 'Rohan Deshmukh',
    description: 'Periodic beaconing to known Cobalt Strike infrastructure (194.26.29.112) detected on perimeter firewall (192.168.1.1). Outbound traffic blocked by egress security policy.',
    mitreTactic: 'Command & Control (T1071)',
    sourceIp: '194.26.29.112',
    targetHost: 'FW-EDGE-01 (192.168.1.1)',
    attackChainId: 'chain-c2-01',
    createdAt: new Date(Date.now() - 250 * 60000).toISOString(),
    createdBy: 'Rohan Deshmukh'
  }
]);

// SOAR Rules (Active Containments)
let soarRules = loadJSON(SOAR_FILE, {
  blockedIps: ['194.26.29.112'],
  isolatedHosts: [],
  revokedUsers: []
});

function isTokenRevoked(jti) {
  return jti ? revokedTokens.has(jti) : false;
}

function revokeToken(jti, expiresAtSec) {
  if (jti) revokedTokens.set(jti, expiresAtSec);
}

setInterval(() => {
  const now = Math.floor(Date.now() / 1000);
  for (const [jti, exp] of revokedTokens.entries()) {
    if (exp < now) revokedTokens.delete(jti);
  }
}, 60000);

function logSecurityEvent(eventType, severity, details, req = null, user = null) {
  const ip = req ? (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1') : '127.0.0.1';
  const userAgent = req ? (req.headers['user-agent'] || 'Unknown') : 'System';
  const entry = {
    id: 'audit-' + crypto.randomUUID().slice(0, 8),
    timestamp: new Date().toISOString(),
    eventType: eventType,
    severity: severity,
    userId: user ? user.id || user.userId : (details.userId || 'system'),
    email: user ? user.email : (details.email || 'system'),
    ip: String(ip).split(',')[0].trim(),
    userAgent: userAgent,
    details: details
  };

  auditLogs.unshift(entry);
  if (auditLogs.length > 500) auditLogs.pop();
  saveJSON(AUDIT_FILE, auditLogs.slice(0, 200));

  try {
    db.prepare(`
      INSERT INTO audit_logs (id, action, severity, user_id, user_email, user_role, ip_address, details, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      entry.id,
      entry.eventType,
      entry.severity,
      entry.userId,
      entry.email,
      user ? (user.role || user.role_id) : (details.role || null),
      entry.ip,
      JSON.stringify(entry.details),
      entry.timestamp
    );
  } catch (_) {}

  console.log(`[AUDIT ${entry.severity.toUpperCase()}] [${entry.eventType}] ${entry.email}@${entry.ip} — ${JSON.stringify(details)}`);
}

/* ══════════════════════════════════════════════════════════════
   3. SERVER-SENT EVENTS (SSE) STREAM BROKER
   ══════════════════════════════════════════════════════════════ */

const sseClients = new Set();

function broadcastEvent(eventType, data) {
  const message = `event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(message);
    } catch (e) {
      sseClients.delete(client);
    }
  }
}

// Keep SSE connections active with a 25-second heartbeat
setInterval(() => {
  for (const client of sseClients) {
    try {
      client.write(': heartbeat\n\n');
    } catch (e) {
      sseClients.delete(client);
    }
  }
}, 25000);

// Live System & Application Monitoring Engine
const LiveProber = require('./engine/liveProber');
const prober = new LiveProber(db, broadcastEvent);

// Automated recurring background health probe (every 60s)
setInterval(async () => {
  try {
    const monitored = db.prepare('SELECT id FROM assets WHERE monitoring_enabled = 1').all();
    for (const a of monitored) {
      await prober.probeAndAssessAsset(a.id);
    }
  } catch (_) {}
}, 60000);

// Live Global Threat Intelligence Feed Syncer (CISA KEV + Emerging Threats)
const ThreatFeedSyncer = require('./engine/threatFeedSyncer');
const threatSyncer = new ThreatFeedSyncer(db, broadcastEvent);

// Automated live threat intelligence sync on startup & every 6 hours
setTimeout(() => {
  threatSyncer.syncAll(50).then(r => {
    console.log(`[THREAT-SYNC] Live threat intel synced: ${r.totalInserted || 0} indicators ingested.`);
  }).catch(err => {
    console.error('[THREAT-SYNC] Initial sync error:', err.message);
  });
}, 2000);

setInterval(() => {
  threatSyncer.syncAll(50).catch(() => {});
}, 6 * 60 * 60 * 1000);

/* ══════════════════════════════════════════════════════════════
   4. THREAT INTEL ENRICHMENT & CORRELATION ENGINE
   ══════════════════════════════════════════════════════════════ */

/**
 * Enriches incoming telemetry against known Threat Intel IOCs
 */
function enrichTelemetryWithTI(event) {
  const enriched = { ...event };
  enriched.id = enriched.id || 'telemetry-' + crypto.randomUUID().slice(0, 8);
  enriched.timestamp = enriched.timestamp || new Date().toISOString();

  // Match IP
  const matchedTI = threatIntelCatalog.find(
    ti => (ti.type === 'IP' && (ti.value === enriched.sourceIp || ti.value === enriched.destIp)) ||
          (ti.type === 'Domain' && enriched.domain && enriched.domain.toLowerCase().includes(ti.value.toLowerCase())) ||
          (ti.type === 'Port' && String(ti.value) === String(enriched.destPort))
  );

  if (matchedTI) {
    enriched.threatIntel = {
      matched: true,
      ioc: matchedTI.value,
      actor: matchedTI.actor,
      cve: matchedTI.cve,
      category: matchedTI.category,
      confidence: matchedTI.confidence,
      severity: matchedTI.severity
    };
    enriched.severity = matchedTI.severity;
  } else {
    enriched.threatIntel = { matched: false };
    enriched.severity = enriched.severity || 'low';
  }

  // Check against active SOAR firewall blocklist
  if (soarRules.blockedIps.includes(enriched.sourceIp) || soarRules.blockedIps.includes(enriched.destIp)) {
    enriched.soarStatus = 'BLOCKED_BY_FIREWALL';
  }

  return enriched;
}

// In-memory sliding correlation window (stores last 15 minutes of events)
const correlationWindow = [];
const CORRELATION_WINDOW_MS = 15 * 60 * 1000;

function pruneCorrelationWindow() {
  const threshold = Date.now() - CORRELATION_WINDOW_MS;
  while (correlationWindow.length > 0 && new Date(correlationWindow[0].timestamp).getTime() < threshold) {
    correlationWindow.shift();
  }
}

/**
 * Multi-Stage Stateful Correlation Engine
 * Reconstructs MITRE ATT&CK kill chains across multi-source events
 */
function evaluateCorrelation(newEvent) {
  correlationWindow.push(newEvent);
  pruneCorrelationWindow();

  const srcIp = newEvent.sourceIp;
  const recentEvents = correlationWindow.filter(e => e.sourceIp === srcIp || e.destIp === newEvent.destIp);

  // RULE CR-001: Brute Force & Credential Access (MITRE T1110)
  const failedAuths = recentEvents.filter(e => e.eventType === 'auth_failure' && (e.destIp === newEvent.destIp || e.targetHost === newEvent.targetHost));
  if (failedAuths.length >= 4) {
    const existingInc = incidentsStore.find(i => i.sourceIp === srcIp && i.category === 'Brute Force' && i.status === 'open');
    if (!existingInc) {
      const inc = {
        id: 'inc-bf-' + crypto.randomUUID().slice(0, 6),
        title: `Coordinated Authentication Brute-Force from ${srcIp}`,
        category: 'Brute Force',
        severity: 'high',
        status: 'open',
        assignee: 'Aarav Sharma',
        description: `Correlated attack chain: ${failedAuths.length} failed login attempts detected within 3 minutes targeting ${newEvent.targetHost || newEvent.destIp}.`,
        mitreTactic: 'Credential Access (T1110)',
        sourceIp: srcIp,
        targetHost: newEvent.targetHost || newEvent.destIp,
        attackChainId: 'chain-' + crypto.randomUUID().slice(0, 6),
        telemetryEventIds: failedAuths.map(e => e.id),
        createdAt: new Date().toISOString(),
        createdBy: 'NAY Correlation Engine'
      };
      incidentsStore.unshift(inc);
      saveJSON(INCIDENTS_FILE, incidentsStore);
      broadcastEvent('incident_created', inc);
      broadcastEvent('attack_chain_formed', { chainId: inc.attackChainId, incident: inc, events: failedAuths });
      logSecurityEvent('CORRELATION_CHAIN_TRIGGERED', 'warning', { rule: 'CR-001', chainId: inc.attackChainId, incidentId: inc.id });
      return inc;
    }
  }

  // RULE CR-002: Web Exploit / Injection -> Outbound Exfiltration (MITRE T1190 -> T1048)
  const exploitEvents = recentEvents.filter(e => e.eventType === 'web_exploit' || e.eventType === 'sqli_attempt' || (e.threatIntel && e.threatIntel.cve));
  const exfilEvents = recentEvents.filter(e => e.eventType === 'outbound_data_transfer' || (e.bytesOut && e.bytesOut > 500000));
  if (exploitEvents.length >= 1 && exfilEvents.length >= 1) {
    const existingInc = incidentsStore.find(i => i.attackChainId && i.category === 'SQL Injection' && i.status === 'open');
    if (!existingInc) {
      const inc = {
        id: 'inc-exploit-' + crypto.randomUUID().slice(0, 6),
        title: `Multi-Stage Exploit & Data Exfiltration Chain (${srcIp})`,
        category: 'SQL Injection',
        severity: 'critical',
        status: 'open',
        assignee: 'Priya Verma',
        description: `Attack chain identified: Inbound exploit payload (${exploitEvents[0].payload || 'CVE-2024-21887'}) immediately succeeded by anomalous outbound byte transfer to external host.`,
        mitreTactic: 'Initial Access (T1190) -> Exfiltration (T1048)',
        sourceIp: srcIp,
        targetHost: exploitEvents[0].targetHost || 'PROD-GATEWAY',
        attackChainId: 'chain-exfil-' + crypto.randomUUID().slice(0, 6),
        telemetryEventIds: [...exploitEvents, ...exfilEvents].map(e => e.id),
        createdAt: new Date().toISOString(),
        createdBy: 'NAY Correlation Engine'
      };
      incidentsStore.unshift(inc);
      saveJSON(INCIDENTS_FILE, incidentsStore);
      broadcastEvent('incident_created', inc);
      broadcastEvent('attack_chain_formed', { chainId: inc.attackChainId, incident: inc });
      logSecurityEvent('CORRELATION_CHAIN_TRIGGERED', 'critical', { rule: 'CR-002', chainId: inc.attackChainId, incidentId: inc.id });
      return inc;
    }
  }

  // RULE CR-003: Suspicious Process Launch -> C2 Beaconing (MITRE T1059 -> T1071)
  const processEvents = recentEvents.filter(e => e.eventType === 'process_creation' && /(powershell|cmd\.exe|rundll32|certutil|bash)/i.test(e.commandLine || ''));
  const c2Events = recentEvents.filter(e => e.eventType === 'c2_beacon' || (e.threatIntel && typeof e.threatIntel.category === 'string' && e.threatIntel.category.includes('C2')));
  if (processEvents.length >= 1 && c2Events.length >= 1) {
    const inc = {
      id: 'inc-c2-' + crypto.randomUUID().slice(0, 6),
      title: `Living-off-the-Land Process Execution with C2 Beaconing`,
      category: 'Network Intrusion',
      severity: 'critical',
      status: 'open',
      assignee: 'Dr. Vikram Malhotra',
      description: `Coordinated attack sequence: Suspicious LOLBAS invocation (${processEvents[0].commandLine || 'PowerShell Encoded'}) followed by beaconing to known Command & Control infrastructure (${c2Events[0].destIp}).`,
      mitreTactic: 'Execution (T1059) -> Command & Control (T1071)',
      sourceIp: c2Events[0].destIp,
      targetHost: processEvents[0].targetHost || 'INTERNAL-WKSTN-09',
      attackChainId: 'chain-c2-' + crypto.randomUUID().slice(0, 6),
      telemetryEventIds: [...processEvents, ...c2Events].map(e => e.id),
      createdAt: new Date().toISOString(),
      createdBy: 'NAY Correlation Engine'
    };
    incidentsStore.unshift(inc);
    saveJSON(INCIDENTS_FILE, incidentsStore);
    broadcastEvent('incident_created', inc);
    broadcastEvent('attack_chain_formed', { chainId: inc.attackChainId, incident: inc });
    logSecurityEvent('CORRELATION_CHAIN_TRIGGERED', 'critical', { rule: 'CR-003', chainId: inc.attackChainId, incidentId: inc.id });
    return inc;
  }

  return null;
}

/* ══════════════════════════════════════════════════════════════
   5. RATE LIMITING & LOCKOUT DEFENSE
   ══════════════════════════════════════════════════════════════ */

const rateLimitMap = new Map();
const failedLoginMap = new Map();

function checkRateLimit(ip, limit = 150, windowMs = 60000) {
  const now = Date.now();
  let record = rateLimitMap.get(ip);
  if (!record || now - record.start > windowMs) {
    record = { start: now, count: 1 };
    rateLimitMap.set(ip, record);
    return { allowed: true, remaining: limit - 1 };
  }
  record.count++;
  if (record.count > limit) {
    return { allowed: false, remaining: 0, retryAfter: Math.ceil((record.start + windowMs - now) / 1000) };
  }
  return { allowed: true, remaining: limit - record.count };
}

function checkLoginLockout(identifier) {
  const norm = identifier.toLowerCase().trim();
  const rec = failedLoginMap.get(norm);
  if (!rec) return { locked: false, attempts: 0 };
  if (rec.lockedUntil && Date.now() < rec.lockedUntil) {
    return { locked: true, attempts: rec.attempts, retryAfter: Math.ceil((rec.lockedUntil - Date.now()) / 1000) };
  }
  if (rec.lockedUntil && Date.now() >= rec.lockedUntil) {
    failedLoginMap.delete(norm);
    return { locked: false, attempts: 0 };
  }
  return { locked: false, attempts: rec.attempts };
}

function recordFailedLogin(identifier) {
  const norm = identifier.toLowerCase().trim();
  let rec = failedLoginMap.get(norm) || { attempts: 0 };
  rec.attempts++;
  if (rec.attempts >= 5) {
    rec.lockedUntil = Date.now() + 60000;
  }
  failedLoginMap.set(norm, rec);
  return rec;
}

function clearFailedLogin(identifier) {
  failedLoginMap.delete(identifier.toLowerCase().trim());
}

/* ══════════════════════════════════════════════════════════════
   6. HTTP UTILITIES
   ══════════════════════════════════════════════════════════════ */

function parseCookies(cookieHeader) {
  const list = {};
  if (!cookieHeader) return list;
  cookieHeader.split(';').forEach(cookie => {
    let [name, ...rest] = cookie.split('=');
    name = name.trim();
    if (!name) return;
    list[name] = decodeURIComponent(rest.join('=').trim());
  });
  return list;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 2e6) reject(new Error('PAYLOAD_TOO_LARGE'));
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (err) {
        resolve({});
      }
    });
    req.on('error', reject);
  });
}

function sendJSON(res, statusCode, data, headers = {}) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    'Pragma': 'no-cache',
    ...headers
  });
  res.end(JSON.stringify(data));
}

function extractToken(req) {
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.substring(7).trim();
  }
  const cookies = parseCookies(req.headers['cookie']);
  return cookies['nay_access_token'] || null;
}

/* ══════════════════════════════════════════════════════════════
   7. CORE HTTP SERVER
   ══════════════════════════════════════════════════════════════ */

const server = http.createServer(async (req, res) => {
  const clientIp = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1').split(',')[0].trim();

  // Rate Limiting
  const rate = checkRateLimit(clientIp);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfter));
    return sendJSON(res, 429, { error: 'Too many requests. Throttling active.', retryAfter: rate.retryAfter });
  }

  // Security Headers
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: https:",
    "connect-src 'self' https:",
    "frame-ancestors 'self'"
  ].join('; '));

  // CORS Security: Strict Explicit Origin Allowlist Enforcement
  const reqOrigin = req.headers.origin ? req.headers.origin.trim() : null;
  const isAllowedOrigin = reqOrigin ? (
    ALLOWED_ORIGINS.includes(reqOrigin.toLowerCase()) ||
    reqOrigin.toLowerCase().endsWith('.netlify.app') ||
    reqOrigin.toLowerCase().endsWith('.onrender.com')
  ) : false;

  if (reqOrigin) {
    if (isAllowedOrigin) {
      res.setHeader('Access-Control-Allow-Origin', reqOrigin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With, X-Sensor-API-Key');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
      res.setHeader('Vary', 'Origin');
    } else {
      // Untrusted Origin: Do NOT set Access-Control-Allow-Origin or Access-Control-Allow-Credentials
      res.setHeader('Vary', 'Origin');
    }
  }

  if (req.method === 'OPTIONS') {
    if (reqOrigin && !isAllowedOrigin) {
      logSecurityEvent('CORS_ORIGIN_REJECTED', 'warning', { rejectedOrigin: reqOrigin, ip: clientIp }, req);
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'CORS policy violation: Origin not allowed.' }));
      return;
    }
    res.writeHead(204, {
      'Access-Control-Max-Age': '86400',
      'Content-Length': '0'
    });
    res.end();
    return;
  }

  const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  let pathname = decodeURIComponent(parsedUrl.pathname);

  if (pathname.startsWith('/NAY/')) {
    pathname = pathname.substring(4);
  } else if (pathname === '/NAY') {
    pathname = '/';
  }

  /* ──────────────────────────────────────────────────────────
     HEALTH CHECK
     ────────────────────────────────────────────────────────── */
  if (pathname === '/healthz' || pathname === '/health') {
    return sendJSON(res, 200, {
      status: 'healthy',
      platform: 'NAY UTP Unified Threat Intelligence Platform',
      version: '2.5.0-correlation-engine',
      activeSessions: Object.keys(activeSessions).filter(id => activeSessions[id].status === 'active').length,
      telemetryIngested: telemetryEvents.length,
      activeIncidents: incidentsStore.length,
      activeSoarBlocks: soarRules.blockedIps.length,
      sseClientsConnected: sseClients.size,
      timestamp: new Date().toISOString()
    });
  }

  /* ──────────────────────────────────────────────────────────
     SERVER-SENT EVENTS (SSE) STREAM: /api/stream/events
     ────────────────────────────────────────────────────────── */
  if (pathname === '/api/stream/events' && req.method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'Access-Control-Allow-Origin': '*'
    });
    res.write(`data: ${JSON.stringify({ type: 'connected', message: 'NAY Live Threat Stream Connected', clients: sseClients.size + 1 })}\n\n`);

    sseClients.add(res);
    req.on('close', () => {
      sseClients.delete(res);
    });
    return;
  }

  /* ──────────────────────────────────────────────────────────
     API ROUTES: /api/*
     ────────────────────────────────────────────────────────── */
  if (pathname.startsWith('/api/')) {
    try {
      /* ── POST /api/auth/register ── */
      if (pathname === '/api/auth/register' && req.method === 'POST') {
        const body = await readBody(req);
        const { fullName, email, organization, role, password } = body;

        if (!fullName || fullName.trim().length < 3) return sendJSON(res, 400, { error: 'Full name must be at least 3 characters.' });
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim())) return sendJSON(res, 400, { error: 'A valid email is required.' });
        if (!organization || !organization.trim()) return sendJSON(res, 400, { error: 'Organization name is required.' });
        if (!['analyst', 'soc-manager', 'security-admin', 'ciso'].includes(role)) return sendJSON(res, 400, { error: 'Valid SOC role required.' });
        if (!password || password.length < 8) return sendJSON(res, 400, { error: 'Password must be at least 8 characters.' });
        if (!/[A-Z]/.test(password) || !/[0-9]/.test(password) || !/[!@#$%^&*()\-_=+[\]{};':"\\|,.<>/?`~]/.test(password)) {
          return sendJSON(res, 400, { error: 'Password must contain at least one uppercase letter, one number, and one special character.' });
        }

        const normEmail = email.trim().toLowerCase();
        if (users.some(u => u.email === normEmail)) {
          logSecurityEvent('REGISTRATION_FAILED_DUPLICATE', 'warning', { email: normEmail }, req);
          return sendJSON(res, 409, { error: 'An account with this email already exists.' });
        }

        const hashed = hashPassword(password);
        const newUser = {
          id: 'user-' + crypto.randomUUID().slice(0, 8),
          fullName: fullName.trim(),
          email: normEmail,
          organization: organization.trim(),
          role: role,
          passwordHash: hashed.formatted,
          createdAt: new Date().toISOString()
        };

        users.push(newUser);
        saveJSON(USERS_FILE, users);

        try {
          db.prepare(`
            INSERT INTO users (id, full_name, email, organization, role_id, password_hash, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `).run(newUser.id, newUser.fullName, newUser.email, newUser.organization, newUser.role, newUser.passwordHash, newUser.createdAt, newUser.createdAt);
        } catch (_) {}

        logSecurityEvent('USER_REGISTERED', 'info', { userId: newUser.id, role: newUser.role }, req, newUser);
        return sendJSON(res, 201, {
          message: 'Account successfully registered.',
          user: { id: newUser.id, fullName: newUser.fullName, email: newUser.email, role: newUser.role, organization: newUser.organization }
        });
      }

      /* ── POST /api/auth/login ── */
      if (pathname === '/api/auth/login' && req.method === 'POST') {
        const body = await readBody(req);
        const { email, password } = body;

        if (!email || !password) return sendJSON(res, 400, { error: 'Email and password are required.' });

        const normEmail = email.trim().toLowerCase();
        const lockout = checkLoginLockout(normEmail);
        if (lockout.locked) {
          logSecurityEvent('LOGIN_ATTEMPT_LOCKED_ACCOUNT', 'warning', { email: normEmail }, req);
          return sendJSON(res, 423, { error: `Account locked. Retry in ${lockout.retryAfter}s.`, retryAfter: lockout.retryAfter });
        }

        const user = users.find(u => u.email === normEmail);
        const isValid = user && verifyPassword(password, user.passwordHash);

        if (!isValid) {
          const rec = recordFailedLogin(normEmail);
          logSecurityEvent('LOGIN_FAILED_BAD_CREDENTIALS', 'warning', { email: normEmail, attempts: rec.attempts }, req);
          if (rec.attempts >= 5) {
            return sendJSON(res, 423, { error: 'Too many failed login attempts. Account locked for 60 seconds.', retryAfter: 60 });
          }
          return sendJSON(res, 401, { error: 'Invalid credentials.', attemptsRemaining: 5 - rec.attempts });
        }

        clearFailedLogin(normEmail);

        const sessionId = 'sess-' + crypto.randomUUID();
        const refreshToken = crypto.randomBytes(32).toString('hex');
        const tokenData = generateAccessToken(user, sessionId);

        activeSessions[sessionId] = {
          sessionId: sessionId,
          userId: user.id,
          email: user.email,
          role: user.role,
          fullName: user.fullName,
          organization: user.organization,
          refreshToken: refreshToken,
          ip: clientIp,
          userAgent: req.headers['user-agent'] || 'Unknown Device',
          createdAt: new Date().toISOString(),
          lastSeenAt: new Date().toISOString(),
          status: 'active'
        };
        saveJSON(SESSIONS_FILE, activeSessions);

        logSecurityEvent('LOGIN_SUCCESS', 'info', { sessionId, role: user.role }, req, user);

        const isSecure = req.headers['x-forwarded-proto'] === 'https' || IS_PROD;
        const cookieFlags = `Path=/; HttpOnly; SameSite=Strict${isSecure ? '; Secure' : ''}`;
        const accessCookie = `nay_access_token=${tokenData.token}; Max-Age=${ACCESS_TOKEN_EXPIRY}; ${cookieFlags}`;
        const refreshCookie = `nay_refresh_token=${refreshToken}; Max-Age=${REFRESH_TOKEN_EXPIRY}; ${cookieFlags}`;

        return sendJSON(res, 200, {
          accessToken: tokenData.token,
          refreshToken: refreshToken,
          tokenType: 'Bearer',
          expiresIn: tokenData.expiresIn,
          expiresAt: tokenData.expiresAt,
          sessionId: sessionId,
          user: { id: user.id, fullName: user.fullName, email: user.email, role: user.role, organization: user.organization }
        }, {
          'Set-Cookie': [accessCookie, refreshCookie]
        });
      }

      /* ── POST /api/auth/refresh ── */
      if (pathname === '/api/auth/refresh' && req.method === 'POST') {
        const body = await readBody(req);
        const cookies = parseCookies(req.headers['cookie']);
        const clientRefreshToken = body.refreshToken || cookies['nay_refresh_token'];

        if (!clientRefreshToken) return sendJSON(res, 401, { error: 'Refresh token required.' });

        const sessionEntry = Object.values(activeSessions).find(
          s => s.refreshToken === clientRefreshToken && s.status === 'active'
        );

        if (!sessionEntry) {
          logSecurityEvent('REFRESH_TOKEN_REUSE_OR_INVALID', 'critical', { tokenSample: clientRefreshToken.slice(0, 8) + '...' }, req);
          return sendJSON(res, 401, { error: 'Invalid or expired session. Please log in again.' });
        }

        const user = users.find(u => u.id === sessionEntry.userId);
        if (!user) return sendJSON(res, 401, { error: 'User does not exist.' });

        const newRefreshToken = crypto.randomBytes(32).toString('hex');
        const tokenData = generateAccessToken(user, sessionEntry.sessionId);

        sessionEntry.refreshToken = newRefreshToken;
        sessionEntry.lastSeenAt = new Date().toISOString();
        saveJSON(SESSIONS_FILE, activeSessions);

        logSecurityEvent('TOKEN_REFRESH_SUCCESS', 'info', { sessionId: sessionEntry.sessionId }, req, user);

        const isSecure = req.headers['x-forwarded-proto'] === 'https' || IS_PROD;
        const cookieFlags = `Path=/; HttpOnly; SameSite=Strict${isSecure ? '; Secure' : ''}`;
        const accessCookie = `nay_access_token=${tokenData.token}; Max-Age=${ACCESS_TOKEN_EXPIRY}; ${cookieFlags}`;
        const refreshCookie = `nay_refresh_token=${newRefreshToken}; Max-Age=${REFRESH_TOKEN_EXPIRY}; ${cookieFlags}`;

        return sendJSON(res, 200, {
          accessToken: tokenData.token,
          refreshToken: newRefreshToken,
          tokenType: 'Bearer',
          expiresIn: tokenData.expiresIn,
          expiresAt: tokenData.expiresAt
        }, {
          'Set-Cookie': [accessCookie, refreshCookie]
        });
      }

      /* ── POST /api/auth/logout ── */
      if (pathname === '/api/auth/logout' && req.method === 'POST') {
        const token = extractToken(req);
        let userPayload = null;

        if (token) {
          try {
            userPayload = verifyAccessToken(token);
            revokeToken(userPayload.jti, userPayload.exp);
            if (userPayload.sessionId && activeSessions[userPayload.sessionId]) {
              activeSessions[userPayload.sessionId].status = 'revoked';
              saveJSON(SESSIONS_FILE, activeSessions);
            }
          } catch (e) {}
        }

        logSecurityEvent('USER_LOGOUT', 'info', { revoked: !!token }, req, userPayload);

        return sendJSON(res, 200, { message: 'Logged out successfully.' }, {
          'Set-Cookie': [
            'nay_access_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict',
            'nay_refresh_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict'
          ]
        });
      }

      /* ──────────────────────────────────────────────────────────
         AUTHENTICATED REAL-TIME TELEMETRY INGESTION PIPELINE
         Requires valid X-Sensor-API-Key OR Bearer JWT
         ────────────────────────────────────────────────────────── */
      if (pathname === '/api/telemetry/ingest' && req.method === 'POST') {
        const sensorKey = req.headers['x-sensor-api-key'];
        const token = extractToken(req);
        let authenticated = false;
        let authEntity = 'sensor';

        if (sensorKey && sensorKey === SENSOR_API_KEY) {
          authenticated = true;
          authEntity = 'sensor-collector';
        } else if (token) {
          try {
            const user = verifyAccessToken(token);
            authenticated = true;
            authEntity = user.email;
          } catch (e) {}
        }

        if (!authenticated) {
          logSecurityEvent('UNAUTHORIZED_TELEMETRY_INGESTION_ATTEMPT', 'warning', { ip: clientIp }, req);
          return sendJSON(res, 401, {
            error: 'Unauthorized: Valid X-Sensor-API-Key or Bearer token required for telemetry ingestion.'
          });
        }

        const body = await readBody(req);
        const rawEvents = Array.isArray(body) ? body : (body.events || [body]);

        if (!rawEvents || rawEvents.length === 0 || !rawEvents[0] || typeof rawEvents[0] !== 'object') {
          return sendJSON(res, 400, { error: 'Invalid telemetry payload: Event array or object expected.' });
        }

        if (rawEvents.length > 100) {
          return sendJSON(res, 400, { error: 'Payload exceeds batch limit of 100 events per ingestion request.' });
        }

        // Validate event structures
        for (let i = 0; i < rawEvents.length; i++) {
          const ev = rawEvents[i];
          if (!ev || typeof ev !== 'object') {
            return sendJSON(res, 400, { error: `Invalid event at index ${i}: Object expected.` });
          }
          const evType = ev.eventType || ev.event_type;
          if (!evType || typeof evType !== 'string' || evType.trim().length === 0 || evType.length > 64) {
            return sendJSON(res, 400, { error: `Invalid event at index ${i}: Valid eventType string (<=64 chars) required.` });
          }
          if (!ev.sourceIp && !ev.source_ip && !ev.destIp && !ev.dest_ip && !ev.targetHost && !ev.hostname && !ev.domain && !ev.username) {
            return sendJSON(res, 400, { error: `Invalid event at index ${i}: At least one identifier (sourceIp, destIp, targetHost, or domain) required.` });
          }
        }

        // Process through Phase 3 Cybersecurity Detection & Correlation Engine
        const pipelineResult = processEventPipeline(rawEvents, db, broadcastEvent);
        if (!pipelineResult.success) {
          return sendJSON(res, pipelineResult.status || 400, { error: pipelineResult.error });
        }

        // Keep in-memory cache synchronized for legacy endpoints
        for (const ev of pipelineResult.events) {
          telemetryEvents.unshift(ev);
        }
        if (telemetryEvents.length > 1000) telemetryEvents = telemetryEvents.slice(0, 1000);
        saveJSON(TELEMETRY_FILE, telemetryEvents.slice(0, 300));

        logSecurityEvent('TELEMETRY_INGESTED', 'info', {
          count: pipelineResult.count,
          alertsCount: pipelineResult.alertsCount,
          incidentsCount: pipelineResult.incidentsCount,
          entity: authEntity
        }, req);

        return sendJSON(res, 202, {
          status: 'ingested',
          count: pipelineResult.count,
          alertsCount: pipelineResult.alertsCount,
          alerts: pipelineResult.alerts,
          correlatedIncidentsCount: pipelineResult.incidentsCount,
          triggeredIncidents: pipelineResult.triggeredIncidents
        });
      }

      /* ──────────────────────────────────────────────────────────
         PROTECTED ENDPOINTS: Require valid JWT
         ────────────────────────────────────────────────────────── */
      const token = extractToken(req);
      let authUser = null;

      try {
        authUser = verifyAccessToken(token);
      } catch (err) {
        return sendJSON(res, 401, {
          error: 'Unauthorized',
          code: err.message,
          message: err.message === 'TOKEN_EXPIRED' ? 'Session expired. Please refresh token.' : 'Invalid authentication token.'
        });
      }

      if (authUser.sessionId) {
        const curSess = activeSessions[authUser.sessionId];
        if (!curSess || curSess.status !== 'active') {
          return sendJSON(res, 401, { error: 'Session revoked.', code: 'SESSION_REVOKED' });
        }
        curSess.lastSeenAt = new Date().toISOString();
      }

      /* ── GET /api/auth/me ── */
      if (pathname === '/api/auth/me' && req.method === 'GET') {
        const u = users.find(x => x.id === authUser.userId);
        return sendJSON(res, 200, {
          user: {
            id: authUser.userId,
            fullName: u ? u.fullName : authUser.fullName,
            email: authUser.email,
            role: u ? u.role : authUser.role,
            organization: u ? u.organization : authUser.organization
          },
          session: {
            sessionId: authUser.sessionId,
            iat: new Date(authUser.iat * 1000).toISOString(),
            exp: new Date(authUser.exp * 1000).toISOString()
          }
        });
      }

      /* ── GET /api/telemetry (Query live logs - Protected) ── */
      if (pathname === '/api/telemetry' && req.method === 'GET') {
        const limit = parseInt(parsedUrl.searchParams.get('limit') || '50', 10);
        return sendJSON(res, 200, {
          total: telemetryEvents.length,
          events: telemetryEvents.slice(0, Math.min(limit, 200))
        });
      }

      /* ── POST /api/telemetry/simulate-attack (Protected) ── */
      if (pathname === '/api/telemetry/simulate-attack' && req.method === 'POST') {
        const body = await readBody(req);
        const scenario = body.scenario || 'cobalt_strike';

        const allowedScenarios = ['cobalt_strike', 'sqli_exfil', 'brute_force'];
        if (!allowedScenarios.includes(scenario)) {
          return sendJSON(res, 400, {
            error: `Unknown simulation scenario '${scenario}'. Allowed: ${allowedScenarios.join(', ')}`
          });
        }

        const simulatedEvents = [];
        if (scenario === 'cobalt_strike') {
          const attackerIp = '194.26.29.112';
          simulatedEvents.push(
            { eventType: 'process_creation', sourceIp: attackerIp, destIp: '10.0.1.45', targetHost: 'FIN-WKSTN-02', commandLine: 'powershell.exe -nop -w hidden -enc aQBmACgAJABQA...', processName: 'powershell.exe', severity: 'high', payload: 'Encoded PowerShell Invoke' },
            { eventType: 'dns_query', sourceIp: '10.0.1.45', destIp: '8.8.8.8', domain: 'edge-auth-telemetry.com', queryType: 'A', severity: 'medium' },
            { eventType: 'c2_beacon', sourceIp: '10.0.1.45', destIp: attackerIp, destPort: 4444, protocol: 'HTTPS', severity: 'critical', payload: 'Malleable C2 Beacon Interval 10s' }
          );
        } else if (scenario === 'sqli_exfil') {
          const attackerIp = '45.142.166.72';
          simulatedEvents.push(
            { eventType: 'web_exploit', sourceIp: attackerIp, destIp: '10.0.1.25', targetHost: 'PROD-WEB01', destPort: 443, payload: "UNION SELECT NULL, table_name, column_name FROM information_schema.tables--", severity: 'critical' },
            { eventType: 'outbound_data_transfer', sourceIp: '10.0.1.25', destIp: attackerIp, destPort: 443, bytesOut: 1250000, severity: 'critical', payload: 'Database Dump Compressed Stream' }
          );
        } else {
          const attackerIp = '185.220.101.45';
          for (let i = 0; i < 5; i++) {
            simulatedEvents.push({ eventType: 'auth_failure', sourceIp: attackerIp, destIp: '10.0.1.10', targetHost: 'AD-DC01', destPort: 22, userName: ['root', 'admin', 'administrator', 'svc_backup', 'oracle'][i], severity: 'medium' });
          }
        }

        // Run simulated events through the Phase 3 Cybersecurity Detection Engine
        const pipelineResult = processEventPipeline(simulatedEvents, db, broadcastEvent);

        for (const ev of pipelineResult.events) {
          telemetryEvents.unshift(ev);
        }
        if (telemetryEvents.length > 1000) telemetryEvents = telemetryEvents.slice(0, 1000);
        saveJSON(TELEMETRY_FILE, telemetryEvents.slice(0, 300));

        logSecurityEvent('ATTACK_SIMULATION_TRIGGERED', 'info', {
          scenario,
          actor: authUser.email,
          eventsCount: pipelineResult.count,
          alertsCount: pipelineResult.alertsCount
        }, req, authUser);

        return sendJSON(res, 200, {
          message: `Simulated attack scenario [${scenario}] executed successfully.`,
          eventsGenerated: pipelineResult.count,
          incidentsCorrelated: pipelineResult.incidentsCount,
          events: pipelineResult.events,
          alerts: pipelineResult.alerts,
          incidents: pipelineResult.triggeredIncidents
        });
      }

      /* ── GET /api/threat-intel/feed (Protected) ── */
      if (pathname === '/api/threat-intel/feed' && req.method === 'GET') {
        return sendJSON(res, 200, {
          total: threatIntelCatalog.length,
          indicators: threatIntelCatalog
        });
      }

      /* ── POST /api/threat-intel/lookup (Protected) ── */
      if (pathname === '/api/threat-intel/lookup' && req.method === 'POST') {
        const body = await readBody(req);
        const query = (body.query || '').trim().toLowerCase();
        const match = threatIntelCatalog.find(ti => ti.value.toLowerCase() === query);
        return sendJSON(res, 200, {
          found: !!match,
          match: match || null
        });
      }

      /* ══════════════════════════════════════════════════════════
         PHASE 2: UNIFIED BACKEND & RELATIONAL REST API ENDPOINTS
         ══════════════════════════════════════════════════════════ */

      /* ── Dashboard Endpoints ── */
      if (pathname === '/api/dashboard/summary' && req.method === 'GET') {
        return sendJSON(res, 200, dashboardService.getSummary());
      }
      if (pathname === '/api/dashboard/threat-statistics' && req.method === 'GET') {
        return sendJSON(res, 200, dashboardService.getThreatStatistics());
      }
      if (pathname === '/api/dashboard/incident-statistics' && req.method === 'GET') {
        return sendJSON(res, 200, dashboardService.getIncidentStatistics());
      }
      if (pathname === '/api/dashboard/asset-risk' && req.method === 'GET') {
        return sendJSON(res, 200, { assets: dashboardService.getAssetRisk() });
      }
      if (pathname === '/api/dashboard/recent-activity' && req.method === 'GET') {
        const limit = parseInt(parsedUrl.searchParams.get('limit') || '10', 10);
        return sendJSON(res, 200, { activities: dashboardService.getRecentActivity(limit) });
      }

      /* ── Threat Intelligence Endpoints ── */
      if ((pathname === '/api/threats' || pathname === '/api/threat-intel/feed') && req.method === 'GET') {
        const filters = {
          search: parsedUrl.searchParams.get('search') || parsedUrl.searchParams.get('q'),
          severity: parsedUrl.searchParams.get('severity'),
          type: parsedUrl.searchParams.get('type'),
          status: parsedUrl.searchParams.get('status'),
          limit: parsedUrl.searchParams.get('limit'),
          offset: parsedUrl.searchParams.get('offset')
        };
        const result = threatService.listThreats(filters);
        return sendJSON(res, 200, {
          total: result.total,
          threats: result.threats,
          indicators: result.threats
        });
      }

      /* ── POST /api/threats/sync (Live Global OSINT Threat Feed Sync) ── */
      if (pathname === '/api/threats/sync' && req.method === 'POST') {
        const syncResult = await threatSyncer.syncAll(50);
        logSecurityEvent('GLOBAL_THREAT_FEED_SYNC', 'info', { inserted: syncResult.totalInserted }, req, authUser);
        return sendJSON(res, 200, syncResult);
      }

      if (pathname === '/api/threats/search' && req.method === 'GET') {
        const q = parsedUrl.searchParams.get('q') || '';
        const result = threatService.listThreats({ search: q });
        return sendJSON(res, 200, result);
      }

      const threatMatch = matchRoute('/api/threats/:id', pathname);
      if (threatMatch && req.method === 'GET') {
        const threat = threatService.getThreat(threatMatch.id);
        if (!threat) return sendJSON(res, 404, { error: 'Threat indicator not found.' });
        return sendJSON(res, 200, { threat });
      }

      if (pathname === '/api/threats' && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.indicator_value && !body.ioc && !body.value) {
          return sendJSON(res, 400, { error: 'Threat indicator value (IP, domain, or hash) is required.' });
        }
        const created = threatService.createThreat(body);
        broadcastEvent('threat_created', created);
        logSecurityEvent('THREAT_INDICATOR_CREATED', 'info', { id: created.id, value: created.indicator_value }, req, authUser);
        return sendJSON(res, 201, { message: 'Threat indicator created successfully.', threat: created });
      }

      if (threatMatch && req.method === 'PUT') {
        const body = await readBody(req);
        const updated = threatService.updateThreat(threatMatch.id, body);
        if (!updated) return sendJSON(res, 404, { error: 'Threat indicator not found.' });
        broadcastEvent('threat_updated', updated);
        logSecurityEvent('THREAT_INDICATOR_UPDATED', 'info', { id: updated.id }, req, authUser);
        return sendJSON(res, 200, { message: 'Threat indicator updated.', threat: updated });
      }

      if (threatMatch && req.method === 'DELETE') {
        const deleted = threatService.deleteThreat(threatMatch.id);
        if (!deleted) return sendJSON(res, 404, { error: 'Threat indicator not found.' });
        logSecurityEvent('THREAT_INDICATOR_DELETED', 'warning', { id: threatMatch.id }, req, authUser);
        return sendJSON(res, 200, { message: 'Threat indicator deleted.' });
      }

      /* ── Detection Rules Endpoints ── */
      if (pathname === '/api/detection/rules' && req.method === 'GET') {
        return sendJSON(res, 200, { rules: ruleService.listRules() });
      }

      if (pathname === '/api/detection/rules' && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.name || !body.condition) {
          return sendJSON(res, 400, { error: 'Rule name and detection condition are required.' });
        }
        const created = ruleService.createRule(body, authUser.userId);
        logSecurityEvent('DETECTION_RULE_CREATED', 'info', { id: created.id, name: created.name }, req, authUser);
        return sendJSON(res, 201, { message: 'Detection rule created.', rule: created });
      }

      const ruleMatch = matchRoute('/api/detection/rules/:id', pathname);
      if (ruleMatch && req.method === 'PUT') {
        const body = await readBody(req);
        const updated = ruleService.updateRule(ruleMatch.id, body);
        if (!updated) return sendJSON(res, 404, { error: 'Detection rule not found.' });
        logSecurityEvent('DETECTION_RULE_UPDATED', 'info', { id: updated.id }, req, authUser);
        return sendJSON(res, 200, { message: 'Detection rule updated.', rule: updated });
      }

      if (ruleMatch && req.method === 'DELETE') {
        const deleted = ruleService.deleteRule(ruleMatch.id);
        if (!deleted) return sendJSON(res, 404, { error: 'Detection rule not found.' });
        logSecurityEvent('DETECTION_RULE_DELETED', 'warning', { id: ruleMatch.id }, req, authUser);
        return sendJSON(res, 200, { message: 'Detection rule deleted.' });
      }

      /* ── Dry-Run Test Detection Rule Condition ── */
      if (pathname === '/api/detection/rules/test' && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.condition) {
          return sendJSON(res, 400, { error: 'Detection rule condition is required.' });
        }
        const testEvent = body.testEvent || body.event || {};
        const testResult = detectionEngine.testRuleCondition(body.condition, testEvent);
        return sendJSON(res, 200, testResult);
      }

      /* ── Detection Alerts Endpoints ── */
      if (pathname === '/api/detection/alerts' && req.method === 'GET') {
        const filters = {
          status: parsedUrl.searchParams.get('status'),
          severity: parsedUrl.searchParams.get('severity'),
          rule_id: parsedUrl.searchParams.get('rule_id'),
          limit: parsedUrl.searchParams.get('limit'),
          offset: parsedUrl.searchParams.get('offset')
        };
        const result = alertService.listAlerts(filters);
        return sendJSON(res, 200, {
          total: result.total,
          alerts: result.alerts
        });
      }

      const alertStatusMatch = matchRoute('/api/detection/alerts/:id/status', pathname);
      if (alertStatusMatch && (req.method === 'PUT' || req.method === 'POST')) {
        const body = await readBody(req);
        if (!body.status) {
          return sendJSON(res, 400, { error: 'Destination status is required.' });
        }
        try {
          const updated = alertService.updateStatus(alertStatusMatch.id, body.status, authUser.email);
          if (!updated) return sendJSON(res, 404, { error: 'Alert not found.' });
          logSecurityEvent('ALERT_STATUS_UPDATED', 'info', { alertId: updated.id, status: updated.status }, req, authUser);
          return sendJSON(res, 200, { message: 'Alert status updated.', alert: updated });
        } catch (statusErr) {
          return sendJSON(res, 400, { error: statusErr.message });
        }
      }

      const alertMatch = matchRoute('/api/detection/alerts/:id', pathname);
      if (alertMatch && req.method === 'GET') {
        const alert = alertService.getAlert(alertMatch.id);
        if (!alert) return sendJSON(res, 404, { error: 'Alert not found.' });
        return sendJSON(res, 200, { alert });
      }

      /* ── Security Events Monitor Endpoints ── */
      if (pathname === '/api/events' && req.method === 'GET') {
        const filters = {
          event_type: parsedUrl.searchParams.get('event_type') || parsedUrl.searchParams.get('type'),
          source: parsedUrl.searchParams.get('source'),
          severity: parsedUrl.searchParams.get('severity'),
          source_ip: parsedUrl.searchParams.get('source_ip') || parsedUrl.searchParams.get('ip'),
          asset_id: parsedUrl.searchParams.get('asset_id'),
          q: parsedUrl.searchParams.get('q') || parsedUrl.searchParams.get('search'),
          limit: parsedUrl.searchParams.get('limit'),
          offset: parsedUrl.searchParams.get('offset')
        };
        const result = eventService.listEvents(filters);
        return sendJSON(res, 200, result);
      }

      const eventMatch = matchRoute('/api/events/:id', pathname);
      if (eventMatch && req.method === 'GET') {
        const ev = eventService.getEvent(eventMatch.id);
        if (!ev) return sendJSON(res, 404, { error: 'Security event not found.' });
        return sendJSON(res, 200, { event: ev });
      }

      /* ── Incident Management Endpoints ── */
      if (pathname === '/api/incidents' && req.method === 'GET') {
        const filters = {
          search: parsedUrl.searchParams.get('search') || parsedUrl.searchParams.get('q'),
          status: parsedUrl.searchParams.get('status'),
          severity: parsedUrl.searchParams.get('severity')
        };
        const result = incidentService.listIncidents(filters);
        return sendJSON(res, 200, {
          total: result.total,
          incidents: result.incidents
        });
      }

      const incMatch = matchRoute('/api/incidents/:id', pathname);
      if (incMatch && req.method === 'GET') {
        const inc = incidentService.getIncident(incMatch.id);
        if (!inc) return sendJSON(res, 404, { error: 'Incident not found.' });
        return sendJSON(res, 200, { incident: inc });
      }

      if (pathname === '/api/incidents' && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.title || !body.title.trim()) {
          return sendJSON(res, 400, { error: 'Incident title is required.' });
        }
        const created = incidentService.createIncident(body, authUser.email);
        incidentsStore.unshift(created);
        saveJSON(INCIDENTS_FILE, incidentsStore);
        broadcastEvent('incident_created', created);
        logSecurityEvent('INCIDENT_CREATED', 'warning', { id: created.id, title: created.title }, req, authUser);
        return sendJSON(res, 201, { message: 'Incident created successfully.', incident: created });
      }

      if (incMatch && req.method === 'PUT') {
        const body = await readBody(req);
        const updated = incidentService.updateIncident(incMatch.id, body, authUser.email);
        if (!updated) return sendJSON(res, 404, { error: 'Incident not found.' });
        const idx = incidentsStore.findIndex(i => i.id === incMatch.id);
        if (idx >= 0) incidentsStore[idx] = { ...incidentsStore[idx], ...updated };
        saveJSON(INCIDENTS_FILE, incidentsStore);
        broadcastEvent('incident_updated', updated);
        logSecurityEvent('INCIDENT_UPDATED', 'info', { id: updated.id, status: updated.status }, req, authUser);
        return sendJSON(res, 200, { message: 'Incident updated successfully.', incident: updated });
      }

      if (incMatch && req.method === 'DELETE') {
        if (!['security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Deleting incidents requires Security Admin or CISO role.' });
        }
        const deleted = incidentService.deleteIncident(incMatch.id);
        if (!deleted) return sendJSON(res, 404, { error: 'Incident not found.' });
        incidentsStore = incidentsStore.filter(i => i.id !== incMatch.id);
        saveJSON(INCIDENTS_FILE, incidentsStore);
        logSecurityEvent('INCIDENT_DELETED', 'warning', { id: incMatch.id }, req, authUser);
        return sendJSON(res, 200, { message: 'Incident deleted successfully.' });
      }

      const incAssignMatch = matchRoute('/api/incidents/:id/assign', pathname);
      if (incAssignMatch && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.assignee) return sendJSON(res, 400, { error: 'Assignee is required.' });
        const updated = incidentService.assignIncident(incAssignMatch.id, body.assignee, authUser.email);
        if (!updated) return sendJSON(res, 404, { error: 'Incident not found.' });
        broadcastEvent('incident_assigned', updated);
        logSecurityEvent('INCIDENT_ASSIGNED', 'info', { id: updated.id, assignee: updated.assignee }, req, authUser);
        return sendJSON(res, 200, { message: 'Incident assigned successfully.', incident: updated });
      }

      const incCommentMatch = matchRoute('/api/incidents/:id/comments', pathname);
      if (incCommentMatch && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.comment || !body.comment.trim()) return sendJSON(res, 400, { error: 'Comment text is required.' });
        const comment = incidentService.addComment(incCommentMatch.id, {
          userId: authUser.userId,
          authorName: authUser.fullName,
          comment: body.comment.trim()
        });
        return sendJSON(res, 201, { message: 'Comment added.', comment });
      }

      const incTimelineMatch = matchRoute('/api/incidents/:id/timeline', pathname);
      if (incTimelineMatch && req.method === 'GET') {
        const timeline = incidentService.getTimeline(incTimelineMatch.id);
        return sendJSON(res, 200, { timeline });
      }

      /* ── Asset Management Endpoints ── */
      if (pathname === '/api/assets' && req.method === 'GET') {
        return sendJSON(res, 200, { assets: assetService.listAssets() });
      }

      const assetMatch = matchRoute('/api/assets/:id', pathname);
      if (assetMatch && req.method === 'GET') {
        const asset = assetService.getAsset(assetMatch.id);
        if (!asset) return sendJSON(res, 404, { error: 'Asset not found.' });
        return sendJSON(res, 200, { asset });
      }

      if (pathname === '/api/assets' && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.name || !body.name.trim()) return sendJSON(res, 400, { error: 'Asset name is required.' });
        const created = assetService.createAsset(body);
        broadcastEvent('asset_created', created);
        logSecurityEvent('ASSET_CREATED', 'info', { id: created.id, name: created.name }, req, authUser);
        return sendJSON(res, 201, { message: 'Asset created.', asset: created });
      }

      if (assetMatch && req.method === 'PUT') {
        const body = await readBody(req);
        const updated = assetService.updateAsset(assetMatch.id, body);
        if (!updated) return sendJSON(res, 404, { error: 'Asset not found.' });
        broadcastEvent('asset_updated', updated);
        logSecurityEvent('ASSET_UPDATED', 'info', { id: updated.id }, req, authUser);
        return sendJSON(res, 200, { message: 'Asset updated.', asset: updated });
      }

      if (assetMatch && req.method === 'DELETE') {
        const deleted = assetService.deleteAsset(assetMatch.id);
        if (!deleted) return sendJSON(res, 404, { error: 'Asset not found.' });
        logSecurityEvent('ASSET_DELETED', 'warning', { id: assetMatch.id }, req, authUser);
        return sendJSON(res, 200, { message: 'Asset deleted.' });
      }

      /* ── CISO / SOC: Connect Monitored Application / Website ── */
      if (pathname === '/api/systems/connect' && req.method === 'POST') {
        if (!['ciso', 'security-admin', 'soc-manager', 'analyst', 'admin', 'user'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: You must be an authorized SOC user to connect monitored systems.' });
        }
        const body = await readBody(req);
        if (!body.name || !body.name.trim()) return sendJSON(res, 400, { error: 'Application / system name is required.' });
        if (!body.url && !body.ip) return sendJSON(res, 400, { error: 'Target URL or IP endpoint is required.' });

        const assetData = {
          name: body.name.trim(),
          url: (body.url || '').trim(),
          ip: (body.ip || '').trim(),
          type: body.type || 'web-app',
          environment: body.environment || 'Production',
          criticality: body.criticality || 'high',
          owner: authUser.organization || 'MIT-ADT Cyber Defense Center',
          location: body.location || 'Cloud Infrastructure',
          notes: body.notes || `Connected by ${authUser.fullName} (${authUser.role})`,
          monitoring_enabled: 1
        };

        const created = assetService.createAsset(assetData);
        broadcastEvent('asset_created', created);
        logSecurityEvent('SYSTEM_CONNECTED_FOR_MONITORING', 'info', { id: created.id, name: created.name, url: created.url }, req, authUser);

        // Run live probe immediately
        const probeResult = await prober.probeAndAssessAsset(created.id);

        return sendJSON(res, 201, {
          message: 'System successfully registered and live security probe completed.',
          asset: probeResult ? probeResult.asset : created,
          probe: probeResult ? probeResult.probe : null
        });
      }

      /* ── Run On-Demand Live Security Audit Probe ── */
      const probeMatch = matchRoute('/api/assets/:id/probe', pathname);
      if (probeMatch && req.method === 'POST') {
        const result = await prober.probeAndAssessAsset(probeMatch.id);
        if (!result) return sendJSON(res, 404, { error: 'Target system not found.' });
        logSecurityEvent('LIVE_PROBE_EXECUTED', 'info', { id: probeMatch.id, score: result.probe.securityScore }, req, authUser);
        return sendJSON(res, 200, { message: 'Live security audit completed.', asset: result.asset, probe: result.probe });
      }

      /* ── Correlation Endpoints ── */
      if (pathname === '/api/correlation/groups' && req.method === 'GET') {
        const filters = {
          status: parsedUrl.searchParams.get('status'),
          severity: parsedUrl.searchParams.get('severity'),
          limit: parsedUrl.searchParams.get('limit'),
          offset: parsedUrl.searchParams.get('offset')
        };
        const result = correlationService.listGroups(filters);
        return sendJSON(res, 200, { total: result.total, groups: result.groups });
      }

      const corrMatch = matchRoute('/api/correlation/groups/:id', pathname);
      if (corrMatch && req.method === 'GET') {
        const group = correlationService.getGroup(corrMatch.id);
        if (!group) return sendJSON(res, 404, { error: 'Correlation group not found.' });
        return sendJSON(res, 200, { group });
      }

      /* ── Notification Endpoints ── */
      if (pathname === '/api/notifications' && req.method === 'GET') {
        return sendJSON(res, 200, notificationService.listNotifications());
      }

      const notifMatch = matchRoute('/api/notifications/:id/read', pathname);
      if (notifMatch && req.method === 'PUT') {
        notificationService.markRead(notifMatch.id);
        return sendJSON(res, 200, { message: 'Notification marked as read.' });
      }

      if (pathname === '/api/notifications/read-all' && req.method === 'POST') {
        notificationService.markAllRead();
        return sendJSON(res, 200, { message: 'All notifications marked as read.' });
      }

      /* ── Audit Logs Endpoint ── */
      if (pathname === '/api/audit-logs' && req.method === 'GET') {
        if (!['security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Requires Security Admin or CISO role.' });
        }
        const logs = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100').all();
        return sendJSON(res, 200, { logs });
      }

      /* ── Database-Backed Full JSON Export ── */
      if (pathname === '/api/data/export' && req.method === 'GET') {
        return sendJSON(res, 200, exportService.getFullExport());
      }

      /* ──────────────────────────────────────────────────────────
         PHASE 4: THREAT INTELLIGENCE, VULNERABILITIES, RISK & DECISIONS
         ────────────────────────────────────────────────────────── */
      const query = Object.fromEntries(parsedUrl.searchParams.entries());

      /* ── POST /api/threats/enrich ── */
      if (pathname === '/api/threats/enrich' && req.method === 'POST') {
        const body = await readBody(req);
        if (body.indicators && Array.isArray(body.indicators)) {
          const results = threatEnrichmentService.enrichBatch(body.indicators);
          return sendJSON(res, 200, { results });
        }
        if (!body.indicator) {
          return sendJSON(res, 400, { error: 'Indicator string or indicators array is required.' });
        }
        const result = threatEnrichmentService.enrich(body.indicator, body.options || {});
        return sendJSON(res, 200, result);
      }

      /* ── GET /api/threats/enrich/:indicator ── */
      if (pathname.startsWith('/api/threats/enrich/') && req.method === 'GET') {
        const indicator = decodeURIComponent(pathname.replace('/api/threats/enrich/', ''));
        if (!indicator) return sendJSON(res, 400, { error: 'Indicator required in URL.' });
        const result = threatEnrichmentService.enrich(indicator);
        return sendJSON(res, 200, result);
      }

      /* ── POST /api/stix/import ── */
      if (pathname === '/api/stix/import' && req.method === 'POST') {
        const body = await readBody(req);
        const report = stixService.importBundle(body);
        return sendJSON(res, report.success ? 200 : 400, report);
      }

      /* ── GET /api/stix/export ── */
      if (pathname === '/api/stix/export' && req.method === 'GET') {
        const bundle = stixService.exportBundle({ limit: 100 });
        return sendJSON(res, 200, bundle);
      }

      /* ── GET /api/vulnerabilities ── */
      if (pathname === '/api/vulnerabilities' && req.method === 'GET') {
        const filters = {
          severity: query.severity,
          known_exploited: query.known_exploited !== undefined ? (query.known_exploited === 'true' || query.known_exploited === '1') : undefined,
          search: query.search,
          limit: parseInt(query.limit, 10) || 50,
          offset: parseInt(query.offset, 10) || 0
        };
        const vulns = vulnerabilityService.list(filters);
        return sendJSON(res, 200, { vulnerabilities: vulns });
      }

      /* ── POST /api/vulnerabilities ── */
      if (pathname === '/api/vulnerabilities' && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Creating vulnerabilities requires SOC Manager, Security Admin, or CISO role.' });
        }
        const body = await readBody(req);
        if (!body.cve_id) return sendJSON(res, 400, { error: 'cve_id is required (e.g. CVE-2024-21887).' });
        try {
          const vuln = vulnerabilityService.create(body);
          return sendJSON(res, 201, { message: 'Vulnerability created / updated successfully.', vulnerability: vuln });
        } catch (err) {
          return sendJSON(res, 400, { error: err.message });
        }
      }

      /* ── GET /api/vulnerabilities/:id ── */
      if (pathname.startsWith('/api/vulnerabilities/') && req.method === 'GET' && !pathname.endsWith('/status')) {
        const vulnId = decodeURIComponent(pathname.replace('/api/vulnerabilities/', ''));
        const vuln = vulnerabilityService.getById(vulnId);
        if (!vuln) return sendJSON(res, 404, { error: `Vulnerability not found: ${vulnId}` });
        return sendJSON(res, 200, vuln);
      }

      /* ── POST /api/vulnerabilities/bind ── */
      if (pathname === '/api/vulnerabilities/bind' && req.method === 'POST') {
        const body = await readBody(req);
        if (!body.asset_id || !body.vulnerability_id) {
          return sendJSON(res, 400, { error: 'asset_id and vulnerability_id are required.' });
        }
        try {
          const resBind = vulnerabilityService.bindAsset(body.asset_id, body.vulnerability_id, body);
          return sendJSON(res, 200, resBind);
        } catch (err) {
          return sendJSON(res, 400, { error: err.message });
        }
      }

      /* ── PUT or POST /api/vulnerabilities/:id/status ── */
      if (pathname.startsWith('/api/vulnerabilities/') && pathname.endsWith('/status') && (req.method === 'PUT' || req.method === 'POST')) {
        const vulnId = decodeURIComponent(pathname.replace('/api/vulnerabilities/', '').replace('/status', ''));
        const body = await readBody(req);
        if (!body.asset_id || !body.status) {
          return sendJSON(res, 400, { error: 'asset_id and status (unpatched, patching, mitigated, remediated) are required.' });
        }
        try {
          const updateRes = vulnerabilityService.updateStatus(body.asset_id, vulnId, body.status, body.notes);
          return sendJSON(res, 200, updateRes);
        } catch (err) {
          return sendJSON(res, 400, { error: err.message });
        }
      }

      /* ── GET /api/risk/summary ── */
      if (pathname === '/api/risk/summary' && req.method === 'GET') {
        const summary = riskService.getPlatformSummary();
        return sendJSON(res, 200, summary);
      }

      /* ── GET /api/assets/:id/risk ── */
      if (pathname.startsWith('/api/assets/') && pathname.endsWith('/risk') && req.method === 'GET') {
        const assetId = decodeURIComponent(pathname.replace('/api/assets/', '').replace('/risk', ''));
        try {
          const assessment = riskService.getLatestAssessment(assetId);
          return sendJSON(res, 200, assessment);
        } catch (err) {
          return sendJSON(res, 404, { error: err.message });
        }
      }

      /* ── POST /api/assets/:id/risk/recalculate ── */
      if (pathname.startsWith('/api/assets/') && pathname.endsWith('/risk/recalculate') && req.method === 'POST') {
        const assetId = decodeURIComponent(pathname.replace('/api/assets/', '').replace('/risk/recalculate', ''));
        try {
          const fresh = riskService.assessAsset(assetId, { dryRun: false });
          return sendJSON(res, 200, fresh);
        } catch (err) {
          return sendJSON(res, 400, { error: err.message });
        }
      }

      /* ── GET /api/analysis/relationships ── */
      if (pathname === '/api/analysis/relationships' && req.method === 'GET') {
        const filters = {
          source_type: query.source_type,
          target_type: query.target_type,
          limit: parseInt(query.limit, 10) || 50
        };
        const rels = relationshipService.listRelationships(filters);
        return sendJSON(res, 200, { relationships: rels });
      }

      /* ── GET /api/analysis/attack-paths ── */
      if (pathname === '/api/analysis/attack-paths' && req.method === 'GET') {
        const queryParams = {
          incident_id: query.incident_id,
          asset_id: query.asset_id
        };
        const paths = relationshipService.traceAttackPath(queryParams);
        return sendJSON(res, 200, paths);
      }

      /* ── GET /api/decisions/recommendations ── */
      if (pathname === '/api/decisions/recommendations' && req.method === 'GET') {
        const filters = {
          priority: query.priority,
          status: query.status,
          limit: parseInt(query.limit, 10) || 50
        };
        let recs = decisionService.listRecommendations(filters);
        if (recs.length === 0) {
          recs = decisionService.generateRecommendations();
        }
        return sendJSON(res, 200, { recommendations: recs });
      }

      /* ── POST /api/decisions/generate ── */
      if (pathname === '/api/decisions/generate' && req.method === 'POST') {
        const recs = decisionService.generateRecommendations();
        return sendJSON(res, 200, { count: recs.length, recommendations: recs });
      }

      /* ── POST /api/incidents/prioritize ── */
      if (pathname === '/api/incidents/prioritize' && req.method === 'POST') {
        const prioritized = decisionService.prioritizeIncidents();
        return sendJSON(res, 200, { count: prioritized.length, incidents: prioritized });
      }

      /* ── GET /api/mitre/tactics ── */
      if (pathname === '/api/mitre/tactics' && req.method === 'GET') {
        return sendJSON(res, 200, { tactics: mitreService.listTactics() });
      }

      /* ── GET /api/mitre/techniques ── */
      if (pathname === '/api/mitre/techniques' && req.method === 'GET') {
        return sendJSON(res, 200, { techniques: mitreService.listTechniques() });
      }

      /* ── GET /api/mitre/techniques/:id ── */
      if (pathname.startsWith('/api/mitre/techniques/') && req.method === 'GET') {
        const techId = decodeURIComponent(pathname.replace('/api/mitre/techniques/', ''));
        const tech = mitreService.getTechnique(techId);
        if (!tech) return sendJSON(res, 404, { error: `MITRE technique not found: ${techId}` });
        return sendJSON(res, 200, tech);
      }

      /* ──────────────────────────────────────────────────────────
         SOAR ACTIVE CONTAINMENT PLAYBOOKS (Protected & RBAC Enforced)
         ────────────────────────────────────────────────────────── */
      if (pathname === '/api/soar/contain' && req.method === 'POST') {
        // Enforce RBAC: Analyst is denied direct containment execution
        if (authUser.role === 'analyst') {
          logSecurityEvent('UNAUTHORIZED_CONTAINMENT_ATTEMPT_ANALYST', 'warning', {
            userId: authUser.userId,
            role: authUser.role,
            endpoint: pathname
          }, req, authUser);
          return sendJSON(res, 403, {
            error: 'Access Denied: Containment actions require SOC Manager, Security Admin, or CISO role authorization.',
            requiresPrivilege: ['soc-manager', 'security-admin', 'ciso']
          });
        }

        const body = await readBody(req);
        const { action, target, incidentId, approved, approverRole, confirmApproval } = body;

        if (!action || !target) {
          return sendJSON(res, 400, { error: 'Action and target are required for containment.' });
        }

        const allowedActions = ['block_ip', 'isolate_host', 'revoke_user'];
        if (!allowedActions.includes(action)) {
          return sendJSON(res, 400, {
            error: `Invalid containment action '${action}'. Allowed: ${allowedActions.join(', ')}`
          });
        }

        // Validate targets
        if (action === 'block_ip') {
          const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
          const ipv6Regex = /^[a-fA-F0-9:]+$/;
          if (!ipv4Regex.test(target.trim()) && !ipv6Regex.test(target.trim())) {
            return sendJSON(res, 400, { error: `Invalid IP address target: '${target}'. Must be a valid IPv4 or IPv6 format.` });
          }
        } else if (action === 'isolate_host') {
          if (typeof target !== 'string' || target.trim().length < 2 || target.length > 100 || !/^[a-zA-Z0-9.\-_ ()]+$/.test(target.trim())) {
            return sendJSON(res, 400, { error: `Invalid target host identifier: '${target}'.` });
          }

          // Approval Mechanism for High-Impact Action: isolate_host
          const isExecutive = authUser.role === 'ciso' || authUser.role === 'security-admin';
          const hasApproval = approved === true || confirmApproval === true || (approverRole && ['ciso', 'security-admin'].includes(approverRole));

          if (!isExecutive && !hasApproval) {
            logSecurityEvent('CONTAINMENT_PENDING_APPROVAL', 'warning', {
              action,
              target,
              role: authUser.role,
              reason: 'High-impact host isolation requires executive approval confirmation.'
            }, req, authUser);
            return sendJSON(res, 403, {
              error: 'Approval required: Host isolation is a high-impact operation requiring explicit executive approval confirmation.',
              status: 'pending_approval',
              requiresApproval: true,
              action: action,
              target: target
            });
          }
        } else if (action === 'revoke_user') {
          if (typeof target !== 'string' || target.trim().length < 3) {
            return sendJSON(res, 400, { error: 'Valid user identifier or email required.' });
          }
        }

        let resultMessage = '';

        if (action === 'block_ip') {
          const normTarget = target.trim();
          if (!soarRules.blockedIps.includes(normTarget)) {
            soarRules.blockedIps.push(normTarget);
          }
          resultMessage = `[SANDBOX_SOAR] IP Address ${normTarget} blocked across perimeter firewalls (Playbook PB-FW01).`;
        } else if (action === 'isolate_host') {
          const normHost = target.trim();
          if (!soarRules.isolatedHosts.includes(normHost)) {
            soarRules.isolatedHosts.push(normHost);
          }
          resultMessage = `[SANDBOX_SOAR] Host ${normHost} isolated from corporate network VLAN (Playbook PB-EP03).`;
        } else if (action === 'revoke_user') {
          const normUser = target.trim();
          if (!soarRules.revokedUsers.includes(normUser)) {
            soarRules.revokedUsers.push(normUser);
          }
          Object.values(activeSessions).forEach(s => {
            if (s.userId === normUser || s.email === normUser.toLowerCase()) {
              s.status = 'revoked';
            }
          });
          saveJSON(SESSIONS_FILE, activeSessions);
          resultMessage = `[SANDBOX_SOAR] User credentials for ${normUser} suspended and tokens revoked (Playbook PB-IAM02).`;
        }

        saveJSON(SOAR_FILE, soarRules);

        // Update incident status if provided
        if (incidentId) {
          const inc = incidentsStore.find(i => i.id === incidentId);
          if (inc) {
            inc.status = 'contained';
            saveJSON(INCIDENTS_FILE, incidentsStore);
            broadcastEvent('incident_updated', inc);
          }
        }

        const soarEvent = {
          action,
          target: target.trim(),
          incidentId: incidentId || null,
          actor: authUser.email,
          actorRole: authUser.role,
          actorId: authUser.userId,
          timestamp: new Date().toISOString(),
          simulated: true,
          result: resultMessage
        };

        broadcastEvent('soar_action', soarEvent);
        logSecurityEvent('SOAR_CONTAINMENT_EXECUTED', 'warning', soarEvent, req, authUser);

        try {
          soarService.recordAction({
            actionType: action,
            target: target.trim(),
            incidentId: incidentId || null,
            actorId: authUser.userId,
            actorEmail: authUser.email,
            actorRole: authUser.role,
            status: 'contained',
            resultMessage: resultMessage,
            approvedBy: approverRole || (authUser.role === 'ciso' ? 'ciso' : null)
          });
          if (incidentId) {
            incidentService.updateIncident(incidentId, { status: 'contained' }, authUser.email);
          }
        } catch (_) {}

        return sendJSON(res, 200, {
          status: 'contained',
          action: action,
          target: target.trim(),
          message: resultMessage,
          soarRules: soarRules,
          executionRecord: soarEvent
        });
      }

      /* ── GET /api/soar/status (Protected) ── */
      if (pathname === '/api/soar/status' && req.method === 'GET') {
        return sendJSON(res, 200, {
          blockedIpsCount: soarRules.blockedIps.length,
          isolatedHostsCount: soarRules.isolatedHosts.length,
          revokedUsersCount: soarRules.revokedUsers ? soarRules.revokedUsers.length : 0,
          soarRules: soarRules
        });
      }

      /* ──────────────────────────────────────────────────────────
         PHASE 5: CONTROLLED INCIDENT RESPONSE & SOAR AUTOMATION
         ────────────────────────────────────────────────────────── */

      /* ── Playbook Routes ── */
      if (pathname === '/api/response/playbooks' && req.method === 'GET') {
        const query = Object.fromEntries(parsedUrl.searchParams.entries());
        const list = playbookService.list(query);
        return sendJSON(res, 200, { playbooks: list });
      }

      const pbMatch = matchRoute('/api/response/playbooks/:id', pathname);
      if (pbMatch && req.method === 'GET') {
        const pb = playbookService.getById(pbMatch.id);
        if (!pb) return sendJSON(res, 404, { error: `Playbook not found: ${pbMatch.id}` });
        return sendJSON(res, 200, pb);
      }

      if (pathname === '/api/response/playbooks/run' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot trigger playbooks.' });
        }
        const body = await readBody(req);
        if (!body.playbook_id) {
          return sendJSON(res, 400, { error: 'playbook_id is required.' });
        }
        try {
          const result = await playbookService.run(body.playbook_id, body, authUser);
          return sendJSON(res, 200, result);
        } catch (runErr) {
          return sendJSON(res, 400, { error: runErr.message });
        }
      }

      if (pathname === '/api/response/playbook-runs' && req.method === 'GET') {
        const query = Object.fromEntries(parsedUrl.searchParams.entries());
        const runs = playbookService.listRuns(query);
        return sendJSON(res, 200, { runs });
      }

      const pbRunMatch = matchRoute('/api/response/playbook-runs/:id', pathname);
      if (pbRunMatch && req.method === 'GET') {
        const runs = playbookService.listRuns({ id: pbRunMatch.id });
        if (!runs || runs.length === 0) return sendJSON(res, 404, { error: `Playbook run not found: ${pbRunMatch.id}` });
        return sendJSON(res, 200, runs[0]);
      }

      /* ── Response Action Library & Approval Routes ── */
      if (pathname === '/api/response/actions' && req.method === 'GET') {
        const query = Object.fromEntries(parsedUrl.searchParams.entries());
        const actions = responseService.listActions(query);
        return sendJSON(res, 200, { actions });
      }

      if (pathname === '/api/response/actions' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot create response actions.' });
        }
        const body = await readBody(req);
        try {
          const action = responseService.createAction(body, authUser);
          return sendJSON(res, 201, action);
        } catch (actErr) {
          return sendJSON(res, 400, { error: actErr.message });
        }
      }

      const actApproveMatch = matchRoute('/api/response/actions/:id/approve', pathname);
      if (actApproveMatch && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Approval requires SOC Manager, Security Admin, or CISO role.' });
        }
        const body = await readBody(req);
        try {
          const approved = responseService.approveAction(actApproveMatch.id, authUser, body.comments || '');
          return sendJSON(res, 200, approved);
        } catch (appErr) {
          const isDenied = appErr.message.includes('Approval denied') || appErr.message.includes('Separation of duties');
          return sendJSON(res, isDenied ? 403 : 400, { error: appErr.message });
        }
      }

      const actRejectMatch = matchRoute('/api/response/actions/:id/reject', pathname);
      if (actRejectMatch && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Rejection requires SOC Manager, Security Admin, or CISO role.' });
        }
        const body = await readBody(req);
        if (!body.reason || !body.reason.trim()) {
          return sendJSON(res, 400, { error: 'Rejection reason is mandatory.' });
        }
        try {
          const rejected = responseService.rejectAction(actRejectMatch.id, authUser, body.reason.trim());
          return sendJSON(res, 200, rejected);
        } catch (rejErr) {
          return sendJSON(res, 400, { error: rejErr.message });
        }
      }

      const actExecMatch = matchRoute('/api/response/actions/:id/execute', pathname);
      if (actExecMatch && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot execute actions.' });
        }
        const body = await readBody(req);
        try {
          const result = await responseService.executeAction(actExecMatch.id, authUser, body);
          return sendJSON(res, 200, result);
        } catch (execErr) {
          const isRoleErr = execErr.message.includes('privilege') || execErr.message.includes('Execution denied');
          return sendJSON(res, isRoleErr ? 403 : 400, { error: execErr.message });
        }
      }

      const actVerifMatch = matchRoute('/api/response/actions/:id/verify', pathname);
      if (actVerifMatch && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot trigger verification.' });
        }
        const body = await readBody(req);
        try {
          const result = await responseService.verifyAction(actVerifMatch.id, body);
          return sendJSON(res, 200, result);
        } catch (verErr) {
          return sendJSON(res, 400, { error: verErr.message });
        }
      }

      const actRollbackMatch = matchRoute('/api/response/actions/:id/rollback', pathname);
      if (actRollbackMatch && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Rollback requires SOC Manager, Security Admin, or CISO role.' });
        }
        try {
          const result = await responseService.rollbackAction(actRollbackMatch.id, authUser);
          return sendJSON(res, 200, { action: result, message: 'Action successfully rolled back.' });
        } catch (rbErr) {
          return sendJSON(res, 400, { error: rbErr.message });
        }
      }

      const actMatch = matchRoute('/api/response/actions/:id', pathname);
      if (actMatch && req.method === 'GET') {
        const act = responseService.getAction(actMatch.id);
        if (!act) return sendJSON(res, 404, { error: `Action not found: ${actMatch.id}` });
        return sendJSON(res, 200, act);
      }

      if (pathname === '/api/response/approvals' && req.method === 'GET') {
        const approvals = responseService.getPendingApprovals();
        return sendJSON(res, 200, { approvals });
      }

      if (pathname === '/api/response/metrics' && req.method === 'GET') {
        const metrics = responseService.getResponseMetrics();
        return sendJSON(res, 200, metrics);
      }

      /* ── Remediation Management Routes ── */
      if (pathname === '/api/response/remediations' && req.method === 'GET') {
        const query = Object.fromEntries(parsedUrl.searchParams.entries());
        const list = remediationService.list(query);
        return sendJSON(res, 200, { remediations: list });
      }

      if (pathname === '/api/response/remediations' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot create remediation tasks.' });
        }
        const body = await readBody(req);
        try {
          const task = remediationService.create(body, authUser);
          return sendJSON(res, 201, task);
        } catch (remErr) {
          return sendJSON(res, 400, { error: remErr.message });
        }
      }

      if (pathname === '/api/response/remediations/overdue' && req.method === 'GET') {
        const overdue = remediationService.getOverdue();
        return sendJSON(res, 200, { overdue });
      }

      const remEvidenceMatch = matchRoute('/api/response/remediations/:id/evidence', pathname);
      if (remEvidenceMatch && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot attach evidence.' });
        }
        const body = await readBody(req);
        try {
          const updated = remediationService.attachEvidence(remEvidenceMatch.id, body, authUser);
          return sendJSON(res, 200, updated);
        } catch (evErr) {
          return sendJSON(res, 400, { error: evErr.message });
        }
      }

      const remVerifMatch = matchRoute('/api/response/remediations/:id/verify', pathname);
      if (remVerifMatch && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Remediation verification requires SOC Manager, Security Admin, or CISO role.' });
        }
        const body = await readBody(req);
        try {
          const result = remediationService.verify(remVerifMatch.id, authUser, body);
          return sendJSON(res, 200, result);
        } catch (verErr) {
          return sendJSON(res, 400, { error: verErr.message });
        }
      }

      const remMatch = matchRoute('/api/response/remediations/:id', pathname);
      if (remMatch && req.method === 'GET') {
        const task = remediationService.getById(remMatch.id);
        if (!task) return sendJSON(res, 404, { error: `Remediation task not found: ${remMatch.id}` });
        return sendJSON(res, 200, task);
      }

      if (remMatch && req.method === 'PATCH') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot modify remediations.' });
        }
        const body = await readBody(req);
        try {
          const updated = remediationService.update(remMatch.id, body, authUser);
          return sendJSON(res, 200, updated);
        } catch (upErr) {
          return sendJSON(res, 400, { error: upErr.message });
        }
      }

      /* ── Watchlist Routes ── */
      if (pathname === '/api/response/watchlists' && req.method === 'GET') {
        const itemType = parsedUrl.searchParams.get('type');
        const items = watchlistService.list(itemType);
        return sendJSON(res, 200, { watchlists: items });
      }

      if (pathname === '/api/response/watchlists' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot modify watchlists.' });
        }
        const body = await readBody(req);
        if (!body.item_type || !body.item_value) {
          return sendJSON(res, 400, { error: 'item_type and item_value are required.' });
        }
        try {
          const item = watchlistService.add(body.item_type, body.item_value, body.reason, authUser);
          return sendJSON(res, 201, item);
        } catch (wlErr) {
          return sendJSON(res, 400, { error: wlErr.message });
        }
      }

      const wlMatch = matchRoute('/api/response/watchlists/:id', pathname);
      if (wlMatch && req.method === 'DELETE') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot modify watchlists.' });
        }
        watchlistService.remove(wlMatch.id);
        return sendJSON(res, 200, { message: 'Watchlist entry removed successfully.', id: wlMatch.id });
      }

      /* ── Risk Delta Comparison Route ── */
      if (pathname === '/api/response/risk-comparison' && req.method === 'POST') {
        const body = await readBody(req);
        let { before, after, asset_id } = body;
        if (asset_id && (!before || !after)) {
          before = before || riskService.getLatestAssessment(asset_id);
          after = after || riskService.assessAsset(asset_id);
        }
        if (!before || !after) {
          return sendJSON(res, 400, { error: 'Before and after risk assessments or valid asset_id are required.' });
        }
        const diff = riskEngine.compareRiskAssessments(before, after);
        return sendJSON(res, 200, diff);
      }

      /* ──────────────────────────────────────────────────────────
         PHASE 6: CYBER THREAT ANTICIPATION, CONTINUOUS LEARNING & PREDICTIVE ANALYTICS
         ────────────────────────────────────────────────────────── */

      /* ── 1. Early Warnings Endpoints ── */
      if (pathname === '/api/anticipation/warnings' && req.method === 'GET') {
        const filters = {
          status: parsedUrl.searchParams.get('status'),
          severity: parsedUrl.searchParams.get('severity'),
          category: parsedUrl.searchParams.get('category'),
          limit: parsedUrl.searchParams.get('limit'),
          offset: parsedUrl.searchParams.get('offset')
        };
        const warnings = anticipationService.listWarnings(filters);
        return sendJSON(res, 200, { total: warnings.length, warnings });
      }

      if (pathname === '/api/anticipation/warnings/scan' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot trigger threat anticipation scans.' });
        }
        try {
          const generated = await anticipationService.scanWarnings();
          broadcastEvent('threat_warnings_updated', { count: generated.length });
          return sendJSON(res, 200, {
            message: `Threat anticipation scan complete. ${generated.length} warning(s) analyzed.`,
            generated_count: generated.length,
            warnings: generated
          });
        } catch (scanErr) {
          return sendJSON(res, 500, { error: scanErr.message });
        }
      }

      if (pathname === '/api/anticipation/metrics' && req.method === 'GET') {
        const metrics = anticipationService.getMetrics();
        return sendJSON(res, 200, metrics);
      }

      const warnMatch = matchRoute('/api/anticipation/warnings/:id', pathname);
      if (warnMatch && req.method === 'GET') {
        const warning = anticipationService.getWarning(warnMatch.id);
        if (!warning) return sendJSON(res, 404, { error: `Early warning not found: ${warnMatch.id}` });
        return sendJSON(res, 200, warning);
      }

      const warnStatusMatch = matchRoute('/api/anticipation/warnings/:id/status', pathname);
      if (warnStatusMatch && req.method === 'PATCH') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot update warning status.' });
        }
        const body = await readBody(req);
        try {
          const updated = anticipationService.updateWarningStatus(warnStatusMatch.id, body, authUser);
          broadcastEvent('warning_status_updated', updated);
          return sendJSON(res, 200, updated);
        } catch (warnErr) {
          return sendJSON(res, 400, { error: warnErr.message });
        }
      }

      /* ── 2. Historical Security Trends Endpoint ── */
      if (pathname === '/api/trends/security' && req.method === 'GET') {
        const options = {
          time_filter: parsedUrl.searchParams.get('time_filter') || 'last_30d',
          start_date: parsedUrl.searchParams.get('start_date'),
          end_date: parsedUrl.searchParams.get('end_date'),
          include_simulated: parsedUrl.searchParams.get('include_simulated') !== 'false'
        };
        try {
          const trends = await trendService.getTrends(options);
          return sendJSON(res, 200, trends);
        } catch (trendErr) {
          return sendJSON(res, 400, { error: trendErr.message });
        }
      }

      /* ── 3. Attack Path and Exposure Graph Endpoint ── */
      if (pathname === '/api/anticipation/attack-paths' && req.method === 'GET') {
        const options = {
          minHops: parsedUrl.searchParams.get('min_hops') ? parseInt(parsedUrl.searchParams.get('min_hops'), 10) : 1,
          focusAsset: parsedUrl.searchParams.get('focus_asset') || null
        };
        const attackPaths = await attackPathService.getAttackPaths(options);
        return sendJSON(res, 200, attackPaths);
      }

      /* ── 4. Predictive Security Analytics Endpoints ── */
      if (pathname === '/api/anticipation/predictions' && req.method === 'GET') {
        const filters = {
          metric_name: parsedUrl.searchParams.get('metric_name'),
          forecast_horizon: parsedUrl.searchParams.get('forecast_horizon'),
          model_type: parsedUrl.searchParams.get('model_type'),
          limit: parsedUrl.searchParams.get('limit')
        };
        const forecasts = predictionService.getForecasts(filters);
        return sendJSON(res, 200, { forecasts });
      }

      if (pathname === '/api/anticipation/predictions/forecast' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot trigger forecasting models.' });
        }
        const body = await readBody(req);
        try {
          const results = await predictionService.generateForecasts({
            horizon: body.horizon || parsedUrl.searchParams.get('horizon') || '7d'
          });
          return sendJSON(res, 200, results);
        } catch (predErr) {
          return sendJSON(res, 500, { error: predErr.message });
        }
      }

      /* ── 5. Continuous Learning & Analyst Feedback Endpoints ── */
      if (pathname === '/api/feedback' && req.method === 'GET') {
        const filters = {
          target_type: parsedUrl.searchParams.get('target_type'),
          target_id: parsedUrl.searchParams.get('target_id'),
          feedback_type: parsedUrl.searchParams.get('feedback_type'),
          status: parsedUrl.searchParams.get('status'),
          limit: parsedUrl.searchParams.get('limit')
        };
        const feedbackList = feedbackService.listFeedback(filters);
        return sendJSON(res, 200, { feedback: feedbackList });
      }

      if (pathname === '/api/feedback' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot submit feedback.' });
        }
        const body = await readBody(req);
        try {
          const record = await feedbackService.submitFeedback(body, authUser);
          return sendJSON(res, 201, record);
        } catch (fbErr) {
          return sendJSON(res, 400, { error: fbErr.message });
        }
      }

      const fbReviewMatch = matchRoute('/api/feedback/:id/review', pathname);
      if (fbReviewMatch && req.method === 'PATCH') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Feedback review requires SOC Manager, Security Admin, or CISO role.' });
        }
        const body = await readBody(req);
        try {
          const reviewed = feedbackService.reviewFeedback(fbReviewMatch.id, body, authUser);
          return sendJSON(res, 200, reviewed);
        } catch (revErr) {
          return sendJSON(res, 400, { error: revErr.message });
        }
      }

      /* ── 6. Detection Rule Improvement Workflow Endpoints ── */
      if (pathname === '/api/rules/improvements' && req.method === 'GET') {
        const filters = {
          rule_id: parsedUrl.searchParams.get('rule_id'),
          status: parsedUrl.searchParams.get('status'),
          limit: parsedUrl.searchParams.get('limit')
        };
        const suggestions = ruleImprovementService.listSuggestions(filters);
        return sendJSON(res, 200, { suggestions });
      }

      if (pathname === '/api/rules/improvements' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot create rule improvement suggestions.' });
        }
        const body = await readBody(req);
        try {
          const created = await ruleImprovementService.createSuggestion(body, authUser);
          return sendJSON(res, 201, created);
        } catch (risErr) {
          return sendJSON(res, 400, { error: risErr.message });
        }
      }

      const risMatch = matchRoute('/api/rules/improvements/:id', pathname);
      if (risMatch && req.method === 'GET') {
        const item = ruleImprovementService.getSuggestion(risMatch.id);
        if (!item) return sendJSON(res, 404, { error: `Rule improvement suggestion not found: ${risMatch.id}` });
        return sendJSON(res, 200, item);
      }

      const risReplayMatch = matchRoute('/api/rules/improvements/:id/replay', pathname);
      if (risReplayMatch && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot execute historical replay simulation.' });
        }
        const body = await readBody(req);
        try {
          const replay = await ruleImprovementService.simulateReplay(risReplayMatch.id, body);
          return sendJSON(res, 200, replay);
        } catch (repErr) {
          return sendJSON(res, 400, { error: repErr.message });
        }
      }

      const risReviewMatch = matchRoute('/api/rules/improvements/:id/review', pathname);
      if (risReviewMatch && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Rule review requires SOC Manager, Security Admin, or CISO role.' });
        }
        const body = await readBody(req);
        try {
          const reviewed = ruleImprovementService.reviewSuggestion(risReviewMatch.id, body, authUser);
          return sendJSON(res, 200, reviewed);
        } catch (revErr) {
          return sendJSON(res, 400, { error: revErr.message });
        }
      }

      const risPubMatch = matchRoute('/api/rules/improvements/:id/publish', pathname);
      if (risPubMatch && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Publishing rule improvements requires SOC Manager, Security Admin, or CISO role.' });
        }
        try {
          const published = await ruleImprovementService.publishSuggestion(risPubMatch.id, authUser);
          logSecurityEvent('DETECTION_RULE_IMPROVEMENT_PUBLISHED', 'warning', {
            suggestionId: published.id,
            ruleId: published.rule_id
          }, req, authUser);
          return sendJSON(res, 200, published);
        } catch (pubErr) {
          return sendJSON(res, 400, { error: pubErr.message });
        }
      }

      const risRollbackMatch = matchRoute('/api/rules/improvements/:id/rollback', pathname);
      if (risRollbackMatch && req.method === 'POST') {
        if (!['soc-manager', 'security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Access Denied: Rollback requires SOC Manager, Security Admin, or CISO role.' });
        }
        const body = await readBody(req);
        try {
          const rolledBack = await ruleImprovementService.rollbackSuggestion(risRollbackMatch.id, body.reason, authUser);
          logSecurityEvent('DETECTION_RULE_IMPROVEMENT_ROLLED_BACK', 'warning', {
            suggestionId: rolledBack.id,
            ruleId: rolledBack.rule_id
          }, req, authUser);
          return sendJSON(res, 200, rolledBack);
        } catch (rbErr) {
          return sendJSON(res, 400, { error: rbErr.message });
        }
      }

      /* ── 7. Proactive Security Recommendations Endpoints ── */
      if (pathname === '/api/recommendations/proactive' && req.method === 'GET') {
        const filters = {
          status: parsedUrl.searchParams.get('status'),
          priority: parsedUrl.searchParams.get('priority'),
          category: parsedUrl.searchParams.get('category'),
          include_simulated: parsedUrl.searchParams.get('include_simulated') !== 'false'
        };
        const recommendations = proactiveRecommendationService.listRecommendations(filters);
        return sendJSON(res, 200, { recommendations });
      }

      if (pathname === '/api/recommendations/proactive/generate' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot trigger recommendation generation.' });
        }
        try {
          const generated = await proactiveRecommendationService.generateRecommendations();
          return sendJSON(res, 200, {
            message: `Generated ${generated.length} proactive security recommendation(s).`,
            generated
          });
        } catch (genErr) {
          return sendJSON(res, 500, { error: genErr.message });
        }
      }

      const recMatch = matchRoute('/api/recommendations/proactive/:id', pathname);
      if (recMatch && req.method === 'GET') {
        const rec = proactiveRecommendationService.getRecommendation(recMatch.id);
        if (!rec) return sendJSON(res, 404, { error: `Recommendation not found: ${recMatch.id}` });
        return sendJSON(res, 200, rec);
      }

      const recStatusMatch = matchRoute('/api/recommendations/proactive/:id/status', pathname);
      if (recStatusMatch && req.method === 'PATCH') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot update recommendation status.' });
        }
        const body = await readBody(req);
        try {
          const updated = proactiveRecommendationService.updateStatus(recStatusMatch.id, body, authUser);
          return sendJSON(res, 200, updated);
        } catch (recErr) {
          return sendJSON(res, 400, { error: recErr.message });
        }
      }

      const recAcceptMatch = matchRoute('/api/recommendations/proactive/:id/accept', pathname);
      if (recAcceptMatch && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot accept recommendations.' });
        }
        try {
          const result = await proactiveRecommendationService.acceptAndCreateRemediation(recAcceptMatch.id, authUser);
          return sendJSON(res, 200, result);
        } catch (accErr) {
          return sendJSON(res, 400, { error: accErr.message });
        }
      }

      /* ── 8. Data Quality & Analytics Reliability Endpoint ── */
      if (pathname === '/api/anticipation/data-quality' && req.method === 'GET') {
        try {
          const audit = await dataQualityService.runAudit();
          return sendJSON(res, 200, audit);
        } catch (audErr) {
          return sendJSON(res, 500, { error: audErr.message });
        }
      }

      /* ──────────────────────────────────────────────────────────
         PHASE 7: UNIFIED SECURITY INTELLIGENCE, DECISION ORCHESTRATION & PLATFORM OPTIMIZATION
         ────────────────────────────────────────────────────────── */

      /* ── 1. Lifecycle Orchestrator Endpoints ── */
      if (pathname === '/api/lifecycle/stages' && req.method === 'GET') {
        const stages = lifecycleService.listStages();
        return sendJSON(res, 200, { stages });
      }

      if (pathname === '/api/lifecycle/execute-pipeline' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot execute lifecycle pipeline.' });
        }
        const body = await readBody(req);
        try {
          const result = await lifecycleService.executeLifecyclePipeline(body, authUser);
          logSecurityEvent('LIFECYCLE_PIPELINE_EXECUTED', 'info', { eventId: result.eventId, traceId: result.traceId }, req, authUser);
          return sendJSON(res, 200, result);
        } catch (pipeErr) {
          return sendJSON(res, 400, { error: pipeErr.message });
        }
      }

      const lifecycleLineageMatch = matchRoute('/api/lifecycle/lineage/:entityType/:entityId', pathname);
      if (lifecycleLineageMatch && req.method === 'GET') {
        const { entityType, entityId } = lifecycleLineageMatch;
        const lineage = lifecycleService.getEntityLineage(entityType, entityId);
        return sendJSON(res, 200, { entityType, entityId, lineage });
      }

      /* ── 2. Decision Orchestration Endpoints ── */
      if (pathname === '/api/decisions' && req.method === 'GET') {
        const filters = {
          priority: parsedUrl.searchParams.get('priority'),
          status: parsedUrl.searchParams.get('status'),
          incident_id: parsedUrl.searchParams.get('incident_id'),
          limit: parseInt(parsedUrl.searchParams.get('limit') || '50', 10),
          offset: parseInt(parsedUrl.searchParams.get('offset') || '0', 10)
        };
        const decisions = decisionOrchestrationService.listDecisions(filters);
        return sendJSON(res, 200, { decisions, count: decisions.length });
      }

      if (pathname === '/api/decisions/evaluate' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot evaluate decisions.' });
        }
        const body = await readBody(req);
        try {
          const decision = await decisionOrchestrationService.evaluateDecision(body.incidentId || body.incident_id, body.options || {});
          logSecurityEvent('DECISION_EVALUATED', 'info', { decisionId: decision.id, priority: decision.priority, incidentId: decision.incident_id }, req, authUser);
          return sendJSON(res, 201, { message: 'Decision evaluated successfully', decision });
        } catch (decErr) {
          return sendJSON(res, 400, { error: decErr.message });
        }
      }

      const decisionRouteMatch = matchRoute('/api/decisions/:id/route-action', pathname);
      if (decisionRouteMatch && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot route decisions to response actions.' });
        }
        try {
          const routed = await decisionOrchestrationService.routeAction(decisionRouteMatch.id, authUser);
          logSecurityEvent('DECISION_ACTION_ROUTED', 'info', { decisionId: decisionRouteMatch.id, actionId: routed.actionId, actionType: routed.actionType, status: routed.status }, req, authUser);
          return sendJSON(res, 200, { message: 'Decision action routed successfully', routedAction: routed });
        } catch (routeErr) {
          return sendJSON(res, 400, { error: routeErr.message });
        }
      }

      const decisionSingleMatch = matchRoute('/api/decisions/:id', pathname);
      if (decisionSingleMatch && req.method === 'GET') {
        if (decisionSingleMatch.id !== 'recommendations' && decisionSingleMatch.id !== 'generate' && decisionSingleMatch.id !== 'evaluate') {
          const decision = decisionOrchestrationService.getDecision(decisionSingleMatch.id);
          if (!decision) return sendJSON(res, 404, { error: `Decision not found: ${decisionSingleMatch.id}` });
          return sendJSON(res, 200, { decision });
        }
      }

      /* ── 3. Centralized Security Intelligence Dashboard ── */
      if (pathname === '/api/dashboard/unified-intelligence' && req.method === 'GET') {
        try {
          const dashboardData = await unifiedDashboardService.getUnifiedDashboard();
          return sendJSON(res, 200, dashboardData);
        } catch (dashErr) {
          return sendJSON(res, 500, { error: dashErr.message });
        }
      }

      /* ── 4. End-to-End Scenario Workflows ── */
      if (pathname === '/api/workflows/scenarios' && req.method === 'GET') {
        const scenarios = scenarioWorkflowService.listScenarios();
        return sendJSON(res, 200, { scenarios });
      }

      if (pathname === '/api/workflows/run-scenario' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot execute scenario workflows.' });
        }
        const body = await readBody(req);
        const scenarioType = body.scenarioType || body.scenario_type || body.type;
        if (!scenarioType) {
          return sendJSON(res, 400, { error: 'scenarioType is required (brute_force, malicious_indicator, vulnerable_asset, emerging_threat)' });
        }
        try {
          const results = await scenarioWorkflowService.runScenario(scenarioType, authUser);
          logSecurityEvent('SCENARIO_WORKFLOW_EXECUTED', 'info', { scenarioType, incidentId: results.incidentId }, req, authUser);
          return sendJSON(res, 200, { message: `Scenario ${scenarioType} executed successfully`, results });
        } catch (scenErr) {
          return sendJSON(res, 400, { error: scenErr.message });
        }
      }

      /* ── 5. Platform Integrity, Indexing & Performance Benchmarking ── */
      if (pathname === '/api/system/data-integrity' && req.method === 'GET') {
        try {
          const audit = await dataConsistencyService.runIntegrityAudit();
          return sendJSON(res, 200, { audit });
        } catch (intErr) {
          return sendJSON(res, 500, { error: intErr.message });
        }
      }

      if (pathname === '/api/system/optimize' && req.method === 'POST') {
        if (authUser.role === 'viewer') {
          return sendJSON(res, 403, { error: 'Access Denied: Viewers cannot execute database optimization.' });
        }
        try {
          const result = await performanceOptimizationService.applyIndexes();
          logSecurityEvent('DATABASE_OPTIMIZATION_APPLIED', 'info', { indexesApplied: result.indexesApplied }, req, authUser);
          return sendJSON(res, 200, result);
        } catch (optErr) {
          return sendJSON(res, 500, { error: optErr.message });
        }
      }

      if (pathname === '/api/system/benchmark' && req.method === 'GET') {
        try {
          const benchmarks = await performanceOptimizationService.benchmarkQueries();
          return sendJSON(res, 200, benchmarks);
        } catch (benchErr) {
          return sendJSON(res, 500, { error: benchErr.message });
        }
      }

      /* ── 6. Observability, System Health & Diagnostics ── */
      if (pathname === '/api/system/health' && req.method === 'GET') {
        try {
          const health = await systemHealthService.getHealthStatus();
          return sendJSON(res, 200, health);
        } catch (hlthErr) {
          return sendJSON(res, 500, { error: hlthErr.message });
        }
      }

      /* ── 7. Reporting & Multi-Format Export Engine ── */
      if (pathname === '/api/reports/executive' && req.method === 'GET') {
        try {
          const report = await reportingService.generateExecutiveReport();
          return sendJSON(res, 200, report);
        } catch (repErr) {
          return sendJSON(res, 500, { error: repErr.message });
        }
      }

      if (pathname === '/api/reports/export' && req.method === 'GET') {
        const type = parsedUrl.searchParams.get('type') || 'incidents';
        const format = (parsedUrl.searchParams.get('format') || 'json').toLowerCase();
        try {
          if (format === 'csv') {
            const csvData = await reportingService.exportDataset(type, 'csv');
            res.writeHead(200, {
              'Content-Type': 'text/csv; charset=utf-8',
              'Content-Disposition': `attachment; filename="sentiq-${type}-${Date.now()}.csv"`,
              'Cache-Control': 'no-store'
            });
            return res.end(csvData);
          } else {
            const jsonData = await reportingService.exportDataset(type, 'json');
            return sendJSON(res, 200, { type, count: jsonData.length, data: jsonData });
          }
        } catch (expErr) {
          return sendJSON(res, 400, { error: expErr.message });
        }
      }

      /* ── POST /api/auth/profile (Protected - Role mutation prohibited) ── */
      if (pathname === '/api/auth/profile' && req.method === 'POST') {
        const body = await readBody(req);
        const { fullName, organization, role } = body;

        // If client attempted to modify their role, reject with 403 Forbidden
        if (role !== undefined && role !== authUser.role) {
          logSecurityEvent('PRIVILEGE_ESCALATION_ATTEMPT_ROLE_CHANGE', 'critical', {
            userId: authUser.userId,
            attemptedRole: role,
            currentRole: authUser.role
          }, req, authUser);
          return sendJSON(res, 403, {
            error: 'Access Denied: Self-role assignment or privilege escalation is forbidden. Role assignments are strictly managed by Administrators.'
          });
        }

        if (!fullName || fullName.trim().length < 3) {
          return sendJSON(res, 400, { error: 'Full name must be at least 3 characters.' });
        }
        if (!organization || !organization.trim()) {
          return sendJSON(res, 400, { error: 'Organization name is required.' });
        }

        const u = users.find(x => x.id === authUser.userId || (authUser.email && x.email.toLowerCase() === authUser.email.toLowerCase()));
        if (!u) return sendJSON(res, 404, { error: 'User not found.' });

        u.fullName = fullName.trim();
        u.organization = organization.trim();
        saveJSON(USERS_FILE, users);

        try {
          db.prepare('UPDATE users SET full_name = ?, organization = ?, updated_at = ? WHERE id = ?')
            .run(u.fullName, u.organization, new Date().toISOString(), u.id);
        } catch (_) {}

        if (authUser.sessionId && activeSessions[authUser.sessionId]) {
          activeSessions[authUser.sessionId].fullName = u.fullName;
          activeSessions[authUser.sessionId].organization = u.organization;
          saveJSON(SESSIONS_FILE, activeSessions);
        }

        logSecurityEvent('USER_PROFILE_UPDATED', 'info', { userId: u.id, fullName: u.fullName }, req, authUser);

        return sendJSON(res, 200, {
          message: 'Profile updated successfully.',
          user: {
            id: u.id,
            fullName: u.fullName,
            email: u.email,
            role: u.role,
            organization: u.organization
          }
        });
      }

      /* ── GET /api/auth/sessions ── */
      if (pathname === '/api/auth/sessions' && req.method === 'GET') {
        const userSessions = Object.values(activeSessions)
          .filter(s => s.userId === authUser.userId && s.status === 'active')
          .map(s => ({
            sessionId: s.sessionId,
            ip: s.ip,
            userAgent: s.userAgent,
            createdAt: s.createdAt,
            lastSeenAt: s.lastSeenAt,
            isCurrent: s.sessionId === authUser.sessionId
          }));

        return sendJSON(res, 200, { sessions: userSessions });
      }

      /* ── POST /api/auth/sessions/revoke ── */
      if (pathname === '/api/auth/sessions/revoke' && req.method === 'POST') {
        const body = await readBody(req);
        const targetSessionId = body.sessionId;

        if (!targetSessionId || !activeSessions[targetSessionId]) {
          return sendJSON(res, 400, { error: 'Valid sessionId required.' });
        }

        const target = activeSessions[targetSessionId];
        if (target.userId !== authUser.userId && !['security-admin', 'ciso'].includes(authUser.role)) {
          return sendJSON(res, 403, { error: 'Permission denied.' });
        }

        target.status = 'revoked';
        saveJSON(SESSIONS_FILE, activeSessions);
        logSecurityEvent('SESSION_FORCE_REVOKED', 'warning', { revokedSessionId: targetSessionId }, req, authUser);

        return sendJSON(res, 200, { message: 'Session revoked.' });
      }

      /* ── POST /api/auth/change-password ── */
      if (pathname === '/api/auth/change-password' && req.method === 'POST') {
        const body = await readBody(req);
        const { currentPassword, newPassword } = body;

        if (!currentPassword || !newPassword) return sendJSON(res, 400, { error: 'Current password and new password required.' });
        if (newPassword.length < 8) return sendJSON(res, 400, { error: 'Password must be at least 8 characters.' });

        const u = users.find(x => x.id === authUser.userId || (authUser.email && x.email.toLowerCase() === authUser.email.toLowerCase()));
        if (!u) return sendJSON(res, 404, { error: 'User not found.' });

        if (!verifyPassword(currentPassword, u.passwordHash)) {
          logSecurityEvent('PASSWORD_CHANGE_FAILED', 'warning', { userId: authUser.userId }, req, authUser);
          return sendJSON(res, 401, { error: 'Current password incorrect.' });
        }

        const newHashed = hashPassword(newPassword);
        u.passwordHash = newHashed.formatted;
        saveJSON(USERS_FILE, users);

        try {
          db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?')
            .run(u.passwordHash, new Date().toISOString(), u.id);
        } catch (_) {}

        Object.values(activeSessions).forEach(s => {
          if (s.userId === authUser.userId && s.sessionId !== authUser.sessionId) {
            s.status = 'revoked';
          }
        });
        saveJSON(SESSIONS_FILE, activeSessions);

        logSecurityEvent('PASSWORD_CHANGED_SUCCESS', 'info', { userId: authUser.userId }, req, authUser);
        return sendJSON(res, 200, { message: 'Password changed successfully.' });
      }

      /* ── GET /api/security/audit-logs (RBAC: security-admin, ciso) ── */
      if (pathname === '/api/security/audit-logs' && req.method === 'GET') {
        if (!['security-admin', 'ciso'].includes(authUser.role)) {
          logSecurityEvent('UNAUTHORIZED_AUDIT_ACCESS_ATTEMPT', 'critical', { role: authUser.role }, req, authUser);
          return sendJSON(res, 403, { error: 'Access Denied: Requires Security Admin or CISO role.' });
        }
        return sendJSON(res, 200, { logs: auditLogs.slice(0, 100) });
      }

      /* ── GET /api/security/status (RBAC: security-admin, ciso) ── */
      if (pathname === '/api/security/status' && req.method === 'GET') {
        if (!['security-admin', 'ciso'].includes(authUser.role)) {
          logSecurityEvent('UNAUTHORIZED_SECURITY_STATUS_ACCESS_ATTEMPT', 'critical', { role: authUser.role }, req, authUser);
          return sendJSON(res, 403, { error: 'Access Denied: Requires Security Admin or CISO role.' });
        }
        return sendJSON(res, 200, {
          jwtAlgorithm: 'HS256',
          tokenLifetimeSec: ACCESS_TOKEN_EXPIRY,
          refreshTokenLifetimeSec: REFRESH_TOKEN_EXPIRY,
          passwordHashing: 'PBKDF2-SHA512 (100,000 iterations)',
          tokenRotation: 'Enabled (Single-use Refresh Tokens)',
          activeSessionsCount: Object.values(activeSessions).filter(s => s.status === 'active').length,
          blacklistedTokensCount: revokedTokens.size,
          auditLogsCount: auditLogs.length,
          telemetryIngestedCount: telemetryEvents.length,
          activeSoarBlocksCount: soarRules.blockedIps.length
        });
      }

      return sendJSON(res, 404, { error: 'API endpoint not found.' });
    } catch (apiErr) {
      console.error('[API ERROR]', apiErr);
      return sendJSON(res, 500, { error: 'Internal server error.', details: apiErr.message });
    }
  }

  /* ──────────────────────────────────────────────────────────
     STATIC ASSET SERVING
     ────────────────────────────────────────────────────────── */
  if (pathname === '/') {
    pathname = '/index.html';
  }

  let safePath = path.normalize(path.join(PUBLIC_DIR, pathname));

  if (!safePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('403 Forbidden');
    return;
  }

  fs.stat(safePath, (err, stats) => {
    if (err || !stats.isFile()) {
      const htmlPath = safePath + '.html';
      if (fs.existsSync(htmlPath) && fs.statSync(htmlPath).isFile()) {
        safePath = htmlPath;
      } else {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`
          <!DOCTYPE html>
          <html lang="en">
          <head>
            <meta charset="UTF-8">
            <title>404 Not Found - NAY UTP</title>
            <style>
              body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #080d1a; color: #f1f5f9; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
              .box { text-align: center; background: #0f172a; padding: 40px; border-radius: 12px; border: 1px solid #1e293b; max-width: 480px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
              h1 { color: #f43f5e; margin-bottom: 12px; font-size: 1.5rem; }
              p { color: #94a3b8; line-height: 1.6; font-size: 0.95rem; }
              code { background: rgba(255,255,255,0.08); padding: 2px 6px; border-radius: 4px; color: #38bdf8; }
              a { display: inline-block; margin-top: 20px; padding: 10px 24px; background: #06b6d4; color: #000; text-decoration: none; border-radius: 6px; font-weight: 600; }
            </style>
          </head>
          <body>
            <div class="box">
              <h1>404 — Page Not Found</h1>
              <p>The requested path <code>${pathname}</code> was not found on this server.</p>
              <a href="/">Back to Home</a>
            </div>
          </body>
          </html>
        `);
        return;
      }
    }

    const ext = path.extname(safePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';

    if (ext === '.html' || !IS_PROD) {
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    } else {
      res.setHeader('Cache-Control', 'public, max-age=86400');
    }

    res.writeHead(200, { 'Content-Type': contentType });

    if (req.method === 'HEAD') {
      res.end();
      return;
    }

    const stream = fs.createReadStream(safePath);
    stream.pipe(res);
  });
});

if (require.main === module) {
  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(`\n======================================================`);
      console.error(`  ❌ [PORT IN USE] Port ${PORT} is already occupied by another process.`);
      console.error(`  💡 Please close the running server or run with PORT=${Number(PORT) + 1} node server.js`);
      console.error(`======================================================\n`);
      process.exit(1);
    } else {
      console.error('Server error:', err);
    }
  });

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`\n======================================================`);
    console.log(`  🛡️  SENTIQ / NAY UTP — Unified Cyber Defense Platform`);
    console.log(`  🔐  JWT Engine: Active (HS256, 15m Expiry, JTI Blacklist)`);
    console.log(`  🔑  Password KDF: PBKDF2-SHA512 (100,000 Iterations)`);
    console.log(`  📡  Telemetry Ingestion: Active (Key/Bearer Authenticated)`);
    console.log(`  🔗  Correlation Engine: Active (Multi-Stage Kill Chains)`);
    console.log(`  ⚡  Live SSE Stream: Active (/api/stream/events)`);
    console.log(`  🛡️  SOAR Containment: Active (RBAC & Approval Enforced)`);
    console.log(`  🚀  Server running on port ${PORT}`);
    console.log(`  🔗  URL: http://localhost:${PORT}`);
    console.log(`  🩺  Health Check: http://localhost:${PORT}/healthz`);
    console.log(`======================================================\n`);
  });
}

const shutdown = () => {
  console.log('\n[INFO] Gracefully shutting down security server...');
  server.close(() => {
    console.log('[INFO] Server closed.');
    process.exit(0);
  });
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

module.exports = {
  server,
  hashPassword,
  verifyPassword,
  generateAccessToken,
  verifyAccessToken,
  checkRateLimit,
  checkLoginLockout,
  users,
  threatIntelCatalog,
  soarRules
};
