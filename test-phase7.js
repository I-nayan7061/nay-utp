/**
 * test-phase7.js — SENTIQ (Phase 7) Master End-to-End Test Suite
 * Master Verification: Unified Security Intelligence, Decision Orchestration, End-to-End Validation & Platform Optimization
 *
 * Scenarios Tested:
 *  1. 10-Stage Lifecycle catalog retrieval (GET /api/lifecycle/stages).
 *  2. Full 10-stage lifecycle pipeline execution (POST /api/lifecycle/execute-pipeline).
 *  3. Entity provenance and lineage tracing (GET /api/lifecycle/lineage/:entityType/:entityId).
 *  4. Decision Orchestration multi-factor evaluation (POST /api/decisions/evaluate).
 *  5. Decision Engine P1-P4 priority scoring and explainability.
 *  6. Decision routing to Phase 5 SOAR response actions (POST /api/decisions/:id/route-action).
 *  7. SOAR approval gating: high-impact actions set to PENDING_APPROVAL.
 *  8. Centralized Security Intelligence Dashboard (GET /api/dashboard/unified-intelligence).
 *  9. Workflow Scenario 1: Brute Force attack lifecycle execution.
 * 10. Workflow Scenario 2: Malicious C2 indicator ingestion & containment.
 * 11. Workflow Scenario 3: Vulnerable critical asset & KEV exploit lifecycle.
 * 12. Workflow Scenario 4: Emerging threat anticipation & proactive hardening.
 * 13. Data Consistency & referential integrity audit (GET /api/system/data-integrity).
 * 14. Performance indexing & optimization (POST /api/system/optimize).
 * 15. Query latency benchmarking (GET /api/system/benchmark).
 * 16. Observability, System Health & Diagnostics (GET /api/system/health).
 * 17. Zero secret leakage in health & diagnostic outputs.
 * 18. Executive Posture Report generation (GET /api/reports/executive).
 * 19. Multi-format CSV dataset export (GET /api/reports/export?type=incidents&format=csv).
 * 20. Multi-format JSON dataset export (GET /api/reports/export?type=decisions&format=json).
 * 21. RBAC security enforcement: viewer forbidden from executing actions or optimizing DB.
 * 22. Cross-phase regression check: Phase 1-6 critical APIs healthy.
 */

'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const TEST_PORT = 3701;
const TEST_JWT_SECRET = 'sentiq-phase7-test-signing-key-ultra-secure-2026';
const TEST_SENSOR_KEY = 'sentiq-collector-key-2026';
const TEST_DB_PATH = path.join(__dirname, '.security_data', 'test-phase7.db');

function createSignedJwt(payload, secret = TEST_JWT_SECRET, header = { alg: 'HS256', typ: 'JWT' }) {
  const encHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const encPayload = Buffer.from(JSON.stringify({ ...payload, exp, iat: Math.floor(Date.now() / 1000), jti: crypto.randomUUID() })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(`${encHeader}.${encPayload}`).digest('base64url');
  return `${encHeader}.${encPayload}.${signature}`;
}

const tokens = {
  viewer: createSignedJwt({ userId: 'u-viewer', email: 'viewer@sentiq.internal', role: 'viewer' }),
  analyst: createSignedJwt({ userId: 'u-analyst', email: 'analyst@sentiq.internal', role: 'analyst' }),
  socManager: createSignedJwt({ userId: 'u-soc-mgr', email: 'manager@sentiq.internal', role: 'soc-manager' }),
  admin: createSignedJwt({ userId: 'u-admin', email: 'admin@sentiq.internal', role: 'security-admin' }),
  ciso: createSignedJwt({ userId: 'u-ciso', email: 'ciso@sentiq.internal', role: 'ciso' })
};

function makeRequest(options, postData = null) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      timeout: 10000,
      ...options
    }, res => {
      let buf = '';
      res.on('data', chunk => { buf += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(buf); } catch (_) { json = buf; }
        resolve({ status: res.statusCode, headers: res.headers, body: json });
      });
    });
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Request timed out'));
    });
    if (postData) {
      const dataStr = typeof postData === 'string' ? postData : JSON.stringify(postData);
      req.setHeader('Content-Type', 'application/json');
      req.setHeader('Content-Length', Buffer.byteLength(dataStr));
      req.write(dataStr);
    }
    req.end();
  });
}

let serverProcess = null;
let passCount = 0;
let failCount = 0;

function assert(condition, message) {
  if (condition) {
    passCount++;
    console.log(`  \x1b[32m✅ PASS:\x1b[0m ${message}`);
  } else {
    failCount++;
    console.error(`  \x1b[31m❌ FAIL:\x1b[0m ${message}`);
  }
}

async function runPhase7Tests() {
  console.log('\n=============================================================');
  console.log('  🛡️   SENTIQ (PHASE 7) — UNIFIED SECURITY INTELLIGENCE & OPTIMIZATION');
  console.log('=============================================================\n');

  // Clean test database
  try {
    if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
    if (fs.existsSync(TEST_DB_PATH + '-wal')) fs.unlinkSync(TEST_DB_PATH + '-wal');
    if (fs.existsSync(TEST_DB_PATH + '-shm')) fs.unlinkSync(TEST_DB_PATH + '-shm');
  } catch (_) {}

  const { getDatabase, migrateFromJSON } = require('./db/database');
  const db = getDatabase(TEST_DB_PATH);
  migrateFromJSON(db);

  console.log('  🚀 Starting isolated HTTP test server on port ' + TEST_PORT + '...');

  const serverEnv = {
    ...process.env,
    PORT: String(TEST_PORT),
    JWT_SECRET: TEST_JWT_SECRET,
    SENSOR_API_KEY: TEST_SENSOR_KEY,
    DB_PATH: TEST_DB_PATH,
    ALLOWED_ORIGINS: 'http://localhost:3701,http://127.0.0.1:3701',
    NODE_ENV: 'development'
  };

  serverProcess = spawn('node', ['server.js'], {
    env: serverEnv,
    cwd: path.resolve(__dirname),
    stdio: ['ignore', 'pipe', 'pipe']
  });

  serverProcess.stdout.on('data', d => {
    // console.log('[Server stdout]', d.toString());
  });

  serverProcess.stderr.on('data', d => {
    console.error('[Server stderr]', d.toString());
  });

  // Wait for server to start
  let started = false;
  for (let i = 0; i < 40; i++) {
    try {
      const res = await makeRequest({
        path: '/api/lifecycle/stages',
        method: 'GET',
        headers: { Authorization: `Bearer ${tokens.analyst}` }
      });
      if (res.status === 200) { started = true; break; }
    } catch (_) {}
    await new Promise(r => setTimeout(r, 150));
  }

  if (!started) {
    console.error('  ❌ Failed to start test server within 6s');
    process.exit(1);
  }
  console.log('  🟢 Test server online. Commencing Phase 7 verification suites.\n');

  try {
    /* ── SUITE 1: 10-Stage Lifecycle Orchestrator ── */
    console.log('--- SUITE 1: 10-Stage Lifecycle Orchestrator ---');

    // 1.1 Retrieve stages catalog
    const stagesRes = await makeRequest({
      path: '/api/lifecycle/stages',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(stagesRes.status === 200, 'GET /api/lifecycle/stages returns HTTP 200');
    assert(Array.isArray(stagesRes.body.stages) && stagesRes.body.stages.length === 10, 'All 10 lifecycle stages present in catalog');
    const stageNames = stagesRes.body.stages.map(s => s.stage);
    assert(stageNames.includes('OBSERVE') && stageNames.includes('DECIDE') && stageNames.includes('LEARN'), 'Lifecycle stages include OBSERVE, DECIDE, and LEARN');

    // 1.2 Execute complete lifecycle pipeline for an event
    const rawTelemetry = {
      timestamp: new Date().toISOString(),
      sourceIp: '198.51.100.77',
      destIp: '10.0.0.15',
      eventType: 'ssh_login_failure',
      username: 'root',
      message: 'Failed SSH password authentication for root from 198.51.100.77 port 48122'
    };

    const pipeRes = await makeRequest({
      path: '/api/lifecycle/execute-pipeline',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    }, rawTelemetry);

    assert(pipeRes.status === 200, 'POST /api/lifecycle/execute-pipeline returns HTTP 200');
    assert(pipeRes.body.traceId && pipeRes.body.stagesExecuted, 'Lifecycle execution returns traceId and stagesExecuted list');
    assert(pipeRes.body.stagesExecuted.length >= 7, 'Pipeline progressed through at least 7 operational lifecycle stages');

    // 1.3 Lineage provenance trace
    const lineageRes = await makeRequest({
      path: `/api/lifecycle/lineage/event/${pipeRes.body.eventId}`,
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(lineageRes.status === 200, 'GET /api/lifecycle/lineage/event/:id returns HTTP 200');
    assert(lineageRes.body.lineage && lineageRes.body.lineage.stages, 'Lineage trace contains recorded lifecycle events');

    /* ── SUITE 2: Unified Decision Orchestration ── */
    console.log('\n--- SUITE 2: Unified Decision Orchestration ---');

    // Seed an incident for decision evaluation
    const incId = 'inc-c2-test-' + Date.now().toString(36);
    db.prepare(`
      INSERT INTO incidents (id, title, description, severity, status, category, target_host, source_ip, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
    `).run(incId, 'Active C2 Beaconing to Sanctioned IP', 'Internal host beaconing to known malicious C2 controller', 'critical', 'investigating', 'network', 'db-srv-01', '198.51.100.77');

    // 2.1 Evaluate decision
    const evalRes = await makeRequest({
      path: '/api/decisions/evaluate',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    }, { incidentId: incId });

    assert(evalRes.status === 201, 'POST /api/decisions/evaluate returns HTTP 201 Created');
    assert(evalRes.body.decision && evalRes.body.decision.priority, 'Decision generated with explicit priority rating');
    assert(['P1', 'P2', 'P3', 'P4'].includes(evalRes.body.decision.priority), 'Decision priority is in canonical P1-P4 range');
    assert(typeof evalRes.body.decision.priority_score === 'number', 'Priority score is numeric composite index');
    assert(evalRes.body.decision.explanation && evalRes.body.decision.explanation.length > 20, 'Decision has transparent explainability justification');

    const decisionId = evalRes.body.decision.id;

    // 2.2 List decisions
    const listDecRes = await makeRequest({
      path: '/api/decisions?limit=10',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(listDecRes.status === 200, 'GET /api/decisions returns HTTP 200');
    assert(listDecRes.body.decisions && listDecRes.body.decisions.length >= 1, 'Decisions list returns generated decision');

    // 2.3 Route decision to SOAR with approval gating
    const routeRes = await makeRequest({
      path: `/api/decisions/${decisionId}/route-action`,
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.socManager}` }
    }, { note: 'Approved routing by SOC Manager' });

    assert(routeRes.status === 200, 'POST /api/decisions/:id/route-action returns HTTP 200');
    assert(routeRes.body.routedAction && routeRes.body.routedAction.actionId, 'Action created in SOAR response_actions table');
    // For P1/P2 critical decisions, status must be PENDING_APPROVAL
    if (['P1', 'P2'].includes(evalRes.body.decision.priority)) {
      assert(routeRes.body.routedAction.status === 'PENDING_APPROVAL', 'High-impact P1/P2 action strictly routed to PENDING_APPROVAL status');
    }

    /* ── SUITE 3: Centralized Security Intelligence Dashboard ── */
    console.log('\n--- SUITE 3: Centralized Security Intelligence Dashboard ---');

    const dashRes = await makeRequest({
      path: '/api/dashboard/unified-intelligence',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });

    assert(dashRes.status === 200, 'GET /api/dashboard/unified-intelligence returns HTTP 200');
    const d = dashRes.body;
    assert(d.pillar1_posture && typeof d.pillar1_posture.postureScore === 'number', 'Pillar 1 (Posture) present with numeric score');
    assert(d.pillar2_threat_intelligence && typeof d.pillar2_threat_intelligence.activeIndicatorsCount === 'number', 'Pillar 2 (Threat Intel) present');
    assert(d.pillar3_detection_investigation && typeof d.pillar3_detection_investigation.totalAlerts === 'number', 'Pillar 3 (Detection) present');
    assert(d.pillar4_threat_anticipation && typeof d.pillar4_threat_anticipation.activeWarningsCount === 'number', 'Pillar 4 (Anticipation) present');
    assert(d.pillar5_response_remediation && typeof d.pillar5_response_remediation.totalActionsExecuted === 'number', 'Pillar 5 (Response & SOAR) present');
    assert(d.pillar6_decision_orchestration && typeof d.pillar6_decision_orchestration.totalDecisions === 'number', 'Pillar 6 (Decisions) present');

    /* ── SUITE 4: End-to-End Scenario Workflows ── */
    console.log('\n--- SUITE 4: End-to-End Scenario Workflows ---');

    // 4.1 Scenario 1: Brute Force
    const sc1Res = await makeRequest({
      path: '/api/workflows/run-scenario',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.socManager}` }
    }, { scenarioType: 'brute_force' });
    assert(sc1Res.status === 200, 'Scenario 1 (brute_force) executes successfully (HTTP 200)');
    assert(sc1Res.body.results.incidentId, 'Scenario 1 correlates events into incident');
    assert(sc1Res.body.results.decision, 'Scenario 1 evaluates decision record');

    // 4.2 Scenario 2: Malicious Indicator
    const sc2Res = await makeRequest({
      path: '/api/workflows/run-scenario',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.socManager}` }
    }, { scenarioType: 'malicious_indicator' });
    assert(sc2Res.status === 200, 'Scenario 2 (malicious_indicator) executes successfully (HTTP 200)');
    assert(sc2Res.body.results.indicator, 'Scenario 2 creates threat indicator record');

    // 4.3 Scenario 3: Vulnerable Asset
    const sc3Res = await makeRequest({
      path: '/api/workflows/run-scenario',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.socManager}` }
    }, { scenarioType: 'vulnerable_asset' });
    assert(sc3Res.status === 200, 'Scenario 3 (vulnerable_asset) executes successfully (HTTP 200)');
    assert(sc3Res.body.results.asset && sc3Res.body.results.vulnerability, 'Scenario 3 links asset to vulnerability');

    // 4.4 Scenario 4: Emerging Threat
    const sc4Res = await makeRequest({
      path: '/api/workflows/run-scenario',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.socManager}` }
    }, { scenarioType: 'emerging_threat' });
    assert(sc4Res.status === 200, 'Scenario 4 (emerging_threat) executes successfully (HTTP 200)');
    assert(sc4Res.body.results.earlyWarning, 'Scenario 4 triggers threat anticipation early warning');

    /* ── SUITE 5: Platform Integrity, Optimization & Diagnostics ── */
    console.log('\n--- SUITE 5: Platform Integrity, Optimization & Diagnostics ---');

    // 5.1 Referential integrity audit
    const intRes = await makeRequest({
      path: '/api/system/data-integrity',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(intRes.status === 200, 'GET /api/system/data-integrity returns HTTP 200');
    assert(intRes.body.audit && intRes.body.audit.foreignKeyViolations === 0, 'Zero foreign key violations across database schema');
    assert(intRes.body.audit.status === 'HEALTHY', 'Database integrity audit reports HEALTHY');

    // 5.2 Performance Index Optimization
    const optRes = await makeRequest({
      path: '/api/system/optimize',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.admin}` }
    }, {});
    assert(optRes.status === 200, 'POST /api/system/optimize applies indexing (HTTP 200)');
    assert(optRes.body.success === true && typeof optRes.body.indexesApplied === 'number', 'Indexes applied idempotently without errors');

    // 5.3 Latency Benchmarking
    const benchRes = await makeRequest({
      path: '/api/system/benchmark',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(benchRes.status === 200, 'GET /api/system/benchmark returns HTTP 200');
    assert(benchRes.body.benchmarks && benchRes.body.benchmarks.length >= 3, 'Query benchmarks returned for core operational tables');
    const allFast = benchRes.body.benchmarks.every(b => b.durationMs < 100);
    assert(allFast, 'All benchmark queries execute within sub-100ms threshold');

    // 5.4 System Health & Observability
    const hlthRes = await makeRequest({
      path: '/api/system/health',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(hlthRes.status === 200, 'GET /api/system/health returns HTTP 200');
    const h = hlthRes.body;
    assert(h.status === 'healthy' || h.status === 'operational', 'System status reports healthy or operational');
    assert(h.database && h.database.connected === true, 'Database reports connected');
    assert(h.database.journalMode === 'wal', 'Database operates in SQLite WAL mode');
    assert(h.security && typeof h.security.securityPostureScore === 'number', 'Security posture index included in health diagnostics');

    // 5.5 Zero Secret Leakage Verification
    const hlthString = JSON.stringify(hlthRes.body);
    assert(!hlthString.includes(TEST_JWT_SECRET), 'Zero secret leakage: JWT secret is never leaked');
    assert(!hlthString.includes(TEST_SENSOR_KEY), 'Zero secret leakage: Sensor collector key is never leaked');
    assert(!hlthString.includes('passwordHash'), 'Zero secret leakage: Password hashes are never leaked');

    /* ── SUITE 6: Executive Reporting & Multi-Format Export ── */
    console.log('\n--- SUITE 6: Executive Reporting & Multi-Format Export ---');

    // 6.1 Executive Report Generation
    const repRes = await makeRequest({
      path: '/api/reports/executive',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.ciso}` }
    });
    assert(repRes.status === 200, 'GET /api/reports/executive returns HTTP 200');
    assert(repRes.body.executiveSummary && repRes.body.postureMetrics, 'Executive report includes executive summary and posture metrics');
    assert(repRes.body.threatLandscape && repRes.body.responseEffectiveness, 'Executive report includes threat landscape and response effectiveness');

    // 6.2 CSV Dataset Export
    const csvRes = await makeRequest({
      path: '/api/reports/export?type=incidents&format=csv',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(csvRes.status === 200, 'GET /api/reports/export (format=csv) returns HTTP 200');
    assert(csvRes.headers['content-type'] && csvRes.headers['content-type'].includes('text/csv'), 'Content-Type header is text/csv');
    assert(typeof csvRes.body === 'string' && csvRes.body.includes('id,title,severity'), 'CSV body starts with valid comma-separated headers');

    // 6.3 JSON Dataset Export
    const jsonRes = await makeRequest({
      path: '/api/reports/export?type=decisions&format=json',
      method: 'GET',
      headers: { Authorization: `Bearer ${tokens.analyst}` }
    });
    assert(jsonRes.status === 200, 'GET /api/reports/export (format=json) returns HTTP 200');
    assert(Array.isArray(jsonRes.body.data), 'Export returns JSON array of records');

    /* ── SUITE 7: RBAC Security Enforcement ── */
    console.log('\n--- SUITE 7: RBAC Security Enforcement ---');

    // 7.1 Viewer blocked from executing lifecycle pipeline
    const vPipeRes = await makeRequest({
      path: '/api/lifecycle/execute-pipeline',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.viewer}` }
    }, rawTelemetry);
    assert(vPipeRes.status === 403, 'RBAC: Viewer blocked from executing lifecycle pipeline (HTTP 403)');

    // 7.2 Viewer blocked from evaluating decisions
    const vEvalRes = await makeRequest({
      path: '/api/decisions/evaluate',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.viewer}` }
    }, { incidentId: incId });
    assert(vEvalRes.status === 403, 'RBAC: Viewer blocked from evaluating decisions (HTTP 403)');

    // 7.3 Viewer blocked from routing decision action
    const vRouteRes = await makeRequest({
      path: `/api/decisions/${decisionId}/route-action`,
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.viewer}` }
    }, {});
    assert(vRouteRes.status === 403, 'RBAC: Viewer blocked from routing decision action (HTTP 403)');

    // 7.4 Viewer blocked from running scenarios
    const vScenRes = await makeRequest({
      path: '/api/workflows/run-scenario',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.viewer}` }
    }, { scenarioType: 'brute_force' });
    assert(vScenRes.status === 403, 'RBAC: Viewer blocked from executing scenario workflows (HTTP 403)');

    // 7.5 Viewer blocked from optimizing database
    const vOptRes = await makeRequest({
      path: '/api/system/optimize',
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.viewer}` }
    }, {});
    assert(vOptRes.status === 403, 'RBAC: Viewer blocked from database optimization (HTTP 403)');

    /* ── SUITE 8: Regression Check across Preceding Phases ── */
    console.log('\n--- SUITE 8: Regression Check across Phases 1-6 ---');

    // Phase 1 auth check
    const regAuth = await makeRequest({ path: '/api/auth/me', method: 'GET', headers: { Authorization: `Bearer ${tokens.analyst}` } });
    assert(regAuth.status === 200, 'Phase 1: JWT authentication remains 100% operational');

    // Phase 2 assets check
    const regAssets = await makeRequest({ path: '/api/assets', method: 'GET', headers: { Authorization: `Bearer ${tokens.analyst}` } });
    assert(regAssets.status === 200, 'Phase 2: Asset inventory API healthy');

    // Phase 3 alerts check
    const regAlerts = await makeRequest({ path: '/api/detection/alerts', method: 'GET', headers: { Authorization: `Bearer ${tokens.analyst}` } });
    assert(regAlerts.status === 200, 'Phase 3: Alert management API healthy');

    // Phase 4 threats check
    const regThreats = await makeRequest({ path: '/api/threats', method: 'GET', headers: { Authorization: `Bearer ${tokens.analyst}` } });
    assert(regThreats.status === 200, 'Phase 4: Threat feed API healthy');

    // Phase 5 SOAR playbooks check
    const regSoar = await makeRequest({ path: '/api/response/playbooks', method: 'GET', headers: { Authorization: `Bearer ${tokens.analyst}` } });
    assert(regSoar.status === 200, 'Phase 5: SOAR playbooks API healthy');

    // Phase 6 early warnings check
    const regWarn = await makeRequest({ path: '/api/anticipation/warnings', method: 'GET', headers: { Authorization: `Bearer ${tokens.analyst}` } });
    assert(regWarn.status === 200, 'Phase 6: Threat anticipation warnings API healthy');

  } catch (err) {
    console.error('  \x1b[31m💥 TEST RUNTIME EXCEPTION:\x1b[0m', err);
    failCount++;
  } finally {
    if (serverProcess) {
      serverProcess.kill('SIGKILL');
    }
    // Clean test database
    try {
      if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
      if (fs.existsSync(TEST_DB_PATH + '-wal')) fs.unlinkSync(TEST_DB_PATH + '-wal');
      if (fs.existsSync(TEST_DB_PATH + '-shm')) fs.unlinkSync(TEST_DB_PATH + '-shm');
    } catch (_) {}
  }

  console.log('\n=============================================================');
  console.log(`  PHASE 7 TEST RESULTS: \x1b[32m${passCount} PASSED\x1b[0m, \x1b[31m${failCount} FAILED\x1b[0m (Total: ${passCount + failCount})`);
  console.log('=============================================================\n');

  if (failCount > 0) {
    process.exit(1);
  } else {
    process.exit(0);
  }
}

runPhase7Tests();
