/**
 * test-phase5.js — SENTIQ (Phase 5) Automated Security & Verification Test Suite
 * Master Verification: Controlled Incident Response, SOAR Automation & Remediation Verification
 *
 * Implements 20 Required Scenarios:
 * 1. Unauthorized user (no JWT) cannot approve action (HTTP 401).
 * 2. Analyst cannot approve action outside permissions (HTTP 403).
 * 3. Viewer/read-only role cannot modify response records (HTTP 403).
 * 4. Separation of duties: Requester cannot approve own high-impact action (HTTP 403).
 * 5. High-impact action (isolate_endpoint) cannot bypass approval (HTTP 400).
 * 6. Rejected action cannot execute (mandatory reason check + rejection enforcement).
 * 7. Expired approval cannot execute (SLA expiry enforcement).
 * 8. Duplicate execution requests do not duplicate actions (Idempotency protection).
 * 9. Invalid targets (malformed IP/domain) are strictly rejected with HTTP 400.
 * 10. Simulation mode marks actions is_simulated: 1 and prevents destructive operations.
 * 11. Live/lab execution blocked without explicit configuration and allowlist check.
 * 12. Connector credentials are not exposed in client responses.
 * 13. Action failure transitions action to FAILED and preserves error message.
 * 14. Verification failure keeps remediation unverified and reopens incident.
 * 15. Unverified actions cannot automatically close incidents.
 * 16. Rollback requests are authorized and record timeline events.
 * 17. Incident timeline records complete response chronology (proposed -> approved -> executed -> verified).
 * 18. Audit records cannot be altered through ordinary application APIs (append-only).
 * 19. Before-and-after risk comparison reflects actual updated evidence.
 * 20. Existing Phase 1–4 functionality continues to work without regressions.
 */

'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const TEST_PORT = 3599;
const TEST_JWT_SECRET = 'sentiq-phase5-test-signing-key-ultra-secure-2026';
const TEST_SENSOR_KEY = 'sentiq-collector-key-2026';
const TEST_DB_PATH = path.join(__dirname, '.security_data', 'test-phase5.db');

// Helper for JWT creation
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
  socManager1: createSignedJwt({ userId: 'u-soc-mgr-1', email: 'manager1@sentiq.internal', role: 'soc-manager' }),
  socManager2: createSignedJwt({ userId: 'u-soc-mgr-2', email: 'manager2@sentiq.internal', role: 'soc-manager' }),
  admin: createSignedJwt({ userId: 'u-admin', email: 'admin@sentiq.internal', role: 'security-admin' }),
  ciso: createSignedJwt({ userId: 'u-ciso', email: 'ciso@sentiq.internal', role: 'ciso' })
};

function makeRequest(options, postData = null) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      timeout: 5000,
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

async function runPhase5Tests() {
  console.log('\n=============================================================');
  console.log('  🛡️  SENTIQ (PHASE 5) — SOAR & INCIDENT RESPONSE TEST SUITE');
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
    ALLOWED_ORIGINS: 'http://localhost:3599,http://127.0.0.1:3599',
    NODE_ENV: 'development'
  };

  serverProcess = spawn('node', ['server.js'], {
    env: serverEnv,
    cwd: path.resolve(__dirname),
    stdio: ['ignore', 'pipe', 'pipe']
  });

  let serverReady = false;
  for (let i = 0; i < 40; i++) {
    try {
      await makeRequest({
        path: '/api/telemetry/ingest',
        method: 'GET'
      });
      serverReady = true;
      break;
    } catch (_) {
      await new Promise(r => setTimeout(r, 150));
    }
  }

  if (!serverReady) {
    throw new Error('Test server failed to start on port ' + TEST_PORT);
  }
  console.log('  ✅ Live test server online.\n');

  try {
    // ------------------------------------------------------------------------
    // SCENARIO 1: Unauthorized user (no JWT) cannot approve action (HTTP 401)
    // ------------------------------------------------------------------------
    console.log('📌 [SCENARIO 1/20] Unauthorized Approval Rejection (401)');
    {
      const res = await makeRequest({
        method: 'POST',
        path: '/api/response/actions/act-dummy/approve'
      }, { comments: 'Attemping no-auth approve' });
      assert(res.status === 401, 'POST /api/response/actions/:id/approve without JWT rejected with 401');
      assert(res.body && res.body.error, 'Response contains unauthorized error message');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 2: Analyst cannot approve action outside permissions (HTTP 403)
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 2/20] Analyst Approval Permission Denial (403)');
    {
      const createRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: {
          'Authorization': `Bearer ${tokens.analyst}`
        }
      }, {
        action_type: 'isolate_endpoint',
        target: '192.168.1.105',
        justification: 'Suspected ransomware beaconing',
        incident_id: 'inc-001'
      });
      assert(createRes.status === 201, 'Analyst can propose high-impact isolate_endpoint action (201)');
      const actionId = createRes.body.id;
      assert(createRes.body.status === 'PENDING_APPROVAL', 'High-impact action enters PENDING_APPROVAL status');

      const appRes = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actionId}/approve`,
        headers: {
          'Authorization': `Bearer ${tokens.analyst}`
        }
      }, { comments: 'Self approve attempt' });
      assert(appRes.status === 403, 'Analyst approval attempt strictly rejected with 403 Forbidden');
      assert(appRes.body.error && appRes.body.error.includes('SOC Manager'), 'Error states required approval privilege');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 3: Viewer/read-only role cannot modify response records (HTTP 403)
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 3/20] Viewer/Read-Only Modification Denial (403)');
    {
      const actRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.viewer}` }
      }, { action_type: 'block_ip', target: '198.51.100.1' });
      assert(actRes.status === 403, 'Viewer cannot create response actions (403)');

      const pbRes = await makeRequest({
        method: 'POST',
        path: '/api/response/playbooks/run',
        headers: { 'Authorization': `Bearer ${tokens.viewer}` }
      }, { playbook_id: 'pb-suspicious-ip', target: '198.51.100.2' });
      assert(pbRes.status === 403, 'Viewer cannot run playbooks (403)');

      const remRes = await makeRequest({
        method: 'POST',
        path: '/api/response/remediations',
        headers: { 'Authorization': `Bearer ${tokens.viewer}` }
      }, { title: 'Patch CVE', incident_id: 'inc-001' });
      assert(remRes.status === 403, 'Viewer cannot create remediation tasks (403)');

      const wlRes = await makeRequest({
        method: 'POST',
        path: '/api/response/watchlists',
        headers: { 'Authorization': `Bearer ${tokens.viewer}` }
      }, { item_type: 'ip', item_value: '198.51.100.3' });
      assert(wlRes.status === 403, 'Viewer cannot modify security watchlists (403)');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 4: Separation of Duties: Requester cannot approve own action (HTTP 403)
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 4/20] Separation of Duties (Anti-Self-Approval)');
    let sharedActionId = null;
    {
      const createRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {
        action_type: 'disable_account',
        target: 'victim.user',
        justification: 'Compromised credential containment',
        incident_id: 'inc-001'
      });
      assert(createRes.status === 201, 'SOC Manager 1 proposed disable_account action');
      sharedActionId = createRes.body.id;

      const selfAppRes = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${sharedActionId}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, { comments: 'Self approval' });
      assert(selfAppRes.status === 403, 'Self-approval on high-impact action rejected with 403 (Separation of Duties)');
      assert(selfAppRes.body.error && selfAppRes.body.error.includes('Separation of duties'), 'Rejection explicitly cites Separation of duties');

      const peerAppRes = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${sharedActionId}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.socManager2}` }
      }, { comments: 'Authorized after secondary review.' });
      assert(peerAppRes.status === 200, 'Independent SOC Manager 2 successfully approves action (200)');
      assert(peerAppRes.body.status === 'APPROVED', 'Action successfully transitions to APPROVED');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 5: High-Impact Action Cannot Bypass Approval
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 5/20] Approval Gating Enforcement on High-Impact Actions');
    {
      const createRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'isolate_endpoint',
        target: '192.168.1.199',
        justification: 'Contain active malware spreading'
      });
      assert(createRes.status === 201, 'High-impact action created in PENDING_APPROVAL');
      const unapprovedId = createRes.body.id;

      const execRes = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${unapprovedId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, {});
      assert(execRes.status === 400, 'Executing action in PENDING_APPROVAL rejected with 400 Bad Request');
      assert(execRes.body.error && execRes.body.error.includes('APPROVED'), 'Error message confirms action must be APPROVED');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 6: Rejected Action Cannot Execute & Mandatory Reason Check
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 6/20] Action Rejection & Mandatory Reason Enforcement');
    {
      const createRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'disable_account',
        target: 'ceo.account',
        justification: 'Suspicious overseas login'
      });
      assert(createRes.status === 201, 'Action created for rejection test');
      const actId = createRes.body.id;

      // 1. Attempt to reject without reason
      const blankRej = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/reject`,
        headers: { 'Authorization': `Bearer ${tokens.ciso}` }
      }, { reason: '' });
      assert(blankRej.status === 400, 'Rejecting without mandatory reason rejected with 400');
      assert(blankRej.body.error && blankRej.body.error.includes('mandatory'), 'Error confirms rejection reason is mandatory');

      // 2. Reject with valid justified reason
      const validRej = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/reject`,
        headers: { 'Authorization': `Bearer ${tokens.ciso}` }
      }, { reason: 'User confirmed traveling on authorized business conference.' });
      assert(validRej.status === 200, 'Action rejection succeeded (200)');
      assert(validRej.body.status === 'REJECTED', 'Action state updated to REJECTED');

      // 3. Attempt to execute rejected action
      const execRej = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, {});
      assert(execRej.status === 400, 'Executing a REJECTED action is blocked with 400');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 7: Expired Approval Cannot Execute (SLA Expiry Enforcement)
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 7/20] SLA Approval Expiry Enforcement');
    {
      const expActionId = `action-expired-${crypto.randomUUID()}`;
      db.prepare(`
        INSERT INTO response_actions (
          id, action_type, target, actor_email, actor_role, status, execution_mode, approval_expires_at, is_simulated, created_at
        ) VALUES (?, ?, ?, 'analyst@sentiq.internal', 'analyst', ?, ?, ?, 1, datetime('now', '-2 days'))
      `).run(
        expActionId,
        'block_ip',
        '203.0.113.88',
        'PENDING_APPROVAL',
        'simulation',
        new Date(Date.now() - 3600 * 1000).toISOString() // Expired 1 hour ago
      );

      const appRes = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${expActionId}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, { comments: 'Belated approval' });
      assert(appRes.status === 400 || appRes.status === 403, 'Approval on expired action rejected');
      assert(appRes.body.error && appRes.body.error.toLowerCase().includes('expired'), 'Error confirms approval window has expired');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 8: Duplicate Execution Requests Do Not Duplicate (Idempotency)
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 8/20] Idempotent Execution Safeguard');
    {
      const exec1 = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${sharedActionId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.socManager2}` }
      }, {});
      assert(exec1.status === 200, 'Initial execution succeeded (200)');
      assert(exec1.body.action.status === 'EXECUTED', 'Action marked EXECUTED');

      const exec2 = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${sharedActionId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.socManager2}` }
      }, {});
      assert(exec2.status === 200, 'Duplicate execution returns 200 without throwing error');
      assert(exec2.body.idempotent === true, 'Response flags idempotency: true');
      assert(exec2.body.action.id === sharedActionId, 'Returns consistent cached action state without duplicate side-effects');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 9: Invalid Targets Strictly Rejected with HTTP 400
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 9/20] Target Input Validation & Sanitization');
    {
      const invalidIpRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'block_ip',
        target: '999.999.999.999'
      });
      assert(invalidIpRes.status === 400, 'Malformed IP target rejected with 400');
      assert(invalidIpRes.body.error.includes('IPv4'), 'Error specifies invalid IPv4 format');

      const invalidDomainRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'add_domain_watchlist',
        target: 'https://evil.com/path?foo=bar'
      });
      assert(invalidDomainRes.status === 400, 'Malformed domain target rejected with 400');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 10: Simulation Mode Marks Actions is_simulated: 1
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 10/20] Default Simulation Mode Safety Stamping');
    {
      const simAction = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'block_ip',
        target: '198.51.100.99',
        justification: 'Simulation test'
      });
      assert(simAction.status === 201, 'Action created');
      assert(simAction.body.is_simulated === 1 || simAction.body.is_simulated === true, 'Action tagged is_simulated: true');

      // Approve it first
      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${simAction.body.id}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, { comments: 'Approved simulation block' });

      const simExec = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${simAction.body.id}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {});
      assert(simExec.status === 200, 'Executed successfully in simulation');
      assert(simExec.body.action.is_simulated === 1, 'Action execution output explicitly flagged is_simulated: 1');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 11: Live/Lab Execution Blocked without Explicit Config & Allowlist
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 11/20] Safe Lab Mode Connector Guard');
    {
      const labAct = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, {
        action_type: 'block_ip',
        target: '8.8.8.8',
        execution_mode: 'lab',
        justification: 'Lab test attempt'
      });
      const labActId = labAct.body.id;

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${labActId}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, { comments: 'Approved lab run' });

      const labExec = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${labActId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, {});
      assert(labExec.status === 400 || labExec.body.action.is_simulated === 1, 'Non-allowlisted lab target safely rejected or simulated');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 12: Connector Credentials Are Never Exposed
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 12/20] Zero Credential Leakage in Client Responses');
    {
      const actionsRes = await makeRequest({
        method: 'GET',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      });
      const rawBody = JSON.stringify(actionsRes.body).toLowerCase();
      assert(!rawBody.includes('password_hash'), 'Response actions do not expose password_hash');
      assert(!rawBody.includes('secret_key'), 'Response actions do not expose secret_key');
      assert(!rawBody.includes('private_key'), 'Response actions do not expose private_key');

      const metricsRes = await makeRequest({
        method: 'GET',
        path: '/api/response/metrics',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      });
      assert(metricsRes.status === 200, 'Metrics endpoint accessible');
      assert(typeof metricsRes.body.totalActions === 'number', 'Metrics return sanitized numeric telemetry');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 13: Action Failure Transitions to FAILED and Preserves Error
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 13/20] Action Failure Handling & Error Preservation');
    {
      const failActionId = `action-fail-${crypto.randomUUID()}`;
      db.prepare(`
        INSERT INTO response_actions (
          id, action_type, target, actor_email, actor_role, status, execution_mode, is_simulated, created_at
        ) VALUES (?, ?, ?, 'admin@sentiq.internal', 'security-admin', ?, ?, 1, datetime('now'))
      `).run(failActionId, 'isolate_endpoint', '192.168.1.55', 'APPROVED', 'simulation');

      const failExec = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${failActionId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, { simulate_failure: true });

      assert(failExec.status === 400 || failExec.body.action?.status === 'FAILED', 'Failing action enters FAILED state');
      const refreshed = db.prepare('SELECT * FROM response_actions WHERE id = ?').get(failActionId);
      assert(refreshed.status === 'FAILED', 'Database confirms action status is FAILED');
      assert(refreshed.result_message.length > 0, 'Error message is preserved in database record');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 14: Verification Failure Keeps Remediation Unverified & Reopens Incident
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 14/20] Independent Verification Failure & Incident Reopening');
    {
      const db = getDatabase(TEST_DB_PATH);
      const testIncId = `inc-reopen-${crypto.randomUUID()}`;
      db.prepare(`
        INSERT INTO incidents (id, title, category, severity, status, created_at, updated_at)
        VALUES (?, ?, 'malware', 'high', 'contained', datetime('now'), datetime('now'))
      `).run(testIncId, 'Active Worm Outbreak');

      const remRes = await makeRequest({
        method: 'POST',
        path: '/api/response/remediations',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        incident_id: testIncId,
        title: 'Patch SMB vulnerability across subnet',
        priority: 'critical'
      });
      const remId = remRes.body.id;

      const verifRes = await makeRequest({
        method: 'POST',
        path: `/api/response/remediations/${remId}/verify`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {
        pass: false,
        notes: 'Independent vulnerability scan detected SMB port 445 still vulnerable on 3 hosts.'
      });
      assert(verifRes.status === 200, 'Verification check processed');
      assert(verifRes.body.verification_status === 'FAILED', 'Remediation verification marked FAILED');
      assert(verifRes.body.status === 'REOPENED', 'Remediation task status set to REOPENED');

      const refreshedInc = db.prepare('SELECT status FROM incidents WHERE id = ?').get(testIncId);
      assert(refreshedInc.status === 'reopened', 'Incident was automatically reopened due to verification failure');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 15: Unverified Actions Cannot Automatically Close Incidents
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 15/20] Incident Closure Guard on Unverified State');
    {
      const db = getDatabase(TEST_DB_PATH);
      const incId = `inc-verify-${crypto.randomUUID()}`;
      db.prepare(`
        INSERT INTO incidents (id, title, category, severity, status, created_at, updated_at)
        VALUES (?, 'Test Unverified Incident', 'network', 'medium', 'open', datetime('now'), datetime('now'))
      `).run(incId);

      const act = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'block_ip',
        target: '198.51.100.22',
        incident_id: incId
      });

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${act.body.id}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, { comments: 'Approved' });

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${act.body.id}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {});

      const inc = db.prepare('SELECT status FROM incidents WHERE id = ?').get(incId);
      assert(inc.status !== 'closed', 'Incident is NOT closed merely by executing an unverified response action');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 16: Rollback Requests Are Authorized and Record Timeline Events
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 16/20] Response Action Rollback & Timeline Tracking');
    {
      const actRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'block_ip',
        target: '198.51.100.33',
        incident_id: 'inc-001'
      });
      const actId = actRes.body.id;

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, { comments: 'Approved' });

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {});

      const analystRb = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/rollback`,
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {});
      assert(analystRb.status === 403, 'Analyst denied rollback permission (403)');

      const mgrRb = await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/rollback`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {});
      assert(mgrRb.status === 200, 'SOC Manager successfully triggers rollback (200)');
      assert(mgrRb.body.action.rollback_status === 'ROLLED_BACK', 'Action marked ROLLED_BACK');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 17: Incident Timeline Records Complete Response Chronology
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 17/20] Chronological Incident Timeline Audit Trail');
    {
      const db = getDatabase(TEST_DB_PATH);
      const incId = `inc-chron-${crypto.randomUUID()}`;
      db.prepare(`
        INSERT INTO incidents (id, title, category, severity, status, created_at, updated_at)
        VALUES (?, 'Chronology Test Incident', 'intrusion', 'critical', 'open', datetime('now'), datetime('now'))
      `).run(incId);

      const createRes = await makeRequest({
        method: 'POST',
        path: '/api/response/actions',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, {
        action_type: 'isolate_endpoint',
        target: '10.0.1.50',
        incident_id: incId,
        justification: 'Contain lateral movement'
      });
      const actId = createRes.body.id;

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/approve`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, { comments: 'Approved after verifying triage evidence' });

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/execute`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {});

      await makeRequest({
        method: 'POST',
        path: `/api/response/actions/${actId}/verify`,
        headers: { 'Authorization': `Bearer ${tokens.socManager1}` }
      }, {});

      const timelineRes = await makeRequest({
        method: 'GET',
        path: `/api/incidents/${incId}/timeline`,
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      });
      assert(timelineRes.status === 200, 'Incident timeline retrieved successfully');
      const events = timelineRes.body.timeline || [];
      const eventTypes = events.map(e => e.event_type.toLowerCase());
      assert(eventTypes.includes('response_proposed'), 'Timeline captured response_proposed event');
      assert(eventTypes.includes('action_approved'), 'Timeline captured action_approved event');
      assert(eventTypes.includes('action_executed'), 'Timeline captured action_executed event');
      assert(eventTypes.some(t => t.includes('verif')), 'Timeline captured action verification event');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 18: Audit Records Cannot Be Altered (Append-Only Enforcement)
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 18/20] Append-Only Audit Integrity');
    {
      const putRes = await makeRequest({
        method: 'PUT',
        path: '/api/security/audit',
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      }, { message: 'tampered log' });
      assert(putRes.status === 404, 'PUT on audit logs rejected with 404');

      const delRes = await makeRequest({
        method: 'DELETE',
        path: '/api/security/audit',
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      });
      assert(delRes.status === 404, 'DELETE on audit logs rejected with 404');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 19: Before-and-After Risk Comparison Reflects Real Evidence Delta
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 19/20] Explainable Before-and-After Risk Reduction');
    {
      const riskBefore = {
        risk_score: 85.0,
        factor_scores: {
          asset_criticality: 90,
          vulnerabilities: 80,
          threat_intel: 85,
          incident_exposure: 85
        }
      };

      const riskAfter = {
        risk_score: 28.5,
        factor_scores: {
          asset_criticality: 90,
          vulnerabilities: 15,
          threat_intel: 10,
          incident_exposure: 0
        }
      };

      const compRes = await makeRequest({
        method: 'POST',
        path: '/api/response/risk-comparison',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      }, { before: riskBefore, after: riskAfter });

      assert(compRes.status === 200, 'Risk comparison endpoint returned 200');
      assert(compRes.body.score_delta < 0, 'Risk score delta indicates reduction');
      assert(compRes.body.risk_reduced === true, 'Flag risk_reduced is true');
      assert(compRes.body.explanation && compRes.body.explanation.length > 0, 'Human-readable explainable rationale provided');
    }

    // ------------------------------------------------------------------------
    // SCENARIO 20: Existing Phase 1–4 Functionality Continues with Zero Regressions
    // ------------------------------------------------------------------------
    console.log('\n📌 [SCENARIO 20/20] Zero Regressions Across Phases 1–4');
    {
      const statusRes = await makeRequest({
        method: 'GET',
        path: '/api/security/status',
        headers: { 'Authorization': `Bearer ${tokens.admin}` }
      });
      assert(statusRes.status === 200, 'Phase 1 Security Status endpoint active (200)');

      const assetsRes = await makeRequest({
        method: 'GET',
        path: '/api/assets',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      });
      assert(assetsRes.status === 200 && Array.isArray(assetsRes.body.assets), 'Phase 2 Database Assets accessible (200)');

      const rulesRes = await makeRequest({
        method: 'GET',
        path: '/api/detection/rules',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      });
      assert(rulesRes.status === 200 && rulesRes.body.rules.length > 0, 'Phase 3 Detection Rules active (200)');

      const vulnRes = await makeRequest({
        method: 'GET',
        path: '/api/vulnerabilities',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      });
      assert(vulnRes.status === 200 && Array.isArray(vulnRes.body.vulnerabilities), 'Phase 4 Vulnerability Catalog accessible (200)');

      const pbRes = await makeRequest({
        method: 'GET',
        path: '/api/response/playbooks',
        headers: { 'Authorization': `Bearer ${tokens.analyst}` }
      });
      assert(pbRes.status === 200 && pbRes.body.playbooks.length >= 5, 'Phase 5 Seeded 5 Master IR Playbooks active (200)');
    }

    console.log('\n=============================================================');
    console.log(`  🎉 PHASE 5 TEST RESULTS: ${passCount} PASSED, ${failCount} FAILED`);
    console.log('=============================================================\n');

  } catch (err) {
    console.error('Test execution error:', err);
  } finally {
    if (serverProcess) {
      serverProcess.kill('SIGKILL');
    }
  }
}

if (require.main === module) {
  runPhase5Tests();
}

module.exports = { runPhase5Tests };
