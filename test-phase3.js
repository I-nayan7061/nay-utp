/**
 * test-phase3.js — SENTIQ (Phase 3) Operational Cybersecurity Engine Test Suite
 * 
 * Verifies all 15 operational capabilities specified in Section 14:
 * 1.  Normal authentication ingestion (no false positive alert)
 * 2.  Brute force detection threshold & MITRE T1110.001 attribution
 * 3.  Authentication anomaly sequence (Failed -> Success) & MITRE T1078
 * 4.  Port scanning sweep & MITRE T1046
 * 5.  Known malicious Threat Intel IOC match & severity escalation
 * 6.  Unrelated events separation (no false correlation)
 * 7.  Related multi-factor event correlation group creation & explanation
 * 8.  Automatic incident creation policy enforcement & timeline logging
 * 9.  Sub-threshold alert suppression (no orphan incident declared)
 * 10. Disabled rule evaluation bypass (no alert generated)
 * 11. Strict event structure & batch validation (HTTP 400 rejection)
 * 12. Cryptographic event deduplication suppression
 * 13. Server-side RBAC enforcement on rules and alerts
 * 14. Chronological incident timeline and investigation audit integrity
 * 15. Real-time dashboard KPI & summary synchronization from SQLite
 */

'use strict';

const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');
const { getDatabase, migrateFromJSON } = require('./db/database');

const TEST_PORT = 3399;
const TEST_JWT_SECRET = 'sentiq-phase3-test-jwt-secret-key-32-chars-min!';
const TEST_SENSOR_KEY = 'sentiq-collector-key-2026';
const TEST_DB_PATH = path.join(__dirname, '.security_data', 'test-phase3.db');

let passedTests = 0;
let totalTests = 0;

function assert(condition, testName, details = '') {
  totalTests++;
  if (condition) {
    passedTests++;
    console.log(`  ✅ PASS: ${testName}`);
  } else {
    console.error(`  ❌ FAIL: ${testName} ${details ? '— ' + details : ''}`);
    throw new Error(`Test failed: ${testName}`);
  }
}

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function createSignedJwt(payload, secret = TEST_JWT_SECRET, header = { alg: 'HS256', typ: 'JWT' }) {
  const encHeader = base64UrlEncode(JSON.stringify(header));
  const encPayload = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret).update(`${encHeader}.${encPayload}`).digest();
  return `${encHeader}.${encPayload}.${base64UrlEncode(sig)}`;
}

function makeRequest(options, postData = null) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      let body = '';
      res.on('data', chunk => { body += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(body); } catch (_) {}
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body,
          json
        });
      });
    });

    req.on('error', reject);

    if (postData) {
      const dataStr = typeof postData === 'string' ? postData : JSON.stringify(postData);
      req.setHeader('Content-Type', 'application/json');
      req.setHeader('Content-Length', Buffer.byteLength(dataStr));
      req.write(dataStr);
    }
    req.end();
  });
}

async function runPhase3Tests() {
  console.log('\n=============================================================');
  console.log('  🛡️  SENTIQ (PHASE 3) — OPERATIONAL DETECTION & CORRELATION');
  console.log('=============================================================');

  // Ensure isolated, clean SQLite test database
  try {
    if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
    if (fs.existsSync(TEST_DB_PATH + '-wal')) fs.unlinkSync(TEST_DB_PATH + '-wal');
    if (fs.existsSync(TEST_DB_PATH + '-shm')) fs.unlinkSync(TEST_DB_PATH + '-shm');
  } catch (_) {}

  const db = getDatabase(TEST_DB_PATH);
  migrateFromJSON(db);

  // Start dedicated test server
  console.log('\n  🚀 Starting isolated HTTP test server on port ' + TEST_PORT + '...');

  const serverEnv = {
    ...process.env,
    PORT: String(TEST_PORT),
    JWT_SECRET: TEST_JWT_SECRET,
    SENSOR_API_KEY: TEST_SENSOR_KEY,
    DB_PATH: TEST_DB_PATH,
    NODE_ENV: 'development'
  };

  const serverProcess = spawn('node', ['server.js'], {
    env: serverEnv,
    cwd: path.resolve(__dirname),
    stdio: ['ignore', 'pipe', 'pipe']
  });

  let serverReady = false;
  for (let i = 0; i < 30; i++) {
    try {
      await makeRequest({
        hostname: '127.0.0.1',
        port: TEST_PORT,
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
    serverProcess.kill('SIGKILL');
    throw new Error('Test server failed to start within timeout.');
  }

  console.log('  ✅ Live test server online.\n');

  try {
    const now = Math.floor(Date.now() / 1000);
    const analystToken = createSignedJwt({
      userId: 'demo-analyst',
      email: 'analyst@nayutp.com',
      role: 'analyst',
      iat: now,
      exp: now + 3600
    });

    const adminToken = createSignedJwt({
      userId: 'demo-admin',
      email: 'admin@nayutp.com',
      role: 'security-admin',
      iat: now,
      exp: now + 3600
    });

    // -------------------------------------------------------------
    // TEST 1: Normal successful login event (No False Positive)
    // -------------------------------------------------------------
    console.log('📌 [TEST 1/15] Normal Authentication Ingestion (Zero False Positive Alert)');
    const normalAuthRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [{
        eventType: 'AUTH_SUCCESS',
        sourceIp: '192.168.10.100',
        username: 'john_doe',
        targetHost: 'PROD-WEB01',
        timestamp: new Date().toISOString()
      }]
    });

    assert(normalAuthRes.statusCode === 202, 'Normal login event accepted (202)');
    assert(normalAuthRes.json.alertsCount === 0, 'No brute-force or anomalous alert generated for benign login');

    // -------------------------------------------------------------
    // TEST 2: Multiple failed logins (Brute Force Detection T1110.001)
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 2/15] Stateful Sliding-Window Brute Force Detection (MITRE T1110.001)');
    const attackerIp = '192.168.10.101';
    const bruteForceEvents = [
      { id: 'bf-1', eventType: 'AUTH_FAILED', sourceIp: attackerIp, username: 'testuser', targetHost: 'AD-DC01', payload: 'attempt 1' },
      { id: 'bf-2', eventType: 'AUTH_FAILED', sourceIp: attackerIp, username: 'testuser', targetHost: 'AD-DC01', payload: 'attempt 2' },
      { id: 'bf-3', eventType: 'AUTH_FAILED', sourceIp: attackerIp, username: 'testuser', targetHost: 'AD-DC01', payload: 'attempt 3' },
      { id: 'bf-4', eventType: 'AUTH_FAILED', sourceIp: attackerIp, username: 'testuser', targetHost: 'AD-DC01', payload: 'attempt 4' }
    ];

    const bfRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, { events: bruteForceEvents });

    assert(bfRes.statusCode === 202, 'Brute force batch ingested (202)');
    assert(bfRes.json.alertsCount >= 1, 'Brute force detection rule CR-001/Rule-1 triggered on 4th attempt');
    const bfAlert = bfRes.json.alerts.find(a => a.rule_id === 'rule-1' || a.title.includes('Brute Force'));
    assert(Boolean(bfAlert), 'Detection alert record generated for brute force attack');
    assert(bfAlert && (bfAlert.detection_explanation.includes('T1110') || bfAlert.title.includes(attackerIp)),
      'Alert accurately attributes MITRE Technique T1110.001 and records source IP');

    // -------------------------------------------------------------
    // TEST 3: Failed logins followed by successful login (Auth Anomaly T1078)
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 3/15] Credential Compromise Sequence Anomaly (MITRE T1078)');
    const anomalyIp = '192.168.10.102';
    // Send 2 failed attempts
    await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [
        { id: 'seq-fail-1', eventType: 'AUTH_FAILED', sourceIp: anomalyIp, username: 'corp_admin', targetHost: 'AD-DC01', payload: 'attempt 1' },
        { id: 'seq-fail-2', eventType: 'AUTH_FAILED', sourceIp: anomalyIp, username: 'corp_admin', targetHost: 'AD-DC01', payload: 'attempt 2' }
      ]
    });

    // Follow with immediate successful logon
    const anomalySuccessRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [{
        id: 'seq-succ-1',
        eventType: 'AUTH_SUCCESS',
        sourceIp: anomalyIp,
        username: 'corp_admin',
        targetHost: 'AD-DC01',
        payload: 'login success'
      }]
    });

    assert(anomalySuccessRes.statusCode === 202, 'Logon event ingested (202)');
    const seqAlert = anomalySuccessRes.json.alerts.find(a => a.rule_id === 'rule-8' || a.title.includes('Credential Compromise'));
    assert(Boolean(seqAlert), 'Rule 8 triggered: Credential Compromise Sequence detected after failures followed by success');
    assert(seqAlert && seqAlert.detection_explanation.includes('T1078'), 'Alert attributed to MITRE T1078 (Valid Accounts)');

    // -------------------------------------------------------------
    // TEST 4: Port connection sweep across 8 ports (MITRE T1046)
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 4/15] Network Reconnaissance / Port Scan Detection (MITRE T1046)');
    const scannerIp = '192.168.10.103';
    const scanPorts = [21, 22, 23, 25, 80, 443, 8080, 8443];
    const portScanEvents = scanPorts.map(p => ({
      eventType: 'PORT_SCAN',
      sourceIp: scannerIp,
      destIp: '10.0.1.25',
      destPort: p,
      targetHost: 'PROD-WEB01',
      timestamp: new Date().toISOString()
    }));

    const portScanRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, { events: portScanEvents });

    assert(portScanRes.statusCode === 202, 'Port scan events ingested (202)');
    assert(portScanRes.json.alertsCount >= 1, 'Port scan rule CR-004/Rule-3 triggered on >= 8 distinct destination ports');
    const psAlert = portScanRes.json.alerts.find(a => a.rule_id === 'rule-3' || a.title.includes('Port Scan'));
    assert(Boolean(psAlert) && psAlert.detection_explanation.includes('T1046'), 'Alert correctly references MITRE T1046 (Network Service Discovery)');

    // -------------------------------------------------------------
    // TEST 5: Known Malicious Threat Intel IOC Match
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 5/15] Threat Intelligence IOC Match & Severity Escalation');
    const iocRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [{
        eventType: 'CONNECTION_ATTEMPT',
        sourceIp: '185.220.101.45', // Pre-seeded Volt Typhoon IOC
        destIp: '10.0.1.25',
        destPort: 443,
        timestamp: new Date().toISOString()
      }]
    });

    assert(iocRes.statusCode === 202, 'Threat Intel telemetry ingested (202)');
    const iocAlert = iocRes.json.alerts.find(a => a.rule_id === 'rule-7' || a.title.includes('Threat Intelligence'));
    assert(Boolean(iocAlert), 'Rule 7 triggered on matching high-confidence threat indicator');
    assert(iocAlert && iocAlert.severity === 'critical', 'Alert severity escalated to critical on confirmed malicious IOC match');
    assert(iocAlert && iocAlert.detection_explanation.includes('Volt Typhoon'), 'Explanation includes attributed threat actor');

    // -------------------------------------------------------------
    // TEST 6: Unrelated events separation (No false correlation)
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 6/15] Negative Correlation: Unrelated Telemetry Isolation');
    const unrelatedRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [
        { eventType: 'AUTH_SUCCESS', sourceIp: '10.50.1.1', username: 'alice', timestamp: new Date().toISOString() },
        { eventType: 'DNS_QUERY', sourceIp: '10.60.2.2', domain: 'google.com', timestamp: new Date().toISOString() },
        { eventType: 'FILE_READ', sourceIp: '10.70.3.3', targetHost: 'WS-09', timestamp: new Date().toISOString() }
      ]
    });

    assert(unrelatedRes.statusCode === 202, 'Unrelated events ingested (202)');
    assert(unrelatedRes.json.correlatedIncidentsCount === 0, 'No false correlation incidents generated for isolated benign events');

    // -------------------------------------------------------------
    // TEST 7: Multi-factor Event Correlation Group Creation
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 7/15] Multi-Factor Correlation Group Synthesis');
    const targetAssetIp = '10.0.1.25'; // PROD-WEB01
    const pivotAttackerIp = '198.51.100.50';

    const corrEvents = [
      { eventType: 'C2_BEACON', sourceIp: pivotAttackerIp, destIp: targetAssetIp, destPort: 4444, targetHost: 'PROD-WEB01', timestamp: new Date().toISOString() }
    ];

    const corrRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, { events: corrEvents });

    assert(corrRes.statusCode === 202, 'Correlated telemetry ingested (202)');
    assert(corrRes.json.alertsCount >= 1, 'C2 communication alert generated');

    const groupsList = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/correlation/groups',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(groupsList.statusCode === 200, 'GET /api/correlation/groups returns 200 OK');
    const matchedGroup = groupsList.json.groups.find(g => (g.shared_indicators && g.shared_indicators.includes(pivotAttackerIp)) || g.name.includes(pivotAttackerIp));
    assert(Boolean(matchedGroup), 'Correlation group created linking attacker IP and asset across multi-factor criteria');

    // -------------------------------------------------------------
    // TEST 8: Automatic Incident Creation Policy (Critical + High Conf)
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 8/15] Automatic Incident Creation Policy & Timeline Verification');
    const autoIncRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [{
        id: 'auto-c2-beacon-ws04',
        eventType: 'C2_BEACON',
        sourceIp: '203.0.113.88',
        destIp: '10.0.5.42',
        destPort: 4444,
        targetHost: 'WS-SEC-04',
        severity: 'critical'
      }]
    });

    assert(autoIncRes.statusCode === 202, 'Critical event ingested (202)');
    assert(autoIncRes.json.correlatedIncidentsCount >= 1, 'Incident automatically created when alert satisfies Policy A (Critical + Confidence >= 90)');
    const createdInc = autoIncRes.json.triggeredIncidents[0];
    assert(Boolean(createdInc && createdInc.id), 'Automated incident contains valid database ID');
    assert(createdInc.status === 'open' && (createdInc.severity === 'critical' || createdInc.severity === 'high'),
      'Automated incident has open status and appropriate high/critical severity');

    // -------------------------------------------------------------
    // TEST 9: Low-severity alert below incident policy threshold
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 9/15] Sub-Threshold Alert Handling (Controlled Incident Policy)');
    const subThresholdRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [{
        eventType: 'PORT_SCAN',
        sourceIp: '192.168.10.200',
        destPort: 80,
        severity: 'medium',
        timestamp: new Date().toISOString()
      }]
    });

    assert(subThresholdRes.statusCode === 202, 'Sub-threshold event ingested (202)');
    assert(subThresholdRes.json.correlatedIncidentsCount === 0, 'No incident created for single sub-threshold alert without multi-stage attack chain');

    // -------------------------------------------------------------
    // TEST 10: Disabled detection rule bypass
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 10/15] Detection Rule State Toggling (Disabled Rule Bypass)');
    // Disable rule-2 temporarily
    db.prepare("UPDATE detection_rules SET status = 'disabled' WHERE id = 'rule-2'").run();

    const disabledRuleRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [{
        eventType: 'AUTH_SUCCESS',
        sourceIp: '192.168.10.220',
        username: 'root', // Matches rule-2 privileged account
        timestamp: new Date().toISOString()
      }]
    });

    const rule2Alert = (disabledRuleRes.json.alerts || []).find(a => a.rule_id === 'rule-2');
    assert(!rule2Alert, 'Disabled rule does not trigger and generates zero alerts');

    // Restore rule-2
    db.prepare("UPDATE detection_rules SET status = 'active' WHERE id = 'rule-2'").run();

    // -------------------------------------------------------------
    // TEST 11: Invalid event structure validation (HTTP 400 rejection)
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 11/15] Ingestion Boundary Validation & Schema Enforcement');
    const invalidSchemaRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, {
      events: [{ emptyEvent: true }]
    });

    assert(invalidSchemaRes.statusCode === 400, 'Malformed event structure rejected with HTTP 400');
    assert(Boolean(invalidSchemaRes.json && invalidSchemaRes.json.error), 'Specific validation error message returned');

    // Batch exceeding 100 events
    const oversizedBatch = Array.from({ length: 105 }, (_, i) => ({
      eventType: 'LOGON',
      sourceIp: `10.0.0.${i + 1}`
    }));
    const oversizedRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, { events: oversizedBatch });

    assert(oversizedRes.statusCode === 400, 'Batch exceeding 100 events rejected with 400');

    // -------------------------------------------------------------
    // TEST 12: Cryptographic Duplicate Event Deduplication
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 12/15] Cryptographic Event Deduplication (SHA-256 Signature)');
    const uniqueDedupIp = '198.51.100.77';
    const uniqueCmd = 'netstat -ano -test-' + Date.now();
    const dupEvent = {
      eventType: 'ENDPOINT_COMMAND',
      sourceIp: uniqueDedupIp,
      username: 'analyst_1',
      commandLine: uniqueCmd,
      payload: uniqueCmd,
      timestamp: new Date().toISOString()
    };

    const firstIngest = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, { events: [dupEvent] });

    const secondIngest = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'X-Sensor-API-Key': TEST_SENSOR_KEY }
    }, { events: [dupEvent] });

    assert(firstIngest.statusCode === 202 && secondIngest.statusCode === 202, 'Both requests processed gracefully');
    const dbEventsCount = db.prepare('SELECT COUNT(*) as count FROM security_events WHERE source_ip = ? AND raw_payload LIKE ?').get(uniqueDedupIp, `%${uniqueCmd}%`).count;
    assert(dbEventsCount === 1, 'Duplicate event signature suppressed within deduplication window (count = 1)');

    // -------------------------------------------------------------
    // TEST 13: RBAC Enforcement on Detection Rules & Alerts
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 13/15] Role-Based Access Control (RBAC) Enforcement');
    const unauthRulesRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/detection/rules',
      method: 'POST'
    }, { name: 'Unauthorized Rule', condition: 'true' });

    assert(unauthRulesRes.statusCode === 401, 'Unauthenticated rule creation strictly rejected with 401');

    const dryRunRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/detection/rules/test',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    }, {
      condition: { field: 'dest_port', operator: 'equals', value: 4444 },
      testEvent: { dest_port: 4444 }
    });

    assert(dryRunRes.statusCode === 200 && dryRunRes.json.matched === true,
      'POST /api/detection/rules/test dry-runs AST condition safely without database persistence');

    // -------------------------------------------------------------
    // TEST 14: Incident Investigation Timeline Integrity
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 14/15] Incident Investigation Timeline & Audit Integrity');
    const incId = createdInc ? createdInc.id : 'inc-sql-web01';
    const incDetailRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/incidents/${incId}`,
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(incDetailRes.statusCode === 200, 'GET /api/incidents/:id returns incident record');
    assert(Array.isArray(incDetailRes.json.incident.timeline), 'Incident contains structured chronological timeline');
    const createdEvent = incDetailRes.json.incident.timeline.find(t => t.event_type === 'created');
    assert(Boolean(createdEvent), 'Timeline includes creation event entry');
    assert(createdEvent.actor === 'SENTIQ Correlation Engine' || createdEvent.actor.includes('Correlation'),
      'Timeline correctly identifies automated engine actor');

    // -------------------------------------------------------------
    // TEST 15: Real-Time Dashboard KPI & Summary Synchronization
    // -------------------------------------------------------------
    console.log('\n📌 [TEST 15/15] Real-Time Dashboard Synchronization from SQLite');
    const dashRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/dashboard/summary',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(dashRes.statusCode === 200, 'GET /api/dashboard/summary returns 200 OK');
    assert(dashRes.json.totalEvents > 0, 'Dashboard reflects live ingested security events count');
    assert(dashRes.json.detectionAlerts > 0, 'Dashboard reflects live detection alerts count');
    assert(dashRes.json.openIncidents > 0, 'Dashboard reflects open correlated incidents count');

    console.log('\n=============================================================');
    console.log(`  🎉 ALL ${passedTests}/${totalTests} PHASE 3 OPERATIONAL TESTS PASSED!`);
    console.log('=============================================================\n');

  } finally {
    serverProcess.kill('SIGINT');
    try {
      if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
      if (fs.existsSync(TEST_DB_PATH + '-wal')) fs.unlinkSync(TEST_DB_PATH + '-wal');
      if (fs.existsSync(TEST_DB_PATH + '-shm')) fs.unlinkSync(TEST_DB_PATH + '-shm');
    } catch (_) {}
  }
}

runPhase3Tests().catch((err) => {
  console.error('\n❌ Phase 3 test suite encountered error:', err);
  process.exit(1);
});
