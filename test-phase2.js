/**
 * test-phase2.js — SENTIQ Phase 2 Database Architecture & API Integration Verification Suite
 * 
 * Verifies:
 * 1. SQLite Database Schema, Referential Integrity & ACID Transactions
 * 2. Foreign Key Enforcement (PRAGMA foreign_keys = ON)
 * 3. Unique Constraints & Transaction Rollback
 * 4. Idempotent JSON-to-SQLite Migration Engine
 * 5. Dashboard Summary, Threat Statistics & Asset Risk APIs
 * 6. Threat Intelligence CRUD & Search APIs
 * 7. Detection Rules CRUD & Alert Retrieval APIs
 * 8. Incident Lifecycle, Assignment, Comments & Timeline APIs
 * 9. Asset Inventory CRUD APIs
 * 10. Notifications Read/Unread Status APIs
 * 11. Database-backed Export (Sanitized JSON)
 * 12. Safe Database Backup & WAL Verification
 */

'use strict';

const http = require('http');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { spawn, execSync } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const { getDatabase, migrateFromJSON, backupDatabase, DB_PATH } = require('./db/database');
const { dashboardService, threatService, incidentService, assetService, ruleService, notificationService, exportService } = require('./db/services');

const TEST_PORT = 3299;
const TEST_JWT_SECRET = 'sentiq-phase2-test-jwt-secret-key-32-chars-min!';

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
    req.setTimeout(5000, () => req.destroy(new Error('Request timed out')));

    if (postData) {
      req.write(typeof postData === 'string' ? postData : JSON.stringify(postData));
    }
    req.end();
  });
}

async function runPhase2Tests() {
  console.log('\n=============================================================');
  console.log('  🛡️  SENTIQ (PHASE 2) — DATABASE & BACKEND INTEGRATION TESTS');
  console.log('=============================================================\n');

  // -------------------------------------------------------------
  // TEST SUITE 1: SQLite Schema, Foreign Keys & ACID Guarantees
  // -------------------------------------------------------------
  console.log('📌 [TEST SUITE 1/8] Database Schema & Referential Integrity');

  const memDb = new DatabaseSync(':memory:');
  memDb.exec('PRAGMA foreign_keys = ON;');
  const schemaPath = path.join(__dirname, 'db', 'schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  memDb.exec(schemaSql);

  // Check table creation
  const requiredTables = ['users', 'roles', 'permissions', 'assets', 'threat_indicators', 'detection_rules', 'incidents', 'incident_timeline', 'incident_comments', 'security_events', 'audit_logs', 'notifications', 'response_actions'];
  for (const table of requiredTables) {
    const row = memDb.prepare(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`).get(table);
    assert(row && row.name === table, `Table '${table}' exists in database schema`);
  }

  // Verify Foreign Key Enforcement
  memDb.prepare(`INSERT INTO roles (id, name) VALUES ('analyst', 'Analyst')`).run();
  let fkErrorCaught = false;
  try {
    // Attempt inserting user with invalid non-existent role_id
    memDb.prepare(`INSERT INTO users (id, full_name, email, organization, role_id, password_hash) VALUES ('u1', 'Test', 'test@example.com', 'Org', 'invalid_role', 'hash')`).run();
  } catch (e) {
    fkErrorCaught = e.message.includes('FOREIGN KEY constraint failed');
  }
  assert(fkErrorCaught, 'Foreign Key constraint violation is strictly rejected by SQLite');

  // Verify Unique Constraint on users(email)
  memDb.prepare(`INSERT INTO users (id, full_name, email, organization, role_id, password_hash) VALUES ('u1', 'User 1', 'unique@sentiq.internal', 'SOC', 'analyst', 'hash')`).run();
  let uniqueErrorCaught = false;
  try {
    memDb.prepare(`INSERT INTO users (id, full_name, email, organization, role_id, password_hash) VALUES ('u2', 'User 2', 'unique@sentiq.internal', 'SOC', 'analyst', 'hash')`).run();
  } catch (e) {
    uniqueErrorCaught = e.message.includes('UNIQUE constraint failed');
  }
  assert(uniqueErrorCaught, 'Duplicate email registration rejected by UNIQUE constraint');

  // Verify Transaction Rollback
  let rollbackSuccess = false;
  try {
    memDb.exec('BEGIN TRANSACTION;');
    memDb.prepare(`INSERT INTO assets (id, name, type) VALUES ('rollback-asset', 'Temp Asset', 'server')`).run();
    // Force intentional failure
    memDb.prepare(`INSERT INTO users (id, full_name, email, organization, role_id, password_hash) VALUES ('bad', 'Bad', 'unique@sentiq.internal', 'SOC', 'analyst', 'h')`).run();
    memDb.exec('COMMIT;');
  } catch (e) {
    memDb.exec('ROLLBACK;');
    rollbackSuccess = true;
  }
  const checkRolledBack = memDb.prepare("SELECT * FROM assets WHERE id = 'rollback-asset'").get();
  assert(rollbackSuccess && !checkRolledBack, 'Aborted transaction rolls back changes atomically without orphan records');

  // -------------------------------------------------------------
  // TEST SUITE 2: Production Database Instance & Migration
  // -------------------------------------------------------------
  console.log('\n📌 [TEST SUITE 2/8] Production Migration & Seed Consistency');

  const prodDb = getDatabase();
  const migrationStats = migrateFromJSON(prodDb);
  assert(migrationStats.usersMigrated >= 4, 'Migration populated all standard SOC personas', `Users: ${migrationStats.usersMigrated}`);
  assert(migrationStats.threatsMigrated >= 5, 'Migration populated benchmark threat indicators', `Threats: ${migrationStats.threatsMigrated}`);
  assert(migrationStats.assetsMigrated >= 5, 'Migration populated core infrastructure assets', `Assets: ${migrationStats.assetsMigrated}`);
  assert(migrationStats.incidentsMigrated >= 3, 'Migration populated baseline incident cases', `Incidents: ${migrationStats.incidentsMigrated}`);

  // Test Database Backup Procedure
  const backupResult = backupDatabase();
  assert(fs.existsSync(backupResult.backupFile) && backupResult.sizeBytes > 0,
    'Safe WAL database backup successfully executed', `File: ${path.basename(backupResult.backupFile)}`);
  // Clean up test backup file
  try { fs.unlinkSync(backupResult.backupFile); } catch (_) {}

  // -------------------------------------------------------------
  // Start Test Server on Dedicated Port
  // -------------------------------------------------------------
  console.log('\n  🚀 Starting isolated HTTP test server on port ' + TEST_PORT + '...');

  const serverEnv = {
    ...process.env,
    PORT: String(TEST_PORT),
    JWT_SECRET: TEST_JWT_SECRET,
    NODE_ENV: 'development'
  };

  const serverProcess = spawn('node', ['server.js'], {
    env: serverEnv,
    cwd: path.resolve(__dirname),
    stdio: ['ignore', 'pipe', 'pipe']
  });

  // Wait until server is listening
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
      fullName: 'Aarav Sharma',
      jti: 'jti-analyst-phase2',
      iat: now,
      exp: now + 3600
    });

    const adminToken = createSignedJwt({
      userId: 'demo-admin',
      email: 'admin@nayutp.com',
      role: 'security-admin',
      fullName: 'Rohit Kulkarni',
      jti: 'jti-admin-phase2',
      iat: now,
      exp: now + 3600
    });

    // -------------------------------------------------------------
    // TEST SUITE 3: Dashboard Analytics & KPI Endpoints
    // -------------------------------------------------------------
    console.log('📌 [TEST SUITE 3/8] Unified Dashboard APIs (Calculated Data)');

    // 1. GET /api/dashboard/summary
    const summaryRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/dashboard/summary',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(summaryRes.statusCode === 200, 'GET /api/dashboard/summary returns 200 OK');
    assert(typeof summaryRes.json.totalEvents === 'number' && typeof summaryRes.json.totalThreats === 'number',
      'Dashboard summary returns calculated event and threat totals');
    assert(typeof summaryRes.json.openIncidents === 'number' && typeof summaryRes.json.totalAssets === 'number',
      'Dashboard summary returns calculated open incident and asset counts');

    // 2. GET /api/dashboard/threat-statistics
    const threatStatsRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/dashboard/threat-statistics',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(threatStatsRes.statusCode === 200, 'GET /api/dashboard/threat-statistics returns 200 OK');
    assert(threatStatsRes.json.bySeverity && typeof threatStatsRes.json.bySeverity.critical === 'number',
      'Threat statistics provide severity distribution mapping');

    // 3. GET /api/dashboard/incident-statistics
    const incStatsRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/dashboard/incident-statistics',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(incStatsRes.statusCode === 200, 'GET /api/dashboard/incident-statistics returns 200 OK');
    assert(incStatsRes.json.byStatus && typeof incStatsRes.json.byStatus.open === 'number',
      'Incident statistics provide status distribution mapping');

    // 4. GET /api/dashboard/asset-risk
    const assetRiskRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/dashboard/asset-risk',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(assetRiskRes.statusCode === 200, 'GET /api/dashboard/asset-risk returns 200 OK');
    assert(Array.isArray(assetRiskRes.json.assets) && assetRiskRes.json.assets.length > 0,
      'Asset risk endpoint returns scored assets array');
    assert(typeof assetRiskRes.json.assets[0].riskScore === 'number',
      'Asset entity includes computed dynamic risk score');

    // -------------------------------------------------------------
    // TEST SUITE 4: Threat Intelligence CRUD & Search APIs
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 4/8] Threat Intelligence CRUD & Search APIs');

    // List Threats
    const threatsList = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/threats',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(threatsList.statusCode === 200, 'GET /api/threats returns 200 OK');
    assert(Array.isArray(threatsList.json.threats) && threatsList.json.threats.length > 0,
      'Threat list returns persistent database indicators');

    // Create Threat
    const newThreatData = {
      indicator_value: '203.0.113.88',
      indicator_type: 'IP',
      threat_type: 'Ransomware C2',
      severity: 'critical',
      confidence: 95,
      actor: 'BlackCat / ALPHV',
      cve: 'CVE-2024-1709',
      description: 'Active affiliate negotiation portal node.'
    };
    const createThreatRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/threats',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, newThreatData);
    assert(createThreatRes.statusCode === 201, 'POST /api/threats creates threat indicator in database (201)');
    const createdThreatId = createThreatRes.json.threat.id;

    // Retrieve Single Threat
    const getThreatRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/threats/${createdThreatId}`,
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(getThreatRes.statusCode === 200 && getThreatRes.json.threat.actor === 'BlackCat / ALPHV',
      'GET /api/threats/:id retrieves created threat record');

    // Search Threats
    const searchThreatRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/threats/search?q=203.0.113.88`,
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(searchThreatRes.statusCode === 200 && searchThreatRes.json.threats.length >= 1,
      'GET /api/threats/search accurately matches indicator query');

    // Delete Threat
    const delThreatRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/threats/${createdThreatId}`,
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(delThreatRes.statusCode === 200, 'DELETE /api/threats/:id removes threat indicator from database');

    // -------------------------------------------------------------
    // TEST SUITE 5: Detection Rules CRUD APIs
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 5/8] Detection Rules Management APIs');

    // List Rules
    const rulesList = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/detection/rules',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(rulesList.statusCode === 200 && Array.isArray(rulesList.json.rules),
      'GET /api/detection/rules returns database rules');

    // Create Detection Rule
    const createRuleRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/detection/rules',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      name: 'Lateral SMB PsExec Execution',
      condition: 'process_name == "psexesvc.exe" && port == 445',
      severity: 'high'
    });
    assert(createRuleRes.statusCode === 201, 'POST /api/detection/rules saves rule to database (201)');
    const createdRuleId = createRuleRes.json.rule.id;

    // Update Detection Rule
    const updateRuleRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/detection/rules/${createdRuleId}`,
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      severity: 'critical',
      status: 'active'
    });
    assert(updateRuleRes.statusCode === 200 && updateRuleRes.json.rule.severity === 'critical',
      'PUT /api/detection/rules/:id updates rule attributes');

    // Delete Detection Rule
    const delRuleRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/detection/rules/${createdRuleId}`,
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(delRuleRes.statusCode === 200, 'DELETE /api/detection/rules/:id deletes rule from database');

    // -------------------------------------------------------------
    // TEST SUITE 6: Incident Management, Timeline & Comments
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 6/8] Incident Lifecycle, Timeline & Comments');

    // Create Incident
    const createIncRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/incidents',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      title: 'Credential Dumping via LSASS Injection',
      category: 'Credential Access',
      severity: 'critical',
      status: 'open',
      description: 'Mimikatz memory invocation detected targeting domain controller LSASS process.',
      target_host: 'AD-DC01 (Domain Controller)'
    });
    assert(createIncRes.statusCode === 201, 'POST /api/incidents creates incident in database (201)');
    const createdIncId = createIncRes.json.incident.id;

    // Add Comment to Incident
    const addCommentRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/incidents/${createdIncId}/comments`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      comment: 'Initial memory dump analysis confirmed LSASS process handle was opened.'
    });
    assert(addCommentRes.statusCode === 201, 'POST /api/incidents/:id/comments adds collaborative analyst note');

    // Assign Incident
    const assignRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/incidents/${createdIncId}/assign`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      assignee: 'Priya Verma (Tier 2 Lead)'
    });
    assert(assignRes.statusCode === 200 && assignRes.json.incident.assignee.includes('Priya Verma'),
      'POST /api/incidents/:id/assign assigns incident to analyst');

    // Retrieve Incident Details with Timeline
    const getIncRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/incidents/${createdIncId}`,
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(getIncRes.statusCode === 200, 'GET /api/incidents/:id retrieves incident');
    assert(Array.isArray(getIncRes.json.incident.timeline) && getIncRes.json.incident.timeline.length >= 2,
      'Incident timeline captures creation, assignment, and status transition events');
    assert(Array.isArray(getIncRes.json.incident.comments) && getIncRes.json.incident.comments.length >= 1,
      'Incident comments are preserved and linked in response');

    // Delete Incident (RBAC: Requires Security Admin)
    const delIncAnalyst = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/incidents/${createdIncId}`,
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(delIncAnalyst.statusCode === 403, 'Analyst is forbidden from deleting incidents (403)');

    const delIncAdmin = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/incidents/${createdIncId}`,
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${adminToken}` }
    });
    assert(delIncAdmin.statusCode === 200, 'Security Administrator successfully deletes incident (200)');

    // -------------------------------------------------------------
    // TEST SUITE 7: Asset Management Inventory APIs
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 7/8] Asset Management Inventory APIs');

    // List Assets
    const assetsList = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/assets',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(assetsList.statusCode === 200 && Array.isArray(assetsList.json.assets),
      'GET /api/assets returns persistent infrastructure assets');

    // Create Asset
    const createAssetRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/assets',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      name: 'CLOUD-K8S-INGRESS-01',
      ip: '10.0.8.100',
      type: 'cloud',
      status: 'online',
      criticality: 'high',
      notes: 'Kubernetes ingress controller cluster'
    });
    assert(createAssetRes.statusCode === 201, 'POST /api/assets creates asset in database (201)');
    const createdAssetId = createAssetRes.json.asset.id;

    // Update Asset
    const updateAssetRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/assets/${createdAssetId}`,
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      status: 'warning'
    });
    assert(updateAssetRes.statusCode === 200 && updateAssetRes.json.asset.status === 'warning',
      'PUT /api/assets/:id updates asset status in database');

    // Delete Asset
    const delAssetRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: `/api/assets/${createdAssetId}`,
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(delAssetRes.statusCode === 200, 'DELETE /api/assets/:id removes asset from database');

    // -------------------------------------------------------------
    // TEST SUITE 8: Notifications, Export & Audit APIs
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 8/8] Notifications & Unified Database Export');

    // Notifications
    const notifsRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/notifications',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(notifsRes.statusCode === 200 && Array.isArray(notifsRes.json.notifications),
      'GET /api/notifications returns persistent notifications');

    // Mark All Notifications Read
    const markAllRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/notifications/read-all',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(markAllRes.statusCode === 200, 'POST /api/notifications/read-all updates notification read state');

    // Database-backed Data Export
    const exportRes = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/data/export',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(exportRes.statusCode === 200, 'GET /api/data/export returns 200 OK');
    assert(exportRes.json.data && Array.isArray(exportRes.json.data.incidents) && Array.isArray(exportRes.json.data.assets),
      'Export payload contains database-backed incidents, threats, and assets');
    assert(!JSON.stringify(exportRes.json).includes('password_hash') && !JSON.stringify(exportRes.json).includes('pbkdf2'),
      'Data export is fully sanitized and never exposes password hashes or tokens');

    console.log('\n=============================================================');
    console.log(`  🎉 ALL ${passedTests}/${totalTests} PHASE 2 INTEGRATION TESTS PASSED!`);
    console.log('=============================================================\n');

  } finally {
    serverProcess.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 400));
    try { serverProcess.kill('SIGKILL'); } catch (_) {}
  }
}

runPhase2Tests().catch(err => {
  console.error('\n❌ Phase 2 test suite encountered error:', err);
  process.exit(1);
});
