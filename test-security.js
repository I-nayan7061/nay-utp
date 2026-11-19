/**
 * test-security.js — Phase 1 Security Hardening End-to-End Verification Suite
 * 
 * Tests real HTTP endpoints against a live server.js instance:
 * 1. Missing JWT secret handling in production mode (fail-fast exit)
 * 2. Unauthenticated SOAR request rejection (401)
 * 3. Unauthenticated SOAR status rejection (401)
 * 4. Analyst attempting SOAR containment (403 Forbidden - RBAC enforcement)
 * 5. Authorized manager attempting containment (200 OK)
 * 6. High-impact containment without approval (403 Forbidden - approval required)
 * 7. High-impact containment with approval (200 OK)
 * 8. High-impact containment by CISO (200 OK - executive authorization)
 * 9. SOAR payload validation: invalid action rejected (400 Bad Request)
 * 10. SOAR payload validation: malformed IP address rejected (400 Bad Request)
 * 11. Unauthenticated telemetry ingestion (401 Unauthorized)
 * 12. Ingestion with valid X-Sensor-API-Key (202 Accepted)
 * 13. Telemetry payload validation: invalid event schema (400 Bad Request)
 * 14. Telemetry batch limit: > 100 events rejected (400 Bad Request)
 * 15. Unauthorized attack simulation (401 Unauthorized)
 * 16. Authorized attack simulation with JWT (200 OK)
 * 17. Invalid JWT signature rejection (401 Unauthorized)
 * 18. Expired JWT rejection (401 Unauthorized)
 * 19. Untrusted CORS origin preflight rejection (403 Forbidden)
 * 20. Trusted CORS origin preflight (204 No Content + Allow-Origin header)
 * 21. Untrusted CORS regular request (omits Allow-Origin header)
 * 22. User attempting self-role escalation via profile API (403 Forbidden)
 * 23. Authorized profile update (200 OK)
 */

'use strict';

const http = require('http');
const crypto = require('crypto');
const { spawn, execSync } = require('child_process');
const path = require('path');

const TEST_PORT = 3199;
const TEST_JWT_SECRET = 'sentiq-test-jwt-secret-phase1-validation-key-32-chars-min!';
const TEST_SENSOR_KEY = 'sentiq-test-sensor-api-key-9999';
const TEST_TRUSTED_ORIGIN = 'https://soc.sentiq-security.internal';
const TEST_UNTRUSTED_ORIGIN = 'https://attacker.evil.corp';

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
    req.setTimeout(5000, () => {
      req.destroy(new Error('Request timed out'));
    });

    if (postData) {
      req.write(typeof postData === 'string' ? postData : JSON.stringify(postData));
    }
    req.end();
  });
}

async function runTests() {
  console.log('\n=============================================================');
  console.log('  🛡️  SENTIQ (PHASE 1) — END-TO-END SECURITY AUDIT TEST SUITE');
  console.log('=============================================================\n');

  // -------------------------------------------------------------
  // TEST SECTION 1: Production Secret Configuration & Fail-Fast
  // -------------------------------------------------------------
  console.log('📌 [TEST SUITE 1/7] Secret Management & Fail-Fast Enforcement');
  
  let prodExitCode = null;
  let prodOutput = '';
  try {
    prodOutput = execSync(`node server.js`, {
      env: { ...process.env, NODE_ENV: 'production', JWT_SECRET: '' },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 3000
    }).toString();
    prodExitCode = 0;
  } catch (err) {
    prodExitCode = err.status;
    prodOutput = (err.stderr || err.stdout || '').toString();
  }
  
  assert(
    prodExitCode === 1,
    'Production startup fails immediately (exit 1) if JWT_SECRET is unset',
    `Exit code: ${prodExitCode}`
  );
  assert(
    prodOutput.includes('FATAL CONFIGURATION ERROR') || prodOutput.includes('JWT_SECRET'),
    'Server outputs clear fatal diagnostic message for missing JWT_SECRET in production'
  );

  // -------------------------------------------------------------
  // Start Test Server on dedicated port with known credentials
  // -------------------------------------------------------------
  console.log('\n  🚀 Starting isolated test server instance on port ' + TEST_PORT + '...');

  const serverEnv = {
    ...process.env,
    PORT: String(TEST_PORT),
    JWT_SECRET: TEST_JWT_SECRET,
    SENSOR_API_KEY: TEST_SENSOR_KEY,
    ALLOWED_ORIGINS: `http://localhost:${TEST_PORT},${TEST_TRUSTED_ORIGIN}`,
    NODE_ENV: 'development'
  };

  const serverProcess = spawn('node', ['server.js'], {
    env: serverEnv,
    cwd: path.resolve(__dirname),
    stdio: ['ignore', 'pipe', 'pipe']
  });

  serverProcess.stderr.on('data', (d) => {
    // console.error('[SERVER STDERR]', d.toString());
  });

  // Wait for server to be responsive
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

  console.log('  ✅ Live test server online and responsive.\n');

  try {
    // Generate valid test JWTs
    const now = Math.floor(Date.now() / 1000);
    const analystToken = createSignedJwt({
      userId: 'demo-analyst',
      email: 'analyst@nayutp.com',
      role: 'analyst',
      fullName: 'Alex Vance',
      jti: 'jti-analyst-1',
      iat: now,
      exp: now + 3600
    });

    const managerToken = createSignedJwt({
      userId: 'demo-soc-manager',
      email: 'manager@nayutp.com',
      role: 'soc-manager',
      fullName: 'Marcus Reid',
      jti: 'jti-mgr-1',
      iat: now,
      exp: now + 3600
    });

    const cisoToken = createSignedJwt({
      userId: 'demo-ciso',
      email: 'ciso@nayutp.com',
      role: 'ciso',
      fullName: 'David Sterling',
      jti: 'jti-ciso-1',
      iat: now,
      exp: now + 3600
    });

    // -------------------------------------------------------------
    // TEST SECTION 2: SOAR Authorization & Containment Playbooks
    // -------------------------------------------------------------
    console.log('📌 [TEST SUITE 2/7] SOAR Authorization, RBAC & Playbook Safeguards');

    // Test 1: Unauthenticated SOAR request
    const unauthSoar = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    }, { action: 'block_ip', target: '198.51.100.1' });
    assert(unauthSoar.statusCode === 401, 'POST /api/soar/contain returns 401 Unauthorized without JWT');

    // Test 2: Unauthenticated SOAR status
    const unauthSoarStatus = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/status',
      method: 'GET'
    });
    assert(unauthSoarStatus.statusCode === 401, 'GET /api/soar/status returns 401 Unauthorized without JWT');

    // Test 3: Analyst attempting containment (RBAC block)
    const analystContain = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, { action: 'block_ip', target: '198.51.100.1' });
    assert(analystContain.statusCode === 403, 'Analyst role is forbidden from triggering SOAR containment (403)');
    assert(analystContain.json && analystContain.json.error && (analystContain.json.error.includes('Access Denied') || analystContain.json.error.includes('require')),
      'Analyst response explains lack of authorization');

    // Test 4: Authorized SOC Manager containment (block_ip)
    const managerBlock = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${managerToken}`
      }
    }, { action: 'block_ip', target: '198.51.100.22', incidentId: 'INC-2026-TEST' });
    assert(managerBlock.statusCode === 200, 'SOC Manager successfully executes block_ip containment (200)');
    assert(managerBlock.json && managerBlock.json.action === 'block_ip', 'Response payload confirms block_ip action');
    assert(managerBlock.json && managerBlock.json.status === 'contained', 'Response payload confirms contained status');

    // Test 5: High-impact containment without approval (isolate_host by manager)
    const managerIsolateNoApproval = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${managerToken}`
      }
    }, { action: 'isolate_host', target: 'WKSTN-FIN-009' });
    assert(managerIsolateNoApproval.statusCode === 403, 'High-impact isolate_host by SOC Manager without approval returns 403');
    assert(managerIsolateNoApproval.json && managerIsolateNoApproval.json.requiresApproval === true,
      'High-impact response signals approval requirement');

    // Test 6: High-impact containment with approval
    const managerIsolateApproved = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${managerToken}`
      }
    }, { action: 'isolate_host', target: 'WKSTN-FIN-009', approved: true });
    assert(managerIsolateApproved.statusCode === 200, 'Approved isolate_host executes successfully (200)');
    assert(managerIsolateApproved.json && managerIsolateApproved.json.status === 'contained', 'Host marked contained');

    // Test 7: High-impact containment by CISO (executive privilege)
    const cisoIsolate = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${cisoToken}`
      }
    }, { action: 'isolate_host', target: 'SRV-PAYROLL-01' });
    assert(cisoIsolate.statusCode === 200, 'CISO executes high-impact isolation without secondary approval (200)');

    // Test 8: Invalid SOAR action
    const badAction = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${cisoToken}`
      }
    }, { action: 'wipe_hard_drive', target: '10.0.0.1' });
    assert(badAction.statusCode === 400, 'Invalid SOAR action rejected with 400 Bad Request');

    // Test 9: Malformed IP address in SOAR
    const malformedTarget = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${cisoToken}`
      }
    }, { action: 'block_ip', target: '999.999.999.999; DROP TABLE incidents;' });
    assert(malformedTarget.statusCode === 400, 'Malformed target rejected with 400 Bad Request');

    // -------------------------------------------------------------
    // TEST SECTION 3: Telemetry Ingestion & Attack Simulation Security
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 3/7] Telemetry Ingestion & Simulation Hardening');

    // Test 10: Unauthenticated telemetry ingestion
    const unauthIngest = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    }, { events: [{ eventType: 'LOGON', sourceIp: '10.0.0.1', timestamp: new Date().toISOString() }] });
    assert(unauthIngest.statusCode === 401, 'POST /api/telemetry/ingest without API key or JWT returns 401');

    // Test 11: Ingestion with valid X-Sensor-API-Key
    const sensorIngest = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sensor-API-Key': TEST_SENSOR_KEY
      }
    }, {
      events: [
        {
          eventType: 'AUTH_FAILED',
          sourceIp: '198.51.100.99',
          username: 'victim_user',
          timestamp: new Date().toISOString()
        }
      ]
    });
    assert(sensorIngest.statusCode === 202, 'Telemetry ingestion with valid X-Sensor-API-Key accepted (202)', 'Got ' + sensorIngest.statusCode + ': ' + sensorIngest.body);
    assert(sensorIngest.json && (sensorIngest.json.count === 1 || sensorIngest.json.ingested === 1), 'Ingestion response reports 1 event accepted');

    // Test 12: Ingestion with invalid event structure
    const invalidSchemaIngest = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sensor-API-Key': TEST_SENSOR_KEY
      }
    }, { events: [{ something: 'arbitrary', withoutRequiredFields: true }] });
    assert(invalidSchemaIngest.statusCode === 400, 'Ingestion of invalid schema events rejected with 400 Bad Request');

    // Test 13: Ingestion with batch size > 100
    const oversizedBatch = Array.from({ length: 105 }, (_, i) => ({
      eventType: 'LOGON',
      timestamp: new Date().toISOString(),
      sourceIp: `10.0.0.${(i % 250) + 1}`
    }));
    const oversizedIngest = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/ingest',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sensor-API-Key': TEST_SENSOR_KEY
      }
    }, { events: oversizedBatch });
    assert(oversizedIngest.statusCode === 400, 'Telemetry batch exceeding 100 events rejected with 400 Bad Request');
    assert(oversizedIngest.json && oversizedIngest.json.error && (oversizedIngest.json.error.includes('batch limit') || oversizedIngest.json.error.includes('exceeds')),
      'Error message states batch limit was exceeded');

    // Test 14: Unauthorized attack simulation
    const unauthSim = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/simulate-attack',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    }, { scenario: 'brute_force' });
    assert(unauthSim.statusCode === 401, 'POST /api/telemetry/simulate-attack without JWT returns 401');

    // Test 15: Authorized attack simulation
    const authSim = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/telemetry/simulate-attack',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, { scenario: 'brute_force' });
    assert(authSim.statusCode === 200, 'Authenticated attack simulation accepted (200)');
    assert(authSim.json && authSim.json.eventsGenerated > 0, 'Attack simulation generated security telemetry events');

    // -------------------------------------------------------------
    // TEST SECTION 4: Cryptographic JWT Integrity & Expiration
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 4/7] Cryptographic JWT Integrity & Expiration');

    // Test 16: Invalid JWT signature (tampered signature or wrong key)
    const forgedToken = createSignedJwt({
      userId: 'usr-hacker',
      role: 'ciso',
      email: 'hacker@darkweb.org'
    }, 'wrong-unauthorized-secret-key-1234');

    const forgedReq = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/status',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${forgedToken}` }
    });
    assert(forgedReq.statusCode === 401, 'Forged JWT with wrong signature rejected with 401');

    // Test 17: Expired JWT
    const expiredToken = createSignedJwt({
      userId: 'usr-expired',
      role: 'ciso',
      iat: now - 7200,
      exp: now - 3600 // Expired 1 hour ago
    });
    const expiredReq = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/status',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${expiredToken}` }
    });
    assert(expiredReq.statusCode === 401, 'Expired JWT rejected with 401');
    assert(expiredReq.json && (expiredReq.json.code === 'TOKEN_EXPIRED' || (expiredReq.json.message && expiredReq.json.message.toLowerCase().includes('expire'))),
      'Response explicitly identifies token expiration');

    // -------------------------------------------------------------
    // TEST SECTION 5: CORS Origin Allowlist & Preflight Hardening
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 5/7] Strict CORS Allowlist & Credential Safeguards');

    // Test 18: Untrusted CORS origin preflight OPTIONS
    const untrustedPreflight = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'OPTIONS',
      headers: {
        'Origin': TEST_UNTRUSTED_ORIGIN,
        'Access-Control-Request-Method': 'POST'
      }
    });
    assert(untrustedPreflight.statusCode === 403, 'CORS preflight from untrusted origin rejected with 403');

    // Test 19: Trusted CORS origin preflight OPTIONS
    const trustedPreflight = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/soar/contain',
      method: 'OPTIONS',
      headers: {
        'Origin': TEST_TRUSTED_ORIGIN,
        'Access-Control-Request-Method': 'POST'
      }
    });
    assert(trustedPreflight.statusCode === 204, 'CORS preflight from allowlisted origin accepted with 204');
    assert(trustedPreflight.headers['access-control-allow-origin'] === TEST_TRUSTED_ORIGIN,
      'Preflight returns exact matching allowlisted origin');
    assert(trustedPreflight.headers['access-control-allow-credentials'] === 'true',
      'Credentials header set for trusted origin');

    // Test 20: Untrusted CORS regular request does not receive CORS allow header
    const untrustedReq = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/threat-intel/feed',
      method: 'GET',
      headers: {
        'Origin': TEST_UNTRUSTED_ORIGIN,
        'Authorization': `Bearer ${analystToken}`
      }
    });
    assert(!untrustedReq.headers['access-control-allow-origin'],
      'Server omits Access-Control-Allow-Origin header for untrusted origin requests');

    // -------------------------------------------------------------
    // TEST SECTION 6: Privilege Escalation Prevention (RBAC)
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 6/7] Role Escalation Prevention');

    // Test 21: User attempting self-role escalation via profile update
    const escalationAttempt = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/auth/profile',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      fullName: 'Alex Vance',
      organization: 'NAY SOC Team',
      role: 'ciso' // Malicious escalation attempt
    });
    assert(escalationAttempt.statusCode === 403, 'Self-role escalation attempt rejected with 403 Forbidden');
    assert(escalationAttempt.json && escalationAttempt.json.error && (escalationAttempt.json.error.includes('managed by Administrators') || escalationAttempt.json.error.includes('privilege escalation is forbidden')),
      'Escalation rejection message states role modification restriction');

    // Test 22: Legitimate profile update without role change
    const legitProfileUpdate = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/auth/profile',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${analystToken}`
      }
    }, {
      fullName: 'Alex Vance (Senior)',
      organization: 'Cyber Defense Tier 2'
    });
    assert(legitProfileUpdate.statusCode === 200, 'Legitimate profile update accepted with 200');
    assert(legitProfileUpdate.json && legitProfileUpdate.json.user.role === 'analyst',
      'User role remained analyst without alteration');

    // -------------------------------------------------------------
    // TEST SECTION 7: Sensitive Admin Endpoint Gate
    // -------------------------------------------------------------
    console.log('\n📌 [TEST SUITE 7/7] Administrative Endpoint Protection');

    // Test 23: Analyst accessing /api/security/status -> 403
    const analystSecStatus = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/security/status',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });
    assert(analystSecStatus.statusCode === 403, 'Analyst denied access to /api/security/status (403)');

    // Test 24: CISO accessing /api/security/status -> 200
    const cisoSecStatus = await makeRequest({
      hostname: '127.0.0.1',
      port: TEST_PORT,
      path: '/api/security/status',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${cisoToken}` }
    });
    assert(cisoSecStatus.statusCode === 200, 'CISO granted access to /api/security/status (200)');
    assert(cisoSecStatus.json && cisoSecStatus.json.jwtAlgorithm === 'HS256' && cisoSecStatus.json.passwordHashing,
      'Security status returns platform diagnostics');

    console.log('\n=============================================================');
    console.log(`  🎉 ALL ${passedTests}/${totalTests} SECURITY TESTS PASSED SUCCESSFULLY!`);
    console.log('=============================================================\n');

  } finally {
    // Teardown: Stop test server process
    serverProcess.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 400));
    try { serverProcess.kill('SIGKILL'); } catch (_) {}
  }
}

runTests().catch(err => {
  console.error('\n❌ Test suite encountered unhandled error:', err);
  process.exit(1);
});
