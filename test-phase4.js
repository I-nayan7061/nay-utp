/**
 * test-phase4.js — SENTIQ (Phase 4) Automated Test Suite
 * Master Verification: Threat Intelligence, Vulnerability Assessment, Risk Engine & Security Decisions
 *
 * Covers all 15 Master Phase 4 Scenarios:
 * 1. Threat Intelligence Enrichment for Known Malicious IOC (194.26.29.112)
 * 2. Threat Intelligence Enrichment for Unfamiliar/Unknown IP (203.0.113.195) -> Never malicious by default
 * 3. Enrichment for Domains, URLs and File Hashes (MD5, SHA-256)
 * 4. STIX 2.1 JSON Bundle Import (Indicator, Malware, Vulnerability, Relationship)
 * 5. STIX 2.1 Bundle Safe Export & Verification
 * 6. Malformed / Invalid STIX Bundle Rejection & Graceful Error Handling
 * 7. External Provider Offline Fallback & SSRF Defense Guard
 * 8. MITRE ATT&CK Enterprise Matrix (Techniques, Tactics, Mitigations, Observed vs Suspected)
 * 9. Vulnerability Management & Asset Binding (CVE, CVSS v3.1, EPSS, CISA KEV)
 * 10. Missing Vulnerability Metric Handling without Fabrication
 * 11. Multi-Factor Asset Risk Prioritization Scoring & Factor Decomposition
 * 12. Dynamic Risk Score Recalculation on Vulnerability Remediation
 * 13. End-to-End Threat Relationship & Attack-Path Reconstruction
 * 14. Explainable Security Recommendation Synthesis & Authorization Tiers
 * 15. Multi-Factor Risk-Based Incident Prioritization Queue
 */

'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const TEST_PORT = 3499;
const TEST_JWT_SECRET = 'sentiq-phase4-test-signing-key-ultra-secure-2026';
const TEST_SENSOR_KEY = 'sentiq-collector-key-2026';
const TEST_DB_PATH = path.join(__dirname, '.security_data', 'test-phase4.db');

// Helper for JWT creation
function createSignedJwt(payload, secret = TEST_JWT_SECRET, header = { alg: 'HS256', typ: 'JWT' }) {
  const encHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const encPayload = Buffer.from(JSON.stringify({ ...payload, exp, iat: Math.floor(Date.now() / 1000), jti: crypto.randomUUID() })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(`${encHeader}.${encPayload}`).digest('base64url');
  return `${encHeader}.${encPayload}.${signature}`;
}

const analystToken = createSignedJwt({ userId: 'u-analyst', email: 'analyst@sentiq.internal', role: 'analyst' });
const socManagerToken = createSignedJwt({ userId: 'u-socmgr', email: 'socmgr@sentiq.internal', role: 'soc-manager' });
const secAdminToken = createSignedJwt({ userId: 'u-secadmin', email: 'secadmin@sentiq.internal', role: 'security-admin' });
const cisoToken = createSignedJwt({ userId: 'u-ciso', email: 'ciso@sentiq.internal', role: 'ciso' });

// HTTP request helper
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
let totalAssertions = 0;
let passedAssertions = 0;

function assert(condition, message) {
  totalAssertions++;
  if (condition) {
    passedAssertions++;
    console.log(`  ✅ PASS: ${message}`);
  } else {
    console.error(`  ❌ FAIL: ${message}`);
    throw new Error(`Assertion failed: ${message}`);
  }
}

async function runPhase4Tests() {
  console.log('\n=============================================================');
  console.log('  🛡️  SENTIQ (PHASE 4) — THREAT INTEL, VULNERABILITY & RISK');
  console.log('=============================================================\n');

  // Clean test database
  try {
    if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
    if (fs.existsSync(TEST_DB_PATH + '-wal')) fs.unlinkSync(TEST_DB_PATH + '-wal');
    if (fs.existsSync(TEST_DB_PATH + '-shm')) fs.unlinkSync(TEST_DB_PATH + '-shm');
  } catch (_) {}

  const { getDatabase, migrateFromJSON } = require('./db/database');
  const { mitreAttack } = require('./engine');
  const db = getDatabase(TEST_DB_PATH);
  migrateFromJSON(db);

  // Start dedicated test server
  console.log('  🚀 Starting isolated HTTP test server on port ' + TEST_PORT + '...');

  const serverEnv = {
    ...process.env,
    PORT: String(TEST_PORT),
    JWT_SECRET: TEST_JWT_SECRET,
    SENSOR_API_KEY: TEST_SENSOR_KEY,
    DB_PATH: TEST_DB_PATH,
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

  /* ──────────────────────────────────────────────────────────
     SCENARIO 1: Threat Intelligence Enrichment for Known Malicious IOC
     ────────────────────────────────────────────────────────── */
  console.log('📌 [TEST 1/15] Threat Intelligence Enrichment for Known Malicious IOC');
  {
    const res = await makeRequest({
      path: '/api/threats/enrich',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${analystToken}`
      }
    }, { indicator: '194.26.29.112' });

    assert(res.status === 200, 'POST /api/threats/enrich returns 200 OK');
    assert(res.body.indicator === '194.26.29.112', 'Enriched indicator matches query');
    assert(res.body.indicator_type === 'IP', 'Indicator detected as IPv4 address');
    assert(res.body.classification === 'known_malicious', 'Attributed classification is known_malicious');
    assert(res.body.severity === 'critical', 'Severity rating is critical');
    assert(res.body.confidence >= 90, 'High confidence score (>= 90%)');
    assert(res.body.actor === 'APT29 / Cozy Bear', 'Attributed threat actor is Cozy Bear');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 2: Unknown / Unfamiliar Indicator Classification
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 2/15] Unknown / Unfamiliar Indicator Handling (Never Malicious by Default)');
  {
    const unknownIP = '203.0.113.195'; // RFC 5737 TEST-NET-3
    const res = await makeRequest({
      path: `/api/threats/enrich/${encodeURIComponent(unknownIP)}`,
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(res.status === 200, 'GET /api/threats/enrich/:indicator returns 200 OK');
    assert(res.body.indicator === unknownIP, 'Returns queried unfamiliar IP');
    assert(res.body.classification === 'unknown', 'Unfamiliar indicator classified as "unknown" (NEVER malicious by default)');
    assert(res.body.severity === 'low', 'Default severity is low for unknown indicator');
    assert(res.body.confidence < 50, 'Low confidence score reflects lack of telemetry');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 3: Enrichment for Domains, URLs and File Hashes
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 3/15] Enrichment for Domains, URLs and File Hashes (MD5, SHA-256)');
  {
    const wannacryHash = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
    const emptySha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const c2Domain = 'edge-auth-telemetry.com';

    const batchRes = await makeRequest({
      path: '/api/threats/enrich',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${analystToken}`
      }
    }, { indicators: [wannacryHash, emptySha256, c2Domain] });

    assert(batchRes.status === 200, 'Batch enrichment returns 200 OK');
    assert(Array.isArray(batchRes.body.results), 'Results returned as an array');
    assert(batchRes.body.results.length === 3, 'All 3 indicators enriched');

    const [rWannaCry, rEmpty, rDomain] = batchRes.body.results;
    assert(rWannaCry.indicator_type === 'SHA256', 'WannaCry hash recognized as SHA256');
    assert(rWannaCry.classification === 'known_malicious', 'WannaCry hash classified as known_malicious');
    assert(rEmpty.classification === 'known_benign', 'Empty file hash correctly recognized as known_benign');
    assert(rDomain.indicator_type === 'Domain', 'Domain correctly identified');
    assert(rDomain.classification === 'suspicious', 'Suspicious domain classified appropriately');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 4: STIX 2.1 JSON Bundle Import
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 4/15] STIX 2.1 JSON Bundle Import & Interoperability');
  {
    const stixBundle = {
      type: 'bundle',
      id: `bundle--${crypto.randomUUID()}`,
      objects: [
        {
          type: 'indicator',
          spec_version: '2.1',
          id: `indicator--${crypto.randomUUID()}`,
          created: new Date().toISOString(),
          modified: new Date().toISOString(),
          name: 'Cobalt Strike C2 Node',
          pattern: "[ipv4-addr:value = '198.51.100.88']",
          pattern_type: 'stix',
          valid_from: new Date().toISOString(),
          confidence: 92
        },
        {
          type: 'malware',
          spec_version: '2.1',
          id: `malware--${crypto.randomUUID()}`,
          created: new Date().toISOString(),
          modified: new Date().toISOString(),
          name: 'LockBit 3.0 Ransomware',
          is_family: true,
          malware_types: ['ransomware']
        },
        {
          type: 'vulnerability',
          spec_version: '2.1',
          id: `vulnerability--${crypto.randomUUID()}`,
          created: new Date().toISOString(),
          modified: new Date().toISOString(),
          name: 'CVE-2023-34362',
          description: 'MOVEit Transfer SQLi',
          external_references: [
            { source_name: 'cve', external_id: 'CVE-2023-34362' }
          ]
        },
        {
          type: 'relationship',
          spec_version: '2.1',
          id: `relationship--${crypto.randomUUID()}`,
          created: new Date().toISOString(),
          modified: new Date().toISOString(),
          source_ref: 'malware--123',
          target_ref: 'vulnerability--456',
          relationship_type: 'exploits',
          confidence: 90
        }
      ]
    };

    const res = await makeRequest({
      path: '/api/stix/import',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${socManagerToken}`
      }
    }, stixBundle);

    assert(res.status === 200, 'POST /api/stix/import returns 200 OK');
    assert(res.body.success === true, 'Import report marks success as true');
    assert(res.body.imported === 4, 'All 4 valid STIX objects imported');
    assert(res.body.rejected === 0, 'Zero objects rejected');
    assert(res.body.imported_types.indicator === 1, 'Indicator object parsed');
    assert(res.body.imported_types.malware === 1, 'Malware object parsed');
    assert(res.body.imported_types.vulnerability === 1, 'Vulnerability object parsed');
    assert(res.body.imported_types.relationship === 1, 'Relationship object parsed');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 5: STIX 2.1 Bundle Safe Export
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 5/15] STIX 2.1 Bundle Safe Export & Schema Compliance');
  {
    const res = await makeRequest({
      path: '/api/stix/export',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(res.status === 200, 'GET /api/stix/export returns 200 OK');
    assert(res.body.type === 'bundle', 'Top-level export type is "bundle"');
    assert(typeof res.body.id === 'string' && res.body.id.startsWith('bundle--'), 'Bundle has valid STIX UUID id');
    assert(Array.isArray(res.body.objects), 'Bundle contains objects array');
    assert(res.body.objects.length > 0, 'Exported bundle contains intelligence objects');

    const firstObj = res.body.objects[0];
    assert(firstObj.spec_version === '2.1', 'STIX objects declare spec_version 2.1');
    assert(typeof firstObj.id === 'string', 'STIX object has valid identifier');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 6: Malformed STIX Bundle Rejection & Graceful Error Handling
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 6/15] Malformed STIX Bundle Rejection & Graceful Error Handling');
  {
    const malformedBundle = {
      type: 'invalid-type', // Invalid bundle type
      objects: 'not-an-array'
    };

    const res = await makeRequest({
      path: '/api/stix/import',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${analystToken}`
      }
    }, malformedBundle);

    assert(res.status === 400, 'Malformed bundle rejected with HTTP 400');
    assert(res.body.success === false, 'Report specifies failure');
    assert(res.body.rejected >= 1, 'Rejection counter incremented');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 7: External Provider Offline Fallback & SSRF Defense Guard
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 7/15] External Provider Offline Fallback & SSRF Defense Guard');
  {
    // SSRF Test against RFC 1918 internal IP
    const privateIP = '10.0.1.25';
    const resPrivate = await makeRequest({
      path: `/api/threats/enrich/${encodeURIComponent(privateIP)}`,
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(resPrivate.status === 200, 'Enrichment handles internal IP safely');
    assert(resPrivate.body.is_private === true, 'Internal IP flagged as private');
    assert(resPrivate.body.classification === 'known_benign', 'Internal IP classified as known_benign (SSRF Guard)');

    const ssrfSources = resPrivate.body.sources_contacted.filter(s => s.status === 'skipped_ssrf_protection');
    assert(ssrfSources.length > 0, 'External feed queries explicitly skipped via SSRF protection');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 8: MITRE ATT&CK Matrix & Provenance Classification
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 8/15] MITRE ATT&CK Matrix & Provenance (Observed vs Suspected)');
  {
    const resTech = await makeRequest({
      path: '/api/mitre/techniques/T1110.001',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(resTech.status === 200, 'GET /api/mitre/techniques/T1110.001 returns 200 OK');
    assert(resTech.body.id === 'T1110.001', 'Retrieved technique ID is T1110.001');
    assert(resTech.body.tactic_name === 'Credential Access', 'Associated tactic is Credential Access');
    assert(Array.isArray(resTech.body.mitigations), 'Mitigations provided');
    assert(resTech.body.mitigations.length > 0, 'Includes concrete mitigations (e.g. MFA, Account Lockout)');

    // Test Provenance Differentiation
    const engine = new mitreAttack.MitreAttackEngine();
    const observedItem = { triggering_event_id: 'ev-123', confidence: 95 };
    const suspectedItem = { confidence: 60 };

    const provObs = engine.classifyProvenance(observedItem);
    const provSusp = engine.classifyProvenance(suspectedItem);

    assert(provObs.provenance === 'observed', 'Direct telemetry trigger attributed as "observed"');
    assert(provSusp.provenance === 'suspected', 'Contextual inference attributed as "suspected"');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 9: Vulnerability Registration & Asset Binding
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 9/15] Vulnerability Management & Asset Binding (CVE, CVSS, EPSS, KEV)');
  {
    const vulnPayload = {
      cve_id: 'CVE-2024-9999',
      title: 'Benchmark Zero-Day Remote Code Execution',
      affected_product: 'SecureGateway Enterprise',
      affected_version: '3.4.0',
      cvss_score: 9.6,
      cvss_version: '3.1',
      epss_score: 0.8842,
      epss_percentile: 0.9715,
      known_exploited: 1,
      cisa_kev_date: '2024-02-15',
      remediation_guidance: 'Upgrade to firmware 3.4.1 hotfix immediately.'
    };

    const resCreate = await makeRequest({
      path: '/api/vulnerabilities',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${socManagerToken}`
      }
    }, vulnPayload);

    assert(resCreate.status === 201, 'POST /api/vulnerabilities creates CVE (201 Created)');
    assert(resCreate.body.vulnerability.cve_id === 'CVE-2024-9999', 'CVE ID recorded');
    assert(resCreate.body.vulnerability.cvss_severity === 'CRITICAL', 'CVSS 9.6 translated to CRITICAL');
    assert(resCreate.body.vulnerability.known_exploited === 1, 'Marked as CISA Known Exploited');

    // Bind vulnerability to asset-fw-01
    const resBind = await makeRequest({
      path: '/api/vulnerabilities/bind',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${socManagerToken}`
      }
    }, {
      asset_id: 'asset-fw-01',
      vulnerability_id: resCreate.body.vulnerability.id,
      remediation_status: 'unpatched',
      port: 8443,
      service: 'Management Console'
    });

    assert(resBind.status === 200, 'POST /api/vulnerabilities/bind successfully maps vuln to asset');
    assert(resBind.body.remediation_status === 'unpatched', 'Initial remediation status is unpatched');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 10: Missing Vulnerability Metric Handling
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 10/15] Missing Vulnerability Metric Handling without Fabrication');
  {
    const missingMetricsPayload = {
      cve_id: 'CVE-2024-0001',
      title: 'Unrated Informational Advisory',
      affected_product: 'Internal Utility'
      // cvss_score and epss_score intentionally omitted
    };

    const res = await makeRequest({
      path: '/api/vulnerabilities',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${secAdminToken}`
      }
    }, missingMetricsPayload);

    assert(res.status === 201, 'Vulnerability registered without fabricated metrics (201)');
    assert(res.body.vulnerability.cvss_score === 0.0, 'Missing CVSS defaults to 0.0 without fabrication');
    assert(res.body.vulnerability.cvss_severity === 'NONE', 'Severity evaluated as NONE');
    assert(res.body.vulnerability.epss_score === 0.0, 'Missing EPSS defaults to 0.0 without fabrication');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 11: Multi-Factor Asset Risk Prioritization Scoring
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 11/15] Multi-Factor Asset Risk Scoring & Explainability Breakdown');
  {
    const res = await makeRequest({
      path: '/api/assets/asset-fw-01/risk',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(res.status === 200, 'GET /api/assets/:id/risk returns 200 OK');
    assert(typeof res.body.risk_score === 'number', 'Calculated risk score is a number');
    assert(res.body.risk_score >= 0 && res.body.risk_score <= 100, 'Risk score is bounded in [0, 100]');
    assert(res.body.scoring_model_version === 'v1.0-weighted', 'Scoring model version recorded');
    assert(res.body.factor_scores !== undefined, 'Complete factor decomposition provided');
    assert(res.body.factor_scores.asset_criticality !== undefined, 'Asset criticality factor present');
    assert(res.body.factor_scores.cvss_severity !== undefined, 'CVSS severity factor present');
    assert(res.body.factor_scores.cisa_kev !== undefined, 'CISA KEV factor present');
    assert(typeof res.body.explanation === 'string' && res.body.explanation.length > 20, 'Human-auditable explanation provided');
    assert(res.body.disclaimer.includes('Risk Prioritization Score'), 'Score explicitly disclaimed as triage prioritization');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 12: Dynamic Risk Recalculation on Vulnerability Remediation
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 12/15] Dynamic Risk Recalculation on Vulnerability Remediation');
  {
    // Step 1: Capture initial high risk score on asset-fw-01
    const beforeRes = await makeRequest({
      path: '/api/assets/asset-fw-01/risk/recalculate',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${socManagerToken}` }
    });
    const scoreBefore = beforeRes.body.risk_score;

    // Step 2: Transition vulnerabilities on asset-fw-01 to 'remediated'
    await makeRequest({
      path: '/api/vulnerabilities/vuln-1/status',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${socManagerToken}`
      }
    }, {
      asset_id: 'asset-fw-01',
      status: 'remediated',
      notes: 'Vendor XML mitigation and patched build applied.'
    });

    await makeRequest({
      path: '/api/vulnerabilities/CVE-2024-9999/status',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${socManagerToken}`
      }
    }, {
      asset_id: 'asset-fw-01',
      status: 'remediated',
      notes: 'Decommissioned vulnerable port.'
    });

    // Step 3: Recalculate risk score
    const afterRes = await makeRequest({
      path: '/api/assets/asset-fw-01/risk/recalculate',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${socManagerToken}` }
    });
    const scoreAfter = afterRes.body.risk_score;

    assert(afterRes.status === 200, 'POST /api/assets/:id/risk/recalculate returns 200 OK');
    assert(scoreAfter < scoreBefore, `Remediation reduces risk score (Before: ${scoreBefore} -> After: ${scoreAfter})`);
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 13: End-to-End Threat Relationship & Attack-Path Reconstruction
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 13/15] End-to-End Threat Relationship & Attack-Path Reconstruction');
  {
    // Link an incident with asset and indicator
    const incRes = await makeRequest({
      path: '/api/incidents',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${socManagerToken}`
      }
    }, {
      title: 'Active C2 Compromise Chain on AD-DC01',
      category: 'Command and Control',
      severity: 'critical',
      mitre_tactic: 'Credential Access',
      source_ip: '194.26.29.112',
      target_host: 'AD-DC01',
      asset_id: 'asset-dc-01'
    });

    const incId = incRes.body.incident.id;

    const resPaths = await makeRequest({
      path: `/api/analysis/attack-paths?incident_id=${incId}`,
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    assert(resPaths.status === 200, 'GET /api/analysis/attack-paths returns 200 OK');
    assert(resPaths.body.success === true, 'Attack path discovery reports success');
    assert(Array.isArray(resPaths.body.paths), 'Returns paths array');
    assert(resPaths.body.paths.length > 0, 'Discovered attack path for incident');

    const pathObj = resPaths.body.paths[0];
    assert(pathObj.chain_length >= 3, 'Attack chain contains multi-hop nodes');
    assert(pathObj.target_asset.includes('AD-DC01'), 'Path accurately links to Domain Controller');
    assert(pathObj.provenance === 'evidence_backed', 'Provenance is evidence-backed');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 14: Explainable Security Recommendation Synthesis
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 14/15] Explainable Security Recommendations & Authorization Tiers');
  {
    const res = await makeRequest({
      path: '/api/decisions/recommendations',
      method: 'GET',
      headers: { 'Authorization': `Bearer ${analystToken}` }
    });

    if (res.status !== 200) {
      console.error('DEBUG RES:', res.status, res.body);
    }

    assert(res.status === 200, 'GET /api/decisions/recommendations returns 200 OK');
    assert(Array.isArray(res.body.recommendations), 'Returns recommendations array');
    assert(res.body.recommendations.length > 0, 'Recommendations generated from telemetry & vulnerabilities');

    const firstRec = res.body.recommendations[0];
    assert(typeof firstRec.title === 'string', 'Recommendation has descriptive title');
    assert(['patch', 'containment', 'configuration', 'credential_rotation'].includes(firstRec.recommendation_type), 'Valid recommendation type');
    assert(typeof firstRec.rationale === 'string', 'Deterministic rationale provided');
    assert(typeof firstRec.expected_benefit === 'string', 'Expected benefit provided');
    assert(typeof firstRec.potential_impact === 'string', 'Operational impact analyzed');
    assert(['analyst', 'soc-manager', 'security-admin', 'ciso'].includes(firstRec.required_authorization), 'Concrete authorization tier enforced');
    assert(Array.isArray(firstRec.suggested_steps) && firstRec.suggested_steps.length > 0, 'Actionable remediation steps included');
  }

  /* ──────────────────────────────────────────────────────────
     SCENARIO 15: Risk-Based Incident Prioritization Queue
     ────────────────────────────────────────────────────────── */
  console.log('\n📌 [TEST 15/15] Multi-Factor Risk-Based Incident Prioritization Queue');
  {
    const res = await makeRequest({
      path: '/api/incidents/prioritize',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${socManagerToken}`
      }
    });

    assert(res.status === 200, 'POST /api/incidents/prioritize returns 200 OK');
    assert(Array.isArray(res.body.incidents), 'Returns prioritized incidents array');
    assert(res.body.incidents.length > 0, 'Prioritized incident list is non-empty');

    // Verify descending order by composite priority score
    for (let i = 0; i < res.body.incidents.length - 1; i++) {
      const current = res.body.incidents[i].composite_priority_score;
      const next = res.body.incidents[i + 1].composite_priority_score;
      assert(current >= next, `Incidents deterministically ordered descending (${current} >= ${next})`);
    }

    const topIncident = res.body.incidents[0];
    assert(topIncident.components !== undefined, 'Factor contribution breakdown provided for top incident');
    assert(topIncident.components.severity_score !== undefined, 'Severity component included');
    assert(topIncident.components.asset_criticality_score !== undefined, 'Asset criticality component included');
    assert(topIncident.components.exploitation_evidence !== undefined, 'Exploitation evidence component included');
    assert(typeof topIncident.priority_tier === 'string', 'Assigned clear priority tier (e.g. P1-Critical)');
  }

  console.log('\n=============================================================');
  console.log(`  🎉 ALL ${passedAssertions}/${totalAssertions} PHASE 4 TESTS PASSED SUCCESSFULLY!`);
  console.log('=============================================================\n');

  // Kill server process
  if (serverProcess) {
    serverProcess.kill('SIGTERM');
  }

  process.exit(0);
}

runPhase4Tests().catch(err => {
  console.error('\n❌ TEST SUITE FAILED WITH UNCAUGHT EXCEPTION:', err);
  if (serverProcess) {
    serverProcess.kill('SIGTERM');
  }
  process.exit(1);
});
