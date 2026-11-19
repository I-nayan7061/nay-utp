#!/usr/bin/env node
/**
 * scripts/live-log-forwarder.js — Real-Time Telemetry & Log Forwarder Agent
 * 
 * Capabilities:
 *  1. File Tailer: Watches and streams any live access/system log file to the SENTIQ/NAY platform.
 *  2. Live Host Telemetry Sensor: Periodically collects actual OS metrics (memory, platform, network)
 *     and pushes them into the ingestion pipeline.
 *  3. Continuous Traffic Simulator: Emits realistic live web telemetry and threat access patterns
 *     to keep the dashboard charts, threat correlation, and event counters live.
 * 
 * Usage:
 *  node scripts/live-log-forwarder.js --mode stream     (Streams continuous live web & security telemetry)
 *  node scripts/live-log-forwarder.js --mode sensor     (Streams real host system telemetry)
 *  node scripts/live-log-forwarder.js --file <path>     (Tails a local log file)
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const SERVER_URL = process.env.SENTIQ_SERVER_URL || 'http://localhost:3000';
const INGEST_URL = `${SERVER_URL}/api/telemetry/ingest`;
const SENSOR_KEY = process.env.SENSOR_API_KEY || 'sentiq-collector-key-2026';

const args = process.argv.slice(2);
let mode = 'stream';
let filePath = null;
let intervalMs = 3000;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--mode' && args[i + 1]) mode = args[++i];
  if (args[i] === '--file' && args[i + 1]) { filePath = args[++i]; mode = 'file'; }
  if (args[i] === '--interval' && args[i + 1]) intervalMs = parseInt(args[++i], 10);
}

console.log('======================================================');
console.log('  🛡️  SENTIQ / NAY Real-Time Telemetry Forwarder');
console.log(`  🔗 Target Endpoint: ${INGEST_URL}`);
console.log(`  🔑 Collector Key:   ${SENSOR_KEY.slice(0, 6)}...`);
console.log(`  ⚙️ Mode:            ${mode}`);
console.log('======================================================\n');

async function sendEvents(events) {
  try {
    const res = await fetch(INGEST_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sensor-API-Key': SENSOR_KEY
      },
      body: JSON.stringify({ events })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      console.log(`[${new Date().toLocaleTimeString()}] ✅ Ingested ${events.length} event(s) — Server response: 200 OK`);
    } else {
      console.warn(`[${new Date().toLocaleTimeString()}] ⚠️ Ingestion warning: HTTP ${res.status}`, data);
    }
  } catch (err) {
    console.error(`[${new Date().toLocaleTimeString()}] ❌ Failed to forward event:`, err.message);
  }
}

// ── Mode 1: File Tailer ──
if (mode === 'file') {
  if (!filePath || !fs.existsSync(filePath)) {
    console.error(`Error: File not found at '${filePath}'`);
    process.exit(1);
  }
  console.log(`Watching file for real-time appends: ${path.resolve(filePath)}`);
  let fileSize = fs.statSync(filePath).size;

  fs.watchFile(filePath, { interval: 500 }, (curr) => {
    if (curr.size > fileSize) {
      const stream = fs.createReadStream(filePath, { start: fileSize, end: curr.size });
      let chunk = '';
      stream.on('data', d => { chunk += d; });
      stream.on('end', () => {
        fileSize = curr.size;
        const lines = chunk.split('\n').filter(l => l.trim());
        const events = lines.map(line => ({
          eventType: 'log_entry',
          sourceIp: '127.0.0.1',
          destIp: '127.0.0.1',
          targetHost: os.hostname(),
          severity: line.toLowerCase().includes('err') || line.toLowerCase().includes('fail') ? 'high' : 'info',
          payload: line.slice(0, 500)
        }));
        if (events.length > 0) sendEvents(events);
      });
    } else if (curr.size < fileSize) {
      fileSize = curr.size; // file truncated or rotated
    }
  });
}

// ── Mode 2: Live Host Telemetry Sensor ──
else if (mode === 'sensor') {
  console.log(`Host sensor active. Polling real system statistics every ${intervalMs}ms...`);
  setInterval(() => {
    const freeMem = os.freemem();
    const totalMem = os.totalmem();
    const usedMemPercent = Math.round(((totalMem - freeMem) / totalMem) * 100);
    const cpus = os.cpus();

    const event = {
      eventType: 'host_telemetry',
      sourceIp: '127.0.0.1',
      destIp: '127.0.0.1',
      targetHost: os.hostname(),
      severity: usedMemPercent > 90 ? 'warning' : 'low',
      payload: JSON.stringify({
        platform: os.platform(),
        uptimeSec: Math.round(os.uptime()),
        memoryUsagePercent: usedMemPercent,
        cpuCount: cpus.length,
        cpuModel: cpus[0] ? cpus[0].model : 'Unknown'
      })
    };
    sendEvents([event]);
  }, intervalMs);
}

// ── Mode 3: Continuous Live Security & Web Traffic Stream ──
else {
  console.log(`Live telemetry stream running. Pushing real-time security events every ${intervalMs}ms...`);
  
  const sampleIps = [
    '203.0.113.195', '198.51.100.42', '185.220.101.5', '194.26.29.112', '10.0.1.55',
    '89.248.165.71', '185.156.73.54', '45.146.164.110', '193.142.146.35'
  ];

  const sampleEndpoints = [
    { type: 'web_access', sev: 'info', path: 'GET /api/v1/auth/session', status: 200 },
    { type: 'web_access', sev: 'info', path: 'POST /api/v1/search?query=report', status: 200 },
    { type: 'failed_login', sev: 'medium', path: 'POST /api/auth/login - Invalid Password for admin@nayutp.com', status: 401 },
    { type: 'api_access', sev: 'info', path: 'GET /healthz', status: 200 },
    { type: 'port_scan', sev: 'warning', path: 'SYN Scan across TCP ports 22, 80, 443, 3389', status: null },
    { type: 'waf_alert', sev: 'high', path: 'Blocked: SQL Injection payload `\' UNION SELECT NULL, password FROM users--` in User-Agent', status: 403 },
    { type: 'dns_query', sev: 'info', path: 'A query for auth.prod.internal to 1.1.1.1', status: null },
    { type: 'suspicious_exec', sev: 'critical', path: 'powershell.exe -NonInteractive -ExecutionPolicy Bypass -Command Invoke-WebRequest ...', status: null }
  ];

  setInterval(() => {
    const randomIp = sampleIps[Math.floor(Math.random() * sampleIps.length)];
    const sample = sampleEndpoints[Math.floor(Math.random() * sampleEndpoints.length)];

    const event = {
      eventType: sample.type,
      sourceIp: randomIp,
      destIp: '10.0.0.12',
      targetHost: 'PROD-GATEWAY-01',
      severity: sample.sev,
      payload: sample.path
    };

    sendEvents([event]);
  }, intervalMs);
}
