/**
 * engine/normalizer.js — SENTIQ Security Event Ingestion & Normalization Engine
 * 
 * Features:
 * - Strict schema validation for single events and batch arrays (<= 100 events)
 * - Standardized event schema with type coercion, ISO 8601 UTC timestamps, and sanitization
 * - Asset resolution against the SQLite assets table
 * - Threat Intelligence IOC enrichment against threat_indicators
 * - Cryptographic event deduplication via SHA-256 hash
 */

'use strict';

const crypto = require('crypto');

/**
 * Validates an incoming telemetry payload or batch.
 * @param {object|Array} body - The raw request payload
 * @returns {{ valid: boolean, error?: string, events?: Array }}
 */
function validateEventBatch(body) {
  if (!body) {
    return { valid: false, error: 'Empty payload: Event array or object expected.' };
  }

  const rawEvents = Array.isArray(body) ? body : (body.events || [body]);

  if (!Array.isArray(rawEvents) || rawEvents.length === 0 || !rawEvents[0] || typeof rawEvents[0] !== 'object') {
    return { valid: false, error: 'Invalid telemetry payload: Event array or object expected.' };
  }

  if (rawEvents.length > 100) {
    return { valid: false, error: 'Payload exceeds batch limit of 100 events per ingestion request.' };
  }

  for (let i = 0; i < rawEvents.length; i++) {
    const ev = rawEvents[i];
    if (!ev || typeof ev !== 'object') {
      return { valid: false, error: `Invalid event at index ${i}: Object expected.` };
    }

    const type = ev.eventType || ev.event_type || ev.type;
    if (!type || typeof type !== 'string' || type.trim().length === 0 || type.length > 64) {
      return { valid: false, error: `Invalid event at index ${i}: Valid eventType string (<=64 chars) required.` };
    }

    const hasIdentifier = Boolean(
      ev.sourceIp || ev.source_ip ||
      ev.destIp || ev.dest_ip ||
      ev.targetHost || ev.hostname || ev.target_host ||
      ev.username || ev.userName ||
      ev.domain
    );

    if (!hasIdentifier) {
      return {
        valid: false,
        error: `Invalid event at index ${i}: At least one identifier (sourceIp, destIp, targetHost, or domain) required.`
      };
    }
  }

  return { valid: true, events: rawEvents };
}

/**
 * Normalizes a raw security event into a uniform, enriched SENTIQ Security Event record.
 * @param {object} raw - Raw event input
 * @param {object} [db] - Optional SQLite database connection for IOC and asset resolution
 * @returns {object} Normalized security event
 */
function normalizeEvent(raw, db = null) {
  const id = raw.id && typeof raw.id === 'string' ? raw.id : 'evt-' + crypto.randomUUID().slice(0, 12);

  // Normalize Event Type
  const rawType = (raw.eventType || raw.event_type || raw.type || 'UNKNOWN').trim().toUpperCase();
  let eventType = rawType;
  if (rawType === 'AUTH_FAILURE' || rawType === 'LOGIN_FAILURE' || rawType === 'FAILED_LOGIN') {
    eventType = 'AUTH_FAILED';
  } else if (rawType === 'AUTH_SUCCESS' || rawType === 'LOGIN_SUCCESS' || rawType === 'SUCCESSFUL_LOGIN') {
    eventType = 'AUTH_SUCCESS';
  } else if (rawType === 'PORT_SCAN' || rawType === 'PORTSCAN') {
    eventType = 'PORT_SCAN';
  } else if (rawType === 'PROCESS_CREATE' || rawType === 'PROCESS_CREATION' || rawType === 'CMD_EXEC') {
    eventType = 'PROCESS_CREATE';
  } else if (rawType === 'C2_BEACON' || rawType === 'BEACONING') {
    eventType = 'C2_BEACON';
  } else if (rawType === 'WEB_EXPLOIT' || rawType === 'SQLI' || rawType === 'XSS') {
    eventType = 'WEB_EXPLOIT';
  }

  // Normalize Timestamp
  let timestamp;
  if (raw.timestamp) {
    try {
      const parsed = new Date(raw.timestamp);
      timestamp = isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
    } catch (_) {
      timestamp = new Date().toISOString();
    }
  } else {
    timestamp = new Date().toISOString();
  }

  // Normalize Source & Category
  const source = (raw.source || 'simulated').toLowerCase();
  let category = raw.category || 'General';
  if (!raw.category) {
    if (eventType.startsWith('AUTH_')) category = 'Authentication';
    else if (eventType.includes('PORT') || eventType.includes('CONN') || eventType.includes('BEACON') || eventType.includes('TRAFFIC')) category = 'Network';
    else if (eventType.includes('PROCESS') || eventType.includes('ENDPOINT') || eventType.includes('COMMAND')) category = 'Endpoint';
    else if (eventType.includes('WEB') || eventType.includes('SQL') || eventType.includes('XSS')) category = 'Web Application';
  }

  // Normalize IP Addresses & Ports
  const sourceIp = (raw.sourceIp || raw.source_ip || raw.src_ip || '').trim() || null;
  const destIp = (raw.destIp || raw.dest_ip || raw.dst_ip || '').trim() || null;
  const sourcePort = raw.sourcePort ? parseInt(raw.sourcePort, 10) : (raw.source_port ? parseInt(raw.source_port, 10) : null);
  const destPort = raw.destPort ? parseInt(raw.destPort, 10) : (raw.dest_port ? parseInt(raw.dest_port, 10) : null);

  // Normalize Identity & Host
  const username = (raw.username || raw.userName || raw.user || '').trim() || null;
  const hostname = (raw.targetHost || raw.target_host || raw.hostname || raw.host || '').trim() || null;
  const protocol = (raw.protocol || (destPort === 443 || destPort === 8443 ? 'HTTPS' : destPort === 80 || destPort === 8080 ? 'HTTP' : destPort === 22 ? 'SSH' : destPort === 53 ? 'DNS' : 'TCP')).toUpperCase();

  // Normalize Severity
  let severity = (raw.severity || 'low').toLowerCase();
  if (!['low', 'medium', 'high', 'critical'].includes(severity)) {
    severity = 'low';
  }

  // Resolve Asset ID if DB is available
  let assetId = raw.asset_id || raw.assetId || null;
  if (!assetId && db) {
    try {
      if (destIp) {
        const found = db.prepare('SELECT id FROM assets WHERE ip = ?').get(destIp);
        if (found) assetId = found.id;
      }
      if (!assetId && hostname) {
        const found = db.prepare('SELECT id FROM assets WHERE name LIKE ? OR notes LIKE ?').get(`%${hostname}%`, `%${hostname}%`);
        if (found) assetId = found.id;
      }
      if (!assetId && sourceIp) {
        const found = db.prepare('SELECT id FROM assets WHERE ip = ?').get(sourceIp);
        if (found) assetId = found.id;
      }
    } catch (_) {}
  }

  // Threat Intel IOC Lookup if DB is available
  let matchedIocId = raw.matched_ioc_id || raw.matchedIocId || null;
  let matchedThreat = null;
  if (db) {
    try {
      const matchQueries = [];
      if (sourceIp) matchQueries.push(sourceIp);
      if (destIp) matchQueries.push(destIp);
      if (raw.domain) matchQueries.push(raw.domain);

      if (matchQueries.length > 0) {
        const placeholders = matchQueries.map(() => '?').join(',');
        const tiMatch = db.prepare(`
          SELECT * FROM threat_indicators
          WHERE indicator_value IN (${placeholders})
          AND status = 'Active'
          LIMIT 1
        `).get(...matchQueries);

        if (tiMatch) {
          matchedIocId = tiMatch.id;
          matchedThreat = tiMatch;
          severity = 'critical'; // Elevate on confirmed malicious IOC match
          category = 'Threat Intel';
        }
      }
    } catch (_) {}
  }

  // Generate Event Description
  let eventDescription = raw.event_description || raw.description || null;
  if (!eventDescription) {
    if (eventType === 'AUTH_FAILED') {
      eventDescription = `Failed authentication attempt for user '${username || 'unknown'}' from IP ${sourceIp || 'unknown'}`;
    } else if (eventType === 'AUTH_SUCCESS') {
      eventDescription = `Successful logon event for user '${username || 'unknown'}' from IP ${sourceIp || 'unknown'}`;
    } else if (eventType === 'PORT_SCAN') {
      eventDescription = `Port scan probe detected from ${sourceIp || 'unknown'} targeting port ${destPort || 'unknown'}`;
    } else if (eventType === 'C2_BEACON') {
      eventDescription = `Suspected C2 beaconing communication to ${destIp || 'external host'}:${destPort || 'unknown'}`;
    } else if (eventType === 'PROCESS_CREATE') {
      eventDescription = `Process creation on host ${hostname || 'unknown'}: ${raw.payload || raw.commandLine || 'command execution'}`;
    } else {
      eventDescription = `Security event ${eventType} observed from ${sourceIp || 'unknown'}`;
    }
  }

  // Raw Payload Representation
  const rawPayload = typeof raw.payload === 'string'
    ? raw.payload
    : (raw.raw_payload || JSON.stringify(raw));

  // Compute Deduplication Hash (SHA-256 of core signature)
  const dedupKey = [
    raw.id || '',
    eventType,
    sourceIp || '',
    destIp || '',
    destPort || '',
    username || '',
    hostname || '',
    (rawPayload || '').slice(0, 100)
  ].join('|');
  const dedupHash = crypto.createHash('sha256').update(dedupKey).digest('hex');

  // Tags
  const tagsList = Array.isArray(raw.tags) ? raw.tags : [source, eventType.toLowerCase()];
  if (matchedThreat) tagsList.push('threat-intel', matchedThreat.actor || 'malicious-ioc');

  return {
    id,
    timestamp,
    source,
    event_type: eventType,
    category,
    severity,
    source_ip: sourceIp,
    dest_ip: destIp,
    source_port: sourcePort,
    dest_port: destPort,
    protocol,
    username,
    hostname,
    asset_id: assetId,
    event_description: eventDescription,
    raw_payload: rawPayload,
    normalized_payload: JSON.stringify({
      id,
      timestamp,
      source,
      eventType,
      sourceIp,
      destIp,
      destPort,
      username,
      hostname,
      assetId,
      severity,
      matchedIocId
    }),
    tags: JSON.stringify(tagsList),
    dedup_hash: dedupHash,
    matched_ioc_id: matchedIocId,
    created_at: timestamp
  };
}

/**
 * Checks if an event is a duplicate within a sliding window.
 * @param {string} dedupHash - Event dedup hash
 * @param {object} db - SQLite database connection
 * @param {number} windowSec - Deduplication window in seconds (default 5s)
 * @returns {boolean} True if duplicate
 */
function isDuplicate(dedupHash, db, windowSec = 5) {
  if (!db || !dedupHash) return false;
  try {
    const existing = db.prepare(`
      SELECT id FROM security_events
      WHERE dedup_hash = ?
      AND created_at >= datetime('now', '-' || ? || ' seconds')
      LIMIT 1
    `).get(dedupHash, windowSec);

    return Boolean(existing);
  } catch (_) {
    return false;
  }
}

module.exports = {
  validateEventBatch,
  normalizeEvent,
  isDuplicate
};
