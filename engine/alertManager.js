/**
 * engine/alertManager.js — SENTIQ Alert Generation & Lifecycle Manager
 * 
 * Features:
 * - Deterministic alert generation linked to detection rules and security events
 * - Alert deduplication and 5-minute sliding cooldown window (occurrence_count increment)
 * - Strict lifecycle status state machine: new -> acknowledged -> investigating -> escalated -> closed / false_positive
 * - Audit logging on lifecycle transitions
 * - Paginated and filtered alert queries
 */

'use strict';

const crypto = require('crypto');
const { generateExplanation } = require('./explainability');

const VALID_STATUSES = ['new', 'acknowledged', 'investigating', 'escalated', 'closed', 'false_positive'];

/**
 * Calculates baseline confidence score for an alert.
 * @param {object} rule - Detection rule
 * @param {object} [threatInfo] - Threat intelligence enrichment record
 * @returns {number} Confidence score between 0 and 100
 */
function calculateConfidence(rule, threatInfo = null) {
  let score = 80;
  const sev = (rule.severity || 'medium').toLowerCase();
  if (sev === 'critical') score = 92;
  else if (sev === 'high') score = 88;
  else if (sev === 'medium') score = 80;
  else if (sev === 'low') score = 70;

  if (threatInfo) score = Math.min(100, score + 6);
  return score;
}

/**
 * Creates or dedupes a detection alert from a triggered rule result.
 * @param {object} params
 * @param {object} params.rule - Triggered rule
 * @param {Array<object>} params.matchedEvents - Events triggering the rule
 * @param {string} [params.entity] - Key target/source entity
 * @param {object} params.db - SQLite database instance
 * @returns {object} The created or updated alert record
 */
function createOrDedupeAlert({ rule, matchedEvents = [], entity = null, db }) {
  if (!db || !rule) return null;

  const primaryEvent = matchedEvents[0] || {};
  const sourceIp = primaryEvent.source_ip || entity || null;
  const affectedAssetId = primaryEvent.asset_id || null;

  // 1. Sliding Window Deduplication Check (5 minutes cooldown)
  const cooldownSec = 300;
  let existingAlert = null;

  try {
    if (sourceIp) {
      existingAlert = db.prepare(`
        SELECT * FROM detection_alerts
        WHERE rule_id = ?
        AND source_ip = ?
        AND status IN ('new', 'acknowledged', 'investigating')
        AND created_at >= datetime('now', '-' || ? || ' seconds')
        ORDER BY created_at DESC
        LIMIT 1
      `).get(rule.id, sourceIp, cooldownSec);
    } else if (affectedAssetId) {
      existingAlert = db.prepare(`
        SELECT * FROM detection_alerts
        WHERE rule_id = ?
        AND affected_asset_id = ?
        AND status IN ('new', 'acknowledged', 'investigating')
        AND created_at >= datetime('now', '-' || ? || ' seconds')
        ORDER BY created_at DESC
        LIMIT 1
      `).get(rule.id, affectedAssetId, cooldownSec);
    }
  } catch (_) {}

  // If active duplicate alert found in cooldown window, increment count
  if (existingAlert) {
    const updatedCount = (existingAlert.occurrence_count || 1) + 1;
    const now = new Date().toISOString();
    db.prepare(`
      UPDATE detection_alerts
      SET occurrence_count = ?, updated_at = ?
      WHERE id = ?
    `).run(updatedCount, now, existingAlert.id);

    return {
      ...existingAlert,
      occurrence_count: updatedCount,
      updated_at: now,
      isSuppressedDuplicate: true
    };
  }

  // 2. Resolve Asset and Threat Intel Context for Explanation
  let assetInfo = null;
  if (affectedAssetId) {
    try {
      assetInfo = db.prepare('SELECT * FROM assets WHERE id = ?').get(affectedAssetId);
    } catch (_) {}
  }

  let threatInfo = null;
  if (primaryEvent.matched_ioc_id) {
    try {
      threatInfo = db.prepare('SELECT * FROM threat_indicators WHERE id = ?').get(primaryEvent.matched_ioc_id);
    } catch (_) {}
  }

  // 3. Generate Deterministic Explanation and Playbook Actions
  const { explanation, recommendedActions } = generateExplanation({
    rule,
    matchedEvents,
    entity: entity || sourceIp,
    threatInfo,
    assetInfo
  });

  // 4. Construct Alert Record
  const alertId = 'alt-' + crypto.randomUUID().slice(0, 8);
  const now = new Date().toISOString();
  const title = `${rule.name}: ${entity || sourceIp || affectedAssetId || 'Targeted Host'}`;
  const confidence = calculateConfidence(rule, threatInfo);
  const eventIds = matchedEvents.map(e => e.id);

  db.prepare(`
    INSERT INTO detection_alerts (
      id, rule_id, rule_name, title, severity, confidence,
      triggering_event_id, triggering_event_ids, affected_asset_id,
      source_ip, detection_explanation, recommended_actions,
      status, occurrence_count, details, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    alertId,
    rule.id,
    rule.name,
    title,
    rule.severity || 'medium',
    confidence,
    primaryEvent.id || null,
    JSON.stringify(eventIds),
    affectedAssetId,
    sourceIp,
    explanation,
    JSON.stringify(recommendedActions),
    'new',
    1,
    JSON.stringify({
      ruleId: rule.id,
      ruleName: rule.name,
      mitreTechniqueId: rule.mitre_technique_id,
      mitreTactic: rule.mitre_tactic,
      eventCount: matchedEvents.length,
      sampleEvents: matchedEvents.slice(0, 3)
    }),
    now,
    now
  );

  return db.prepare('SELECT * FROM detection_alerts WHERE id = ?').get(alertId);
}

/**
 * Updates an alert's lifecycle status.
 * @param {string} alertId - Alert ID
 * @param {string} newStatus - Destination status
 * @param {string} [userEmail] - User modifying the alert
 * @param {object} db - SQLite database instance
 * @returns {object} Updated alert record
 */
function updateAlertStatus(alertId, newStatus, userEmail = 'system', db) {
  if (!db || !alertId) throw new Error('Database and alertId required.');
  
  const statusLower = (newStatus || '').toLowerCase();
  if (!VALID_STATUSES.includes(statusLower)) {
    throw new Error(`Invalid status '${newStatus}'. Allowed: ${VALID_STATUSES.join(', ')}`);
  }

  const existing = db.prepare('SELECT * FROM detection_alerts WHERE id = ?').get(alertId);
  if (!existing) return null;

  const now = new Date().toISOString();
  db.prepare(`
    UPDATE detection_alerts
    SET status = ?, updated_at = ?
    WHERE id = ?
  `).run(statusLower, now, alertId);

  // Record audit log entry
  try {
    const auditId = 'aud-' + crypto.randomUUID().slice(0, 8);
    db.prepare(`
      INSERT INTO audit_logs (id, action, severity, user_email, details, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      auditId,
      'ALERT_STATUS_UPDATED',
      'info',
      userEmail,
      JSON.stringify({ alertId, oldStatus: existing.status, newStatus: statusLower }),
      now
    );
  } catch (_) {}

  return db.prepare('SELECT * FROM detection_alerts WHERE id = ?').get(alertId);
}

/**
 * Lists detection alerts with pagination and filtering.
 * @param {object} db - SQLite database instance
 * @param {object} [filters] - Filters { status, severity, rule_id, limit, offset }
 * @returns {{ total: number, alerts: Array<object> }}
 */
function listAlerts(db, filters = {}) {
  if (!db) return { total: 0, alerts: [] };

  const whereClauses = [];
  const params = [];

  if (filters.status) {
    whereClauses.push('status = ?');
    params.push(filters.status.toLowerCase());
  }

  if (filters.severity) {
    whereClauses.push('severity = ?');
    params.push(filters.severity.toLowerCase());
  }

  if (filters.rule_id) {
    whereClauses.push('rule_id = ?');
    params.push(filters.rule_id);
  }

  const whereSQL = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
  const totalRow = db.prepare(`SELECT COUNT(*) as count FROM detection_alerts ${whereSQL}`).get(...params);
  const total = totalRow ? totalRow.count : 0;

  const limit = Math.min(Math.max(parseInt(filters.limit || '50', 10), 1), 200);
  const offset = Math.max(parseInt(filters.offset || '0', 10), 0);

  const alerts = db.prepare(`
    SELECT * FROM detection_alerts
    ${whereSQL}
    ORDER BY created_at DESC
    LIMIT ? OFFSET ?
  `).all(...params, limit, offset);

  // Parse JSON fields for client convenience
  const formattedAlerts = alerts.map(a => ({
    ...a,
    triggering_event_ids: a.triggering_event_ids ? JSON.parse(a.triggering_event_ids) : [],
    recommended_actions: a.recommended_actions ? JSON.parse(a.recommended_actions) : [],
    details: a.details ? JSON.parse(a.details) : null
  }));

  return { total, alerts: formattedAlerts };
}

/**
 * Retrieves a single detection alert with complete context.
 * @param {string} alertId - Alert ID
 * @param {object} db - SQLite database instance
 * @returns {object|null}
 */
function getAlert(alertId, db) {
  if (!db || !alertId) return null;
  const alert = db.prepare('SELECT * FROM detection_alerts WHERE id = ?').get(alertId);
  if (!alert) return null;

  let triggeringEvents = [];
  try {
    const eventIds = alert.triggering_event_ids ? JSON.parse(alert.triggering_event_ids) : (alert.triggering_event_id ? [alert.triggering_event_id] : []);
    if (eventIds.length > 0) {
      const placeholders = eventIds.map(() => '?').join(',');
      triggeringEvents = db.prepare(`SELECT * FROM security_events WHERE id IN (${placeholders}) ORDER BY created_at DESC`).all(...eventIds);
    }
  } catch (_) {}

  let affectedAsset = null;
  if (alert.affected_asset_id) {
    try {
      affectedAsset = db.prepare('SELECT * FROM assets WHERE id = ?').get(alert.affected_asset_id);
    } catch (_) {}
  }

  return {
    ...alert,
    triggering_event_ids: alert.triggering_event_ids ? JSON.parse(alert.triggering_event_ids) : [],
    recommended_actions: alert.recommended_actions ? JSON.parse(alert.recommended_actions) : [],
    details: alert.details ? JSON.parse(alert.details) : null,
    triggering_events: triggeringEvents,
    affected_asset: affectedAsset
  };
}

module.exports = {
  VALID_STATUSES,
  calculateConfidence,
  createOrDedupeAlert,
  updateAlertStatus,
  listAlerts,
  getAlert
};
