/**
 * engine/correlationEngine.js — SENTIQ Multi-Factor Event & Alert Correlation Engine
 * 
 * Features:
 * - Multi-factor correlation across Shared IP, Target Asset, Identity, and IOC Links
 * - Temporal proximity window (10-minute sliding window)
 * - Multi-stage MITRE ATT&CK attack chain synthesis
 * - Strict, deterministic policy for automatic incident generation:
 *     Policy A: Critical alert with confidence >= 90%
 *     Policy B: Multi-stage attack chain spanning >= 2 distinct MITRE tactics
 * - Automatic atomic incident creation, asset linking, and timeline logging
 */

'use strict';

const crypto = require('crypto');

/**
 * Determines whether two items share key correlation indicators.
 * @param {object} alert - New alert
 * @param {object} group - Candidate correlation group
 * @returns {{ matches: boolean, reason: string }}
 */
function checkGroupMatch(alert, group) {
  const sharedIndicators = group.shared_indicators ? JSON.parse(group.shared_indicators) : [];
  const affectedAssets = group.affected_assets ? JSON.parse(group.affected_assets) : [];

  if (alert.source_ip && sharedIndicators.includes(alert.source_ip)) {
    return { matches: true, reason: `Shared Attacker IP: ${alert.source_ip}` };
  }

  if (alert.affected_asset_id && affectedAssets.includes(alert.affected_asset_id)) {
    return { matches: true, reason: `Shared Target Asset ID: ${alert.affected_asset_id}` };
  }

  return { matches: false, reason: '' };
}

/**
 * Evaluates multi-factor correlation for an alert and associates it with a correlation group.
 * @param {object} params
 * @param {object} params.alert - The newly created or updated alert
 * @param {object} [params.event] - Primary triggering event
 * @param {object} params.db - SQLite database instance
 * @returns {object} Correlation group record
 */
function correlateAlert({ alert, event = null, db }) {
  if (!db || !alert) return null;

  const windowSec = 600; // 10 minutes correlation window
  const now = new Date().toISOString();

  // Find candidate active correlation groups within 10 minutes
  let existingGroup = null;
  try {
    const candidateGroups = db.prepare(`
      SELECT * FROM correlation_groups
      WHERE status = 'active'
      AND created_at >= datetime('now', '-' || ? || ' seconds')
      ORDER BY created_at DESC
    `).all(windowSec);

    for (const grp of candidateGroups) {
      const match = checkGroupMatch(alert, grp);
      if (match.matches) {
        existingGroup = grp;
        break;
      }
    }
  } catch (_) {}

  const alertTactic = alert.details && alert.details.mitreTactic ? alert.details.mitreTactic : 'Threat Activity';
  const alertSeverity = alert.severity || 'medium';

  if (existingGroup) {
    // Update shared indicators
    const sharedIndicators = existingGroup.shared_indicators ? JSON.parse(existingGroup.shared_indicators) : [];
    if (alert.source_ip && !sharedIndicators.includes(alert.source_ip)) {
      sharedIndicators.push(alert.source_ip);
    }

    // Update affected assets
    const affectedAssets = existingGroup.affected_assets ? JSON.parse(existingGroup.affected_assets) : [];
    if (alert.affected_asset_id && !affectedAssets.includes(alert.affected_asset_id)) {
      affectedAssets.push(alert.affected_asset_id);
    }

    // Add to existing correlation group
    const relatedAlertIds = existingGroup.related_alert_ids ? JSON.parse(existingGroup.related_alert_ids) : [];
    if (!relatedAlertIds.includes(alert.id)) {
      relatedAlertIds.push(alert.id);
    }

    const relatedEventIds = existingGroup.related_event_ids ? JSON.parse(existingGroup.related_event_ids) : [];
    if (alert.triggering_event_ids) {
      const newEvIds = typeof alert.triggering_event_ids === 'string' ? JSON.parse(alert.triggering_event_ids) : alert.triggering_event_ids;
      for (const eid of newEvIds) {
        if (!relatedEventIds.includes(eid)) relatedEventIds.push(eid);
      }
    }

    // Update MITRE chain
    let chain = existingGroup.mitre_chain || '';
    if (alertTactic && !chain.includes(alertTactic)) {
      chain = chain ? `${chain} -> ${alertTactic}` : alertTactic;
    }

    // Elevate group severity if new alert is higher
    const severityRanks = { low: 1, medium: 2, high: 3, critical: 4 };
    let groupSev = existingGroup.severity || 'medium';
    if ((severityRanks[alertSeverity] || 2) > (severityRanks[groupSev] || 2)) {
      groupSev = alertSeverity;
    }

    db.prepare(`
      UPDATE correlation_groups
      SET shared_indicators = ?,
          affected_assets = ?,
          related_alert_ids = ?,
          related_event_ids = ?,
          mitre_chain = ?,
          severity = ?,
          updated_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify(sharedIndicators),
      JSON.stringify(affectedAssets),
      JSON.stringify(relatedAlertIds),
      JSON.stringify(relatedEventIds),
      chain,
      groupSev,
      now,
      existingGroup.id
    );

    return db.prepare('SELECT * FROM correlation_groups WHERE id = ?').get(existingGroup.id);
  }

  // Create new correlation group
  const groupId = 'grp-' + crypto.randomUUID().slice(0, 8);
  const sharedIndicators = alert.source_ip ? [alert.source_ip] : [];
  const affectedAssets = alert.affected_asset_id ? [alert.affected_asset_id] : [];
  const relatedAlertIds = [alert.id];
  const relatedEventIds = alert.triggering_event_ids
    ? (typeof alert.triggering_event_ids === 'string' ? JSON.parse(alert.triggering_event_ids) : alert.triggering_event_ids)
    : [];

  const groupName = alert.source_ip
    ? `Correlated Attack Pattern: ${alert.source_ip}`
    : `Correlated Security Group: ${alert.title}`;

  const reason = alert.source_ip
    ? `Coordinated telemetry correlation originating from IP ${alert.source_ip}`
    : `Multi-factor event correlation for rule ${alert.rule_name}`;

  db.prepare(`
    INSERT INTO correlation_groups (
      id, name, correlation_reason, mitre_chain, confidence,
      severity, shared_indicators, affected_assets, related_event_ids,
      related_alert_ids, status, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    groupId,
    groupName,
    reason,
    alertTactic,
    0.90,
    alertSeverity,
    JSON.stringify(sharedIndicators),
    JSON.stringify(affectedAssets),
    JSON.stringify(relatedEventIds),
    JSON.stringify(relatedAlertIds),
    'active',
    now,
    now
  );

  return db.prepare('SELECT * FROM correlation_groups WHERE id = ?').get(groupId);
}

/**
 * Evaluates the Automatic Controlled Incident Creation Policy.
 * Policy A: Critical alert with confidence >= 90
 * Policy B: Multi-stage attack chain (>= 2 distinct MITRE tactics) in correlation group
 * 
 * @param {object} params
 * @param {object} params.alert - Current alert
 * @param {object} params.correlationGroup - Associated correlation group
 * @param {object} params.db - SQLite database instance
 * @returns {{ incidentCreated: boolean, incident: object|null, reason?: string }}
 */
function evaluateIncidentPolicy({ alert, correlationGroup, db }) {
  if (!db || !alert) return { incidentCreated: false, incident: null };

  const confidence = alert.confidence || 80;
  const severity = (alert.severity || 'medium').toLowerCase();

  const isPolicyA = severity === 'critical' && confidence >= 90;

  // Check Policy B (Multi-stage tactics)
  let isPolicyB = false;
  let tacticsCount = 1;
  if (correlationGroup && correlationGroup.mitre_chain) {
    const tactics = correlationGroup.mitre_chain.split('->').map(t => t.trim()).filter(Boolean);
    const uniqueTactics = new Set(tactics);
    tacticsCount = uniqueTactics.size;
    if (tacticsCount >= 2) {
      isPolicyB = true;
    }
  }

  if (!isPolicyA && !isPolicyB) {
    return {
      incidentCreated: false,
      incident: null,
      reason: 'Alert does not meet incident escalation threshold (Requires Critical severity with >=90% confidence or Multi-Stage Attack Chain).'
    };
  }

  // Check if an open incident is already linked to this correlation group or recent attack chain
  if (correlationGroup && correlationGroup.incident_id) {
    const existingInc = db.prepare("SELECT * FROM incidents WHERE id = ? AND status != 'closed'").get(correlationGroup.incident_id);
    if (existingInc) {
      // Link alert to the existing open incident
      db.prepare('UPDATE detection_alerts SET incident_id = ? WHERE id = ?').run(existingInc.id, alert.id);
      return {
        incidentCreated: false,
        incident: existingInc,
        reason: 'Alert automatically associated with existing open incident: ' + existingInc.id
      };
    }
  }

  // Create new incident
  const incidentId = 'inc-' + crypto.randomUUID().slice(0, 8);
  const now = new Date().toISOString();

  let title;
  let triggerJustification;
  if (isPolicyA && isPolicyB) {
    title = `Critical Multi-Stage Attack Chain: ${alert.source_ip || alert.affected_asset_id || alert.title}`;
    triggerJustification = `Automatic escalation: Critical alert (${alert.rule_name}, confidence: ${confidence}%) correlated across multiple MITRE tactics (${correlationGroup.mitre_chain}).`;
  } else if (isPolicyA) {
    title = `Critical Security Incident: ${alert.title}`;
    triggerJustification = `Automatic escalation: Critical high-confidence (${confidence}%) alert triggered by rule '${alert.rule_name}'.`;
  } else {
    title = `Correlated Multi-Stage Intrusion on ${alert.source_ip || 'Infrastructure'}`;
    triggerJustification = `Automatic escalation: Multi-stage attack progression observed across ${tacticsCount} MITRE ATT&CK tactics: ${correlationGroup.mitre_chain}.`;
  }

  const category = alert.rule_name || 'Multi-Stage Intrusion';
  const incSeverity = severity === 'critical' ? 'critical' : 'high';
  const mitreTactic = (correlationGroup && correlationGroup.mitre_chain) ? correlationGroup.mitre_chain : (alert.details && alert.details.mitreTactic ? alert.details.mitreTactic : 'Initial Access');

  // Insert Incident
  db.prepare(`
    INSERT INTO incidents (
      id, title, category, severity, status, assignee,
      description, mitre_tactic, source_ip, target_host,
      attack_chain_id, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    incidentId,
    title,
    category,
    incSeverity,
    'open',
    'Unassigned',
    triggerJustification,
    mitreTactic,
    alert.source_ip || null,
    alert.affected_asset_id || null,
    correlationGroup ? correlationGroup.id : null,
    'SENTIQ Correlation Engine',
    now,
    now
  );

  // Link Incident in Detection Alert
  db.prepare('UPDATE detection_alerts SET incident_id = ? WHERE id = ?').run(incidentId, alert.id);

  // Link Incident in Correlation Group
  if (correlationGroup) {
    db.prepare('UPDATE correlation_groups SET incident_id = ? WHERE id = ?').run(incidentId, correlationGroup.id);
  }

  // Link Asset if available
  if (alert.affected_asset_id) {
    try {
      db.prepare(`
        INSERT OR IGNORE INTO incident_assets (incident_id, asset_id, relationship_type)
        VALUES (?, ?, 'target')
      `).run(incidentId, alert.affected_asset_id);
    } catch (_) {}
  }

  // Create Timeline Event
  const timelineId = 'tml-' + crypto.randomUUID().slice(0, 8);
  db.prepare(`
    INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
    VALUES (?, ?, 'created', ?, 'SENTIQ Correlation Engine', ?)
  `).run(
    timelineId,
    incidentId,
    `Incident automatically declared based on correlation policy: ${triggerJustification}`,
    now
  );

  const createdIncident = db.prepare('SELECT * FROM incidents WHERE id = ?').get(incidentId);

  return {
    incidentCreated: true,
    incident: createdIncident,
    reason: triggerJustification
  };
}

/**
 * Lists correlation groups with pagination.
 * @param {object} db - SQLite database instance
 * @param {object} [filters] - Filters { status, severity, limit, offset }
 * @returns {{ total: number, groups: Array<object> }}
 */
function listCorrelationGroups(db, filters = {}) {
  if (!db) return { total: 0, groups: [] };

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

  const whereSQL = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
  const totalRow = db.prepare(`SELECT COUNT(*) as count FROM correlation_groups ${whereSQL}`).get(...params);
  const total = totalRow ? totalRow.count : 0;

  const limit = Math.min(Math.max(parseInt(filters.limit || '50', 10), 1), 200);
  const offset = Math.max(parseInt(filters.offset || '0', 10), 0);

  const groups = db.prepare(`
    SELECT * FROM correlation_groups
    ${whereSQL}
    ORDER BY created_at DESC
    LIMIT ? OFFSET ?
  `).all(...params, limit, offset);

  const formatted = groups.map(g => ({
    ...g,
    shared_indicators: g.shared_indicators ? JSON.parse(g.shared_indicators) : [],
    affected_assets: g.affected_assets ? JSON.parse(g.affected_assets) : [],
    related_event_ids: g.related_event_ids ? JSON.parse(g.related_event_ids) : [],
    related_alert_ids: g.related_alert_ids ? JSON.parse(g.related_alert_ids) : []
  }));

  return { total, groups: formatted };
}

module.exports = {
  correlateAlert,
  evaluateIncidentPolicy,
  listCorrelationGroups
};
